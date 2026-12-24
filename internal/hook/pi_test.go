package hook_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const emptyCommandMsg = "invalid hook payload: command was empty, the shim probably failed to extract it"

func piPayload(t *testing.T, body map[string]any) string {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPiDecisions(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		args    []string
		want    int
		stderr  string
	}{
		{"allowed", `{"command":"ls","cwd":"/tmp","agent":"explorer"}`, nil, hook.ExitAllow, ""},
		{"denied", `{"command":"rm -rf x","cwd":"/tmp","agent":"explorer"}`, nil, hook.ExitBlock, "agent-guard: blocked for agent explorer (role readonly)\n- rm -rf x: \"rm\" is not in this role's allowlist\nFor reads, use an allowlisted read command; for file changes, delegate to a writer agent.\n"},
		{"no agent is the default role", `{"command":"rm -rf x"}`, nil, hook.ExitAllow, ""},
		{"empty command", `{"command":""}`, nil, hook.ExitAllow, ""},
		{"blank command", `{"command":" \t\n","agent":"explorer"}`, nil, hook.ExitAllow, ""},
		{"agent from payload wins", `{"command":"rm x","agent":"someone"}`, []string{agentFlag, "explorer"}, hook.ExitAllow, ""},
		{"--agent fallback", `{"command":"rm x"}`, []string{agentFlag, "explorer"}, hook.ExitBlock, "for agent explorer"},
		{"empty agent falls back", `{"command":"rm x","agent":""}`, []string{agentFlag, "explorer"}, hook.ExitBlock, "for agent explorer"},
		{"upper-case AGENT is ignored", `{"command":"rm x","AGENT":"explorer"}`, nil, hook.ExitAllow, ""},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(tt.payload, append([]string{hook.HarnessPi}, tt.args...)...)
		if code != tt.want || out != "" || !strings.Contains(errOut, tt.stderr) {
			t.Errorf("%s: exit %d stdout %q stderr %q, want exit %d", tt.name, code, out, errOut, tt.want)
		}
		if tt.want == hook.ExitAllow && errOut != "" {
			t.Errorf("%s: allow must be silent: %q", tt.name, errOut)
		}
	}
}

func TestGenericContract(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		args    []string
		want    int
		stderr  string
	}{
		{"allow", `{"command":"ls","cwd":"/tmp","agent":"explorer"}`, nil, hook.ExitAllow, ""},
		{"deny with reason", `{"command":"rm -rf x","cwd":"/tmp","agent":"explorer"}`, nil, hook.ExitBlock, "agent-guard: blocked for agent explorer (role readonly)\n- rm -rf x: \"rm\" is not in this role's allowlist\nFor reads, use an allowlisted read command; for file changes, delegate to a writer agent.\n"},
		{"agent from payload wins over --agent", `{"command":"rm x","agent":"someone"}`, []string{agentFlag, "explorer"}, hook.ExitAllow, ""},
		{"--agent fallback", `{"command":"rm x"}`, []string{agentFlag, "explorer"}, hook.ExitBlock, "for agent explorer"},
		{"missing command", `{"cwd":"/tmp"}`, nil, hook.ExitBlock, guardFailure + "invalid hook payload: command is required"},
		{"invalid JSON", `not json`, nil, hook.ExitBlock, guardFailure + "invalid hook payload: "},
		{"non-string cwd", `{"command":"ls","cwd":2}`, nil, hook.ExitBlock, guardFailure},
		{"empty command", `{"command":""}`, nil, hook.ExitBlock, guardFailure + emptyCommandMsg},
		{"blank command", `{"command":"   "}`, nil, hook.ExitBlock, guardFailure + emptyCommandMsg},
		{"blank command with agent", `{"command":" \t\n","agent":"explorer"}`, nil, hook.ExitBlock, guardFailure + emptyCommandMsg},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(tt.payload, append([]string{hook.HarnessGeneric}, tt.args...)...)
		if code != tt.want || out != "" || !strings.Contains(errOut, tt.stderr) {
			t.Errorf("%s: exit %d stdout %q stderr %q, want exit %d", tt.name, code, out, errOut, tt.want)
		}
		if tt.want == hook.ExitAllow && errOut != "" {
			t.Errorf("%s: allow must be silent: %q", tt.name, errOut)
		}
	}
}

func TestUnknownHookNameListsGeneric(t *testing.T) {
	setup(t, mappedPolicy)
	code, _, errOut := runHook("{}", "nope")
	if code != hook.ExitBlock || !strings.Contains(errOut, "supported: claude, codex, generic, pi") {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}

func TestPiFailClosed(t *testing.T) {
	for _, stdin := range []string{
		"",
		"not json",
		"null",
		"[]",
		`{}`,
		`{"cwd":"/tmp"}`,
		`{"command":null}`,
		`{"COMMAND":"ls"}`,
		`{"command":1}`,
		`{"command":["rm","x"]}`,
		`{"command":"ls","cwd":2}`,
		`{"command":"ls","agent":true}`,
	} {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(stdin, hook.HarnessPi)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure) {
			t.Errorf("%q: exit %d stdout %q stderr %q", stdin, code, out, errOut)
		}
	}
}

func TestPiUntrustedRepoFileNote(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, repoPath := demoProject(t, path, false)
	payload := piPayload(t, map[string]any{"command": "./tool lint", "cwd": root, "agent": "explorer"})
	code, out, errOut := runHook(payload, hook.HarnessPi)
	lines := strings.Split(strings.TrimSuffix(errOut, "\n"), "\n")
	wantNote := "note: " + repoPath + " is not trusted, so its rules were not applied; ask the user to run agent-guard trust"
	if code != hook.ExitBlock || out != "" || lines[len(lines)-1] != wantNote {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestPiWithoutCwdUsesProcessDirectory(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, _ := demoProject(t, path, true)
	t.Chdir(root)
	payload := piPayload(t, map[string]any{"command": "./tool lint", "agent": "explorer"})
	if code, _, errOut := runHook(payload, hook.HarnessPi); code != hook.ExitAllow {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}
