package hook_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const agentFlag = "--agent"

func TestCodexDecisions(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		args    []string
		want    int
		stderr  []string
	}{
		{"string command allowed", fixture(t, "codex_allowed.json"), []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"string command denied", fixture(t, "codex_string.json"), []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"agent-guard: blocked for agent explorer (role readonly)\n- rm -rf build: \"rm\" is not in this role's allowlist\nFor reads, use an allowlisted read command; for file changes, delegate to a writer agent.\n"}},
		{"no agent is the default role", fixture(t, "codex_string.json"), nil, hook.ExitAllow, nil},
		{"argv shell script", fixture(t, "codex_argv_script.json"), []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"\n- rm -rf x: "}},
		{"argv words are joined with quoting", fixture(t, "codex_argv_words.json"), []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"\n- rm -rf 'my dir; ls': "}},
		{"argv bash -lc unwraps", `{"tool_name":"Bash","tool_input":{"command":["bash","-lc","ls"]}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"argv /bin/zsh -lc unwraps", `{"tool_name":"Bash","tool_input":{"command":["/bin/zsh","-lc","ls"]}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"argv relative shell path is joined", `{"tool_name":"Bash","tool_input":{"command":["./bash","-c","ls"]}}`, []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"\n- ./bash -c ls: "}},
		{"argv other shell path is joined", `{"tool_name":"Bash","tool_input":{"command":["/tmp/x/sh","-lc","ls"]}}`, []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"\n- /tmp/x/sh -lc ls: "}},
		{"argv with four elements is joined", `{"tool_name":"Bash","tool_input":{"command":["bash","-lc","ls","x"]}}`, []string{agentFlag, "explorer"}, hook.ExitBlock,
			[]string{"\n- bash -lc ls x: "}},
		{"non-Bash tool", fixture(t, "codex_non_bash.json"), []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"missing command", `{"tool_name":"Bash","tool_input":{}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"null command", `{"tool_name":"Bash","tool_input":{"command":null}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"missing tool_input", `{"tool_name":"Bash"}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"empty command", `{"tool_name":"Bash","tool_input":{"command":" "}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"empty argv", `{"tool_name":"Bash","tool_input":{"command":[]}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"agent_type wins over --agent", `{"tool_name":"Bash","agent_type":"explorer","tool_input":{"command":"rm x"}}`, []string{agentFlag, "someone"}, hook.ExitBlock,
			[]string{"for agent explorer"}},
		{"payload agent keeps its own role", `{"tool_name":"Bash","agent_type":"someone","tool_input":{"command":"rm x"}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"--agent when agent_type is empty", `{"tool_name":"Bash","agent_type":"","tool_input":{"command":"rm x"}}`, []string{agentFlag, "explorer"}, hook.ExitBlock, nil},
		{"--agent when agent_type is not a string", `{"tool_name":"Bash","agent_type":7,"tool_input":{"command":"rm x"}}`, []string{agentFlag, "explorer"}, hook.ExitBlock, nil},
		{"upper-case COMMAND is ignored", `{"tool_name":"Bash","tool_input":{"COMMAND":"rm x"}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
		{"upper-case COMMAND next to command", `{"tool_name":"Bash","tool_input":{"command":"rm x","COMMAND":"ls"}}`, []string{agentFlag, "explorer"}, hook.ExitBlock, nil},
		{"upper-case TOOL_NAME does not select the tool", `{"TOOL_NAME":"Bash","tool_name":"Read","tool_input":{"command":"rm x"}}`, []string{agentFlag, "explorer"}, hook.ExitAllow, nil},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(tt.payload, append([]string{hook.HarnessCodex}, tt.args...)...)
		if code != tt.want || out != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q, want exit %d", tt.name, code, out, errOut, tt.want)
		}
		if tt.want == hook.ExitAllow && errOut != "" {
			t.Errorf("%s: allow must be silent: %q", tt.name, errOut)
		}
		if tt.want == hook.ExitBlock && !strings.HasPrefix(errOut, hook.BlockedPrefix) {
			t.Errorf("%s: stderr %q must start with the blocked prefix", tt.name, errOut)
		}
		for _, want := range tt.stderr {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: stderr %q lacks %q", tt.name, errOut, want)
			}
		}
	}
}

func codexWorkdirPayload(t *testing.T, cwd string, workdir any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"tool_name": "Bash", "cwd": cwd,
		"tool_input": map[string]any{"command": "./tool lint", "workdir": workdir},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCodexWorkdirSelectsProject(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, _ := demoProject(t, path, true)
	elsewhere := t.TempDir()
	tests := []struct {
		name    string
		cwd     string
		workdir any
		want    int
	}{
		{"absolute workdir in the project", elsewhere, root, hook.ExitAllow},
		{"relative workdir in the project", filepath.Dir(root), filepath.Base(root), hook.ExitAllow},
		{"workdir outside the project", root, elsewhere, hook.ExitBlock},
		{"non-string workdir is ignored", root, 7, hook.ExitAllow},
		{"empty workdir is ignored", root, "", hook.ExitAllow},
	}
	for _, tt := range tests {
		code, _, errOut := runHook(codexWorkdirPayload(t, tt.cwd, tt.workdir), hook.HarnessCodex, agentFlag, "explorer")
		if code != tt.want {
			t.Errorf("%s: exit %d stderr %q, want %d", tt.name, code, errOut, tt.want)
		}
	}
}

func TestCodexUnrecognizedShapeFails(t *testing.T) {
	tests := map[string]string{
		`{"tool_name":"Bash","tool_input":{"command":42}}`:           "tool_input.command is number",
		`{"tool_name":"Bash","tool_input":{"command":{"argv":[]}}}`:  "tool_input.command is object",
		`{"tool_name":"Bash","tool_input":{"command":true}}`:         "tool_input.command is boolean",
		`{"tool_name":"Bash","tool_input":{"command":["rm",1]}}`:     "tool_input.command is array containing number",
		`{"tool_name":"Bash","tool_input":"rm x"}`:                   "tool_input is string",
		`{"tool_name":"Bash","tool_input":["rm","x"]}`:               "tool_input is array",
		`{"tool_name":"Bash","tool_input":{"command":["a\u0000b"]}}`: "invalid hook payload",
	}
	for payload, want := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(payload, hook.HarnessCodex)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure) || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d stdout %q stderr %q, want %q", payload, code, out, errOut, want)
		}
		if want != "invalid hook payload" && !strings.Contains(errOut, "unrecognized Codex payload shape") {
			t.Errorf("%s: stderr %q must name the Codex shape", payload, errOut)
		}
	}
}

func TestCodexFailClosed(t *testing.T) {
	for _, stdin := range []string{"", "not json", `{"tool_name":7}`, `{"tool_name":"Bash","cwd":1,"tool_input":{"command":"ls"}}`} {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(stdin, hook.HarnessCodex)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure) {
			t.Errorf("%q: exit %d stdout %q stderr %q", stdin, code, out, errOut)
		}
	}
}

func TestHookFlags(t *testing.T) {
	payload := fixture(t, "codex_allowed.json")
	for _, args := range [][]string{
		{hook.HarnessCodex, "--bogus"},
		{hook.HarnessCodex, agentFlag},
		{hook.HarnessCodex, agentFlag, "x", "extra"},
		{hook.HarnessClaude, "-h"},
		{hook.HarnessPi, "extra"},
	} {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(payload, args...)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure) {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out, errOut)
		}
	}
	setup(t, mappedPolicy)
	if code, _, errOut := runHook(fixture(t, "claude_no_command.json"), hook.HarnessClaude, agentFlag+"=explorer"); code != hook.ExitAllow {
		t.Errorf("--agent=NAME: exit %d stderr %q", code, errOut)
	}
}

func TestClaudeAgentFlagIsFallback(t *testing.T) {
	setup(t, mappedPolicy)
	payload := `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`
	code, out, errOut := runHook(payload, hook.HarnessClaude, agentFlag, "explorer")
	if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent explorer") {
		t.Errorf("--agent must apply without agent_type: %q", reason)
	}
	withType := `{"tool_name":"Bash","agent_type":"someone","tool_input":{"command":"rm x"}}`
	if code, out, _ := runHook(withType, hook.HarnessClaude, agentFlag, "explorer"); code != hook.ExitAllow || out != "" {
		t.Errorf("agent_type must win: exit %d stdout %q", code, out)
	}
}
