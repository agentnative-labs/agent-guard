package hook_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/cli"
	"github.com/semiherdogan/agent-guard/internal/hook"
)

const (
	cmdHook        = "hook"
	policyFileName = "policy.yaml"
	configDirName  = "agent-guard"
	mappedPolicy   = "version: 1\ndeny_always: [\"git push\"]\nagents:\n  explorer: readonly\n"
	guardFailure   = "agent-guard: guard failure, command blocked: "
)

// setup points XDG_CONFIG_HOME at a temp dir and returns the policy path; an empty policy writes no file.
func setup(t *testing.T, policy string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	path := filepath.Join(dir, configDirName, policyFileName)
	if policy == "" {
		return path
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func runHook(stdin string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := cli.Run(append([]string{cmdHook}, args...), strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestClaudeSilentCases(t *testing.T) {
	tests := map[string]string{
		"documented example, default role unrestricted": fixture(t, "claude_documented.json"),
		"readonly agent, allowed command":               fixture(t, "claude_agent_allowed.json"),
		"unknown extra fields":                          fixture(t, "claude_extra_fields.json"),
		"non-Bash tool":                                 fixture(t, "claude_non_bash.json"),
		"missing command":                               fixture(t, "claude_no_command.json"),
		"blank command":                                 `{"tool_name":"Bash","tool_input":{"command":" \t\n"}}`,
		"empty command":                                 `{"tool_name":"Bash","tool_input":{"command":""}}`,
		"non-string command":                            `{"tool_name":"Bash","tool_input":{"command":["rm","x"]}}`,
		"tool_input not an object":                      `{"tool_name":"Bash","tool_input":"rm x"}`,
		"missing tool_input":                            `{"tool_name":"Bash"}`,
	}
	for name, payload := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(payload, "claude")
		if code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", name, code, out, errOut)
		}
	}
}

func TestClaudeDenied(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    []string
	}{
		{"mapped agent, denied command", "claude_agent_denied.json",
			[]string{"agent-guard: policy decision, blocked for agent explorer (role readonly)\n", `denied: role readonly, command "rm -rf build": `}},
		{"only the denied part is listed", "claude_agent_multi.json",
			[]string{"agent-guard: policy decision, blocked for agent explorer (role readonly)\n", `command "rm -rf build"`}},
		{"deny_always without agent_type", "claude_deny_always.json",
			[]string{"agent-guard: policy decision, blocked for agent none (role unrestricted)\n", "deny_always"}},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(fixture(t, tt.fixture), "claude")
		if code != hook.ExitBlock || out != "" {
			t.Errorf("%s: exit %d stdout %q", tt.name, code, out)
		}
		for _, want := range tt.want {
			if !strings.Contains(errOut, want) {
				t.Errorf("%s: stderr %q lacks %q", tt.name, errOut, want)
			}
		}
		if strings.Contains(errOut, "allowed:") {
			t.Errorf("%s: stderr lists an allowed part: %q", tt.name, errOut)
		}
	}

	setup(t, mappedPolicy)
	_, _, errOut := runHook(fixture(t, "claude_agent_multi.json"), "claude")
	if lines := strings.Split(strings.Trim(errOut, "\n"), "\n"); len(lines) != 2 {
		t.Errorf("want header plus one denied line, got %q", errOut)
	}
}

func TestDenialStartsOnItsOwnLine(t *testing.T) {
	setup(t, mappedPolicy)
	_, _, errOut := runHook(fixture(t, "claude_agent_denied.json"), "claude")
	if !strings.HasPrefix(errOut, "\n"+hook.BlockedPrefix+" for agent explorer (role readonly)\n") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestGuardFailureStartsOnItsOwnLine(t *testing.T) {
	setup(t, mappedPolicy)
	_, _, errOut := runHook("not json", "claude")
	if !strings.HasPrefix(errOut, "\n"+guardFailure) {
		t.Errorf("stderr %q", errOut)
	}
}

func TestHasPrefixIgnoresLeadingNewline(t *testing.T) {
	if !hook.HasPrefix("\n"+hook.BlockedPrefix+" x", hook.BlockedPrefix) || hook.HasPrefix("\n"+hook.FailurePrefix, hook.BlockedPrefix) {
		t.Error("HasPrefix must trim only the leading newline and compare the rest")
	}
}

func TestClaudeKeysAreExact(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    int
	}{
		{"duplicate command key in other case", `{"tool_name":"Bash","tool_input":{"command":"git push","COMMAND":"ls"}}`, hook.ExitBlock},
		{"upper-case tool_name does not select the tool", `{"TOOL_NAME":"Bash","tool_name":"Read","tool_input":{"command":"git push"}}`, hook.ExitAllow},
		{"upper-case agent_type is ignored", `{"tool_name":"Bash","agent_type":"explorer","AGENT_TYPE":"implementer","tool_input":{"command":"rm x"}}`, hook.ExitBlock},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, _ := runHook(tt.payload, "claude")
		if code != tt.want || out != "" {
			t.Errorf("%s: exit %d stdout %q, want exit %d", tt.name, code, out, tt.want)
		}
	}
}

func TestClaudeFailClosed(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		stdin  string
	}{
		{"empty stdin", mappedPolicy, ""},
		{"malformed JSON", mappedPolicy, "not json"},
		{"wrong field type", mappedPolicy, `{"tool_name":7}`},
		{"unknown policy field", "version: 1\nunknown: true\n", fixture(t, "claude_documented.json")},
	}
	for _, tt := range tests {
		path := setup(t, tt.policy)
		code, out, errOut := runHook(tt.stdin, "claude")
		if code != hook.ExitBlock || out != "" || !hook.HasPrefix(errOut, guardFailure) {
			t.Errorf("%s: exit %d stdout %q stderr %q", tt.name, code, out, errOut)
		}
		if strings.Contains(tt.name, "policy") && !strings.Contains(errOut, path) {
			t.Errorf("%s: stderr %q lacks policy path %q", tt.name, errOut, path)
		}
	}
}

func TestUnknownOrMissingHarness(t *testing.T) {
	setup(t, mappedPolicy)
	for _, args := range [][]string{{"bogus"}, {}, {"claude", "extra"}} {
		code, out, errOut := runHook(fixture(t, "claude_documented.json"), args...)
		if code != hook.ExitBlock || out != "" || !hook.HasPrefix(errOut, guardFailure) || !strings.Contains(errOut, "supported: "+hook.HarnessClaude) {
			t.Errorf("%v: exit %d stdout %q stderr %q", args, code, out, errOut)
		}
	}
}

func TestClaudeFirstRunCreatesStarter(t *testing.T) {
	path := setup(t, "")
	code, out, errOut := runHook(fixture(t, "claude_documented.json"), "claude")
	if code != hook.ExitAllow || out != "" || errOut != "" {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("starter not created: %v", err)
	}
}
