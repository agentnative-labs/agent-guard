package hook_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/hook"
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
	t.Setenv(hook.AgentEnv, "")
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

// claudeDeny asserts the Claude Code deny protocol and returns the reason: exit 0, nothing on stderr, and stdout
// exactly one JSON object with exactly the decision keys, followed by a newline.
func claudeDeny(t *testing.T, code int, out, errOut string) string {
	t.Helper()
	if code != hook.ExitAllow || errOut != "" || !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	var top map[string]map[string]string
	if err := json.Unmarshal([]byte(out), &top); err != nil {
		t.Fatalf("stdout %q: %v", out, err)
	}
	inner, ok := top["hookSpecificOutput"]
	if len(top) != 1 || !ok || len(inner) != 3 || inner["hookEventName"] != "PreToolUse" || inner["permissionDecision"] != "deny" {
		t.Fatalf("stdout %q", out)
	}
	reason, ok := inner["permissionDecisionReason"]
	if !ok || strings.HasPrefix(reason, "\n") || strings.HasSuffix(reason, "\n") {
		t.Fatalf("reason %q", reason)
	}
	return reason
}

func TestClaudeDenied(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    string
	}{
		{"mapped agent, denied command", "claude_agent_denied.json",
			"agent-guard: blocked for agent explorer (role readonly)\n" +
				"- rm -rf build: \"rm\" is not in this role's allowlist\n" +
				"For reads, use an allowlisted read command; for file changes, delegate to a writer agent."},
		{"only the denied part is listed", "claude_agent_multi.json",
			"agent-guard: blocked for agent explorer (role readonly)\n" +
				"- rm -rf build: \"rm\" is not in this role's allowlist\n" +
				"For reads, use an allowlisted read command; for file changes, delegate to a writer agent."},
		{"deny_always without agent_type", "claude_deny_always.json",
			"agent-guard: blocked for agent none (role unrestricted)\n" +
				"- git push origin main: matches the deny_always entry \"git push\" (global policy)\n" +
				"This is blocked for every role; do not retry it, ask the user to run it."},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(fixture(t, tt.fixture), hook.HarnessClaude)
		if got := claudeDeny(t, code, out, errOut); got != tt.want {
			t.Errorf("%s: reason\n%s\nwant\n%s", tt.name, got, tt.want)
		}
	}
}

func TestDenialTextIsCompact(t *testing.T) {
	const (
		header    = "agent-guard: blocked for agent explorer (role readonly)\n"
		guidance  = "For reads, use an allowlisted read command; for file changes, delegate to a writer agent."
		floor     = "This is blocked for every role; do not retry it, ask the user to run it."
		protected = "Do not retry it and do not look for another way to read this path; ask the user."
	)
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{"one denied command", "rm -rf build",
			header + "- rm -rf build: \"rm\" is not in this role's allowlist\n" + guidance},
		{"same advice appears once", "rm x; touch y && mv a b",
			header + "- rm x: \"rm\" is not in this role's allowlist\n" +
				"- touch y: \"touch\" is not in this role's allowlist\n" +
				"- mv a b: \"mv\" is not in this role's allowlist\n" + guidance},
		{"mixed advice in first-appearance order", "rm x; cat ~/.kube/config; git push; mv a b",
			header + "- ~/.kube/config: the command touches a protected path (global policy protected_paths ~/.kube)\n" +
				"- rm x: \"rm\" is not in this role's allowlist\n" +
				"- git push: matches the deny_always entry \"git push\" (global policy)\n" +
				"- mv a b: \"mv\" is not in this role's allowlist\n" +
				protected + "\n" + guidance + "\n" + floor},
		{"findings", "ls $(rm x) > out",
			header + "- rm x: \"rm\" is not in this role's allowlist\n" +
				"- $(rm x): command or process substitution (a backtick, `$(`, `<(` or `>(` outside single quotes) runs a command; put literal backticks and `$` inside single quotes\n" +
				"- > out: output redirection to a file (only >/dev/null, >&N and input redirection are allowed)\n" + guidance},
		{"control characters stay on the item line", "rm 'a\nb\tc'",
			header + "- rm 'a\\nb\\tc': \"rm\" is not in this role's allowlist\n" + guidance},
		{"xargs inner advice is not repeated", "fd . | xargs rm",
			header + "- xargs rm: xargs was blocked: the command run by xargs is denied: \"rm\" is not in this role's allowlist\n" + guidance},
	}
	const policy = mappedPolicy + "protected_paths: [\"~/.kube\"]\n"
	for _, tt := range tests {
		setup(t, policy)
		cwd := t.TempDir()
		stdin := piPayload(t, map[string]any{"command": tt.command, "agent": "explorer", "cwd": cwd})
		code, out, errOut := runHook(stdin, hook.HarnessGeneric)
		if code != hook.ExitBlock || out != "" || errOut != tt.want+"\n" {
			t.Errorf("%s: exit %d stdout %q stderr\n%s\nwant\n%s", tt.name, code, out, errOut, tt.want)
		}
		claude := payload(t, cwd, tt.command)
		code, out, errOut = runHook(claude, hook.HarnessClaude)
		if got := claudeDeny(t, code, out, errOut); got != tt.want {
			t.Errorf("%s: claude reason\n%s\nwant\n%s", tt.name, got, tt.want)
		}
	}
}

func TestDenialTextCauseStaysOnOneLine(t *testing.T) {
	setup(t, mappedPolicy+"roles:\n  readonly:\n    rules:\n      curl: fetch-only\n")
	command := "curl -X 'GET\n- fake: ok\x1b[31m' http://a"
	stdin := piPayload(t, map[string]any{"command": command, "agent": "explorer", "cwd": t.TempDir()})
	code, out, errOut := runHook(stdin, hook.HarnessGeneric)
	if code != hook.ExitBlock || out != "" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(errOut, "\n"), "\n")
	items := 0
	for i, line := range lines {
		switch {
		case i == 0 && strings.HasPrefix(line, hook.BlockedPrefix):
		case strings.HasPrefix(line, "- "):
			items++
		case line == "For reads, use an allowlisted read command; for file changes, delegate to a writer agent.":
		default:
			t.Errorf("line %q is neither header, item nor advice: %q", line, errOut)
		}
	}
	if items != 1 || strings.ContainsRune(errOut, '\x1b') || !strings.Contains(errOut, `GET\n- fake: ok\x1b[31m is not allowed`) {
		t.Errorf("items %d, text %q", items, errOut)
	}
}

func TestClaudeReasonRoundTrips(t *testing.T) {
	setup(t, mappedPolicy)
	command := "rm \"a > b\" 'c & d' <in.txt\nrm ünï€ '<x>'"
	code, out, errOut := runHook(payload(t, t.TempDir(), command), hook.HarnessClaude)
	reason := claudeDeny(t, code, out, errOut)
	for _, raw := range []string{"&", "<", ">"} {
		if !strings.Contains(out, raw) {
			t.Errorf("stdout must keep %q unescaped: %q", raw, out)
		}
	}
	want := "agent-guard: blocked for agent explorer (role readonly)\n" +
		"- rm \"a > b\" 'c & d': \"rm\" is not in this role's allowlist\n" +
		"- rm ünï€ '<x>': \"rm\" is not in this role's allowlist\n" +
		"For reads, use an allowlisted read command; for file changes, delegate to a writer agent."
	if reason != want {
		t.Errorf("reason\n%s\nwant\n%s", reason, want)
	}
}

func TestClaudeKeysAreExact(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		deny    bool
	}{
		{"duplicate command key in other case", `{"tool_name":"Bash","tool_input":{"command":"git push","COMMAND":"ls"}}`, true},
		{"upper-case tool_name does not select the tool", `{"TOOL_NAME":"Bash","tool_name":"Read","tool_input":{"command":"git push"}}`, false},
		{"upper-case agent_type is ignored", `{"tool_name":"Bash","agent_type":"explorer","AGENT_TYPE":"implementer","tool_input":{"command":"rm x"}}`, true},
	}
	for _, tt := range tests {
		setup(t, mappedPolicy)
		code, out, errOut := runHook(tt.payload, hook.HarnessClaude)
		if tt.deny {
			claudeDeny(t, code, out, errOut)
		} else if code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("%s: exit %d stdout %q stderr %q", tt.name, code, out, errOut)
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
		code, out, errOut := runHook(tt.stdin, hook.HarnessClaude)
		reason := claudeDeny(t, code, out, errOut)
		if !strings.HasPrefix(reason, guardFailure) {
			t.Errorf("%s: reason %q", tt.name, reason)
		}
		if strings.Contains(tt.name, "policy") && !strings.Contains(reason, path) {
			t.Errorf("%s: reason %q lacks policy path %q", tt.name, reason, path)
		}
	}
}

func TestUnknownOrMissingHarness(t *testing.T) {
	setup(t, mappedPolicy)
	for _, args := range [][]string{{"bogus"}, {}, {"claude", "extra"}} {
		code, out, errOut := runHook(fixture(t, "claude_documented.json"), args...)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure) || !strings.Contains(errOut, "supported: "+hook.HarnessClaude) {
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
