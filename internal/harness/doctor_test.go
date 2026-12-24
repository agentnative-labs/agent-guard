package harness_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	checkSettings  = "settings file"
	checkEntry     = "hook entry"
	checkOnFailure = "onFailure"
	checkCommand   = "command"
	checkHookForm  = "hook command form"
	checkVersion   = "claude version"
	checkPolicy    = "policy"
	checkSample    = "sample decision"
)

func diagnose(t *testing.T, h *host) map[string]harness.Check {
	t.Helper()
	out := map[string]harness.Check{}
	for _, c := range claudeHarness(t).Diagnose(h.env) {
		out[c.Name] = c
	}
	return out
}

func wantStatus(t *testing.T, checks map[string]harness.Check, name string, want harness.Status) {
	t.Helper()
	c, ok := checks[name]
	if !ok {
		t.Errorf("check %q did not run", name)
		return
	}
	if c.Status != want {
		t.Errorf("check %q: %s (%s), want %s", name, c.Status, c.Detail, want)
	}
}

func installed(t *testing.T) *host {
	t.Helper()
	h := newHost(t)
	h.write(t, `{}`)
	h.run(t, true)
	return h
}

func TestDoctorAllOK(t *testing.T) {
	h := installed(t)
	checks := diagnose(t, h)
	for _, name := range []string{checkSettings, checkEntry, checkOnFailure, checkCommand, checkVersion, checkPolicy, checkSample} {
		wantStatus(t, checks, name, harness.StatusOK)
	}
}

func TestDoctorSettingsFile(t *testing.T) {
	h := newHost(t)
	checks := diagnose(t, h)
	wantStatus(t, checks, checkSettings, harness.StatusFail)
	if !strings.Contains(checks[checkSettings].Detail, "agent-guard install") {
		t.Errorf("missing hint: %q", checks[checkSettings].Detail)
	}
	if _, ok := checks[checkEntry]; ok {
		t.Error("later checks must not run without a settings file")
	}

	h.write(t, `{"a":`)
	wantStatus(t, diagnose(t, h), checkSettings, harness.StatusFail)

	h.write(t, `{"hooks":[]}`)
	wantStatus(t, diagnose(t, h), checkSettings, harness.StatusFail)
}

func TestDoctorHookEntry(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[`+otherBashGroup+`]}}`)
	wantStatus(t, diagnose(t, h), checkEntry, harness.StatusFail)

	// An own entry under a non-Bash matcher does not count.
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"agent-guard hook claude"}]}]}}`)
	wantStatus(t, diagnose(t, h), checkEntry, harness.StatusFail)

	h.write(t, `{"hooks":{"PreToolUse":[`+
		`{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude","onFailure":"block"}]},`+
		`{"matcher":"Bash","hooks":[{"type":"command","command":"/x/agent-guard hook claude","onFailure":"block"}]}]}}`)
	wantStatus(t, diagnose(t, h), checkEntry, harness.StatusWarn)
}

func TestDoctorOnFailure(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude"}]}]}}`)
	checks := diagnose(t, h)
	wantStatus(t, checks, checkOnFailure, harness.StatusWarn)
	if !strings.Contains(checks[checkOnFailure].Detail, "let commands through") {
		t.Errorf("detail %q", checks[checkOnFailure].Detail)
	}
}

func TestDoctorCommandResolution(t *testing.T) {
	h := installed(t)
	h.env.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusFail)

	dir := filepath.Join(h.root, "plain")
	h.writeFile(t, filepath.Join(dir, guardName), "", 0o644)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"`+filepath.Join(dir, guardName)+` hook claude","onFailure":"block"}]}]}}`)
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusFail)

	if err := os.Chmod(filepath.Join(dir, guardName), 0o755); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusOK)

	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/no/such/agent-guard hook claude"}]}]}}`)
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusFail)
}

func TestDoctorExpandsTildeInCommand(t *testing.T) {
	h := newHost(t)
	h.env.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"~/.local/bin/agent-guard hook claude","onFailure":"block"}]}]}}`)
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusFail)

	h.writeFile(t, filepath.Join(h.root, "home", ".local", "bin", guardName), "", 0o755)
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusOK)
}

func TestDoctorVersion(t *testing.T) {
	tests := []struct {
		name   string
		out    string
		err    error
		status harness.Status
	}{
		{"new", "2.1.295 (Claude Code)\n", nil, harness.StatusOK},
		{"newer major", "3.0.0 (Claude Code)", nil, harness.StatusOK},
		{"old patch", "2.1.294 (Claude Code)", nil, harness.StatusWarn},
		{"old minor", "2.0.999 (Claude Code)", nil, harness.StatusWarn},
		{"unparsable", "hello", nil, harness.StatusWarn},
		{"not runnable", "", errors.New("exec: claude: not found"), harness.StatusWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := installed(t)
			h.env.ClaudeVersion = func() (string, error) { return tt.out, tt.err }
			checks := diagnose(t, h)
			wantStatus(t, checks, checkVersion, tt.status)
			if tt.name == "old patch" && !strings.Contains(checks[checkVersion].Detail, "onFailure") {
				t.Errorf("detail %q", checks[checkVersion].Detail)
			}
		})
	}
}

func TestDoctorPolicy(t *testing.T) {
	h := installed(t)
	h.env.LoadPolicy = func() error { return errors.New("bad policy") }
	checks := diagnose(t, h)
	wantStatus(t, checks, checkPolicy, harness.StatusFail)
	if !strings.Contains(checks[checkPolicy].Detail, "bad policy") {
		t.Errorf("detail %q", checks[checkPolicy].Detail)
	}
}

// claudeDecision is the JSON decision the Claude Code hook writes on stdout.
func claudeDecision(t *testing.T, decision, reason string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]string{
		"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

func TestDoctorSampleDecision(t *testing.T) {
	blocked := hook.BlockedPrefix + " for agent main (role readonly)\n- true: cause"
	failure := hook.FailurePrefix + ": boom"
	tests := []struct {
		name   string
		res    harness.HookResult
		status harness.Status
	}{
		{"allow", harness.HookResult{}, harness.StatusOK},
		{"policy deny", harness.HookResult{Stdout: claudeDecision(t, "deny", blocked)}, harness.StatusOK},
		{"guard failure deny", harness.HookResult{Stdout: claudeDecision(t, "deny", failure)}, harness.StatusFail},
		{"deny with an unknown reason", harness.HookResult{Stdout: claudeDecision(t, "deny", "something else")}, harness.StatusFail},
		{"allow decision", harness.HookResult{Stdout: claudeDecision(t, "allow", blocked)}, harness.StatusFail},
		{"stdout not a decision", harness.HookResult{Stdout: "hello\n"}, harness.StatusFail},
		{"deny followed by extra text", harness.HookResult{Stdout: claudeDecision(t, "deny", blocked) + "extra\n"}, harness.StatusFail},
		{"deny with an empty reason", harness.HookResult{Stdout: claudeDecision(t, "deny", "")}, harness.StatusFail},
		{"stdout is JSON null", harness.HookResult{Stdout: "null\n"}, harness.StatusFail},
		{"exit 2 with a blocked stderr", harness.HookResult{ExitCode: hook.ExitBlock, Stderr: blocked + "\n"}, harness.StatusFail},
		{"exit 2 with a guard failure", harness.HookResult{ExitCode: hook.ExitBlock, Stderr: failure + "\n"}, harness.StatusFail},
		{"other exit", harness.HookResult{ExitCode: 1, Stdout: claudeDecision(t, "deny", blocked)}, harness.StatusFail},
		{"timeout", harness.HookResult{TimedOut: true}, harness.StatusFail},
		{"cannot start", harness.HookResult{Err: errors.New("no sh")}, harness.StatusFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := installed(t)
			h.env.RunHook = func(string, []byte, string) harness.HookResult { return tt.res }
			wantStatus(t, diagnose(t, h), checkSample, tt.status)
		})
	}
}

func TestDoctorSampleDenyWithoutReasonHasDetail(t *testing.T) {
	const want = "the hook returned a deny decision without a reason"
	const prefix = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny"`
	for name, stdout := range map[string]string{
		"missing": prefix + "}}\n",
		"null":    prefix + `,"permissionDecisionReason":null}}` + "\n",
		"empty":   prefix + `,"permissionDecisionReason":""}}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			h := installed(t)
			h.env.RunHook = func(string, []byte, string) harness.HookResult { return harness.HookResult{Stdout: stdout} }
			c := diagnose(t, h)[checkSample]
			if c.Status != harness.StatusFail || c.Detail != want {
				t.Errorf("got %s %q, want fail %q", c.Status, c.Detail, want)
			}
		})
	}
}

func TestDoctorSampleDecisionUnknownDenialIsFailure(t *testing.T) {
	tests := []struct{ name, stderr string }{
		{"wrapper fallback for a missing binary", fmt.Sprintf(missingFmt, bareLocation) + "\n"},
		{"exit code denial from a binary older than the JSON decision", "\n" + hook.BlockedPrefix + " for agent x (role y)\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := installed(t)
			h.env.RunHook = func(string, []byte, string) harness.HookResult {
				return harness.HookResult{ExitCode: hook.ExitBlock, Stderr: tt.stderr}
			}
			checks := diagnose(t, h)
			wantStatus(t, checks, checkSample, harness.StatusFail)
			if strings.Contains(checks[checkSample].Detail, "blocked by policy") {
				t.Errorf("detail %q", checks[checkSample].Detail)
			}
		})
	}
}

func TestDoctorSamplePayloadAndCleanup(t *testing.T) {
	h := installed(t)
	var gotCommand, gotDir string
	var payload map[string]any
	h.env.RunHook = func(command string, stdin []byte, dir string) harness.HookResult {
		gotCommand, gotDir = command, dir
		if err := json.Unmarshal(stdin, &payload); err != nil {
			t.Error(err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("sample directory must exist and be empty: %v %v", entries, err)
		}
		return harness.HookResult{}
	}
	diagnose(t, h)

	input, _ := payload["tool_input"].(map[string]any)
	if gotCommand != bareCommand || payload["tool_name"] != "Bash" || input["command"] != "true" || payload["cwd"] != gotDir {
		t.Errorf("command %q payload %v", gotCommand, payload)
	}
	if _, ok := payload["agent_type"]; ok {
		t.Error("the sample must carry no agent identity")
	}
	if _, err := os.Stat(gotDir); !os.IsNotExist(err) {
		t.Error("the sample directory must be removed")
	}
}

func TestDoctorWritesNothing(t *testing.T) {
	h := installed(t)
	before := h.read(t)
	backups := len(h.backups(t, h.cfg))
	diagnose(t, h)
	if h.read(t) != before || len(h.backups(t, h.cfg)) != backups {
		t.Error("doctor must not write harness config")
	}
}
