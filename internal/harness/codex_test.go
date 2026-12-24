package harness_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	codexHooksName = "hooks.json"
	codexBare      = "command -v agent-guard >/dev/null 2>&1 || { printf '%s\\n' 'agent-guard fallback, printed only if the binary is missing: agent-guard on PATH not found, so shell commands are blocked. Tell the user to reinstall agent-guard or remove its hook from the Codex settings.' >&2; exit 2; }; exec agent-guard hook codex"
	checkFailOpen  = "hook failure"
	checkTrust     = "hook trust"
	codexCommandAt = "hooks.PreToolUse.0.hooks.0.command"
)

func (h *host) codexDir() string {
	return filepath.Join(h.root, "codex-home")
}

func (h *host) codexFile() string {
	return filepath.Join(h.codexDir(), codexHooksName)
}

func (h *host) readCodex(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(h.codexFile())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func codexHarness(t *testing.T, agent string) harness.Harness {
	t.Helper()
	hs, err := harness.Select([]string{hook.HarnessCodex})
	if err != nil || len(hs) != 1 {
		t.Fatalf("select: %v", err)
	}
	if agent == "" {
		return hs[0]
	}
	if hs[0].WithAgent == nil {
		t.Fatal("codex must accept an agent")
	}
	return hs[0].WithAgent(agent)
}

func (h *host) runCodex(t *testing.T, agent string, install bool) harness.Plan {
	t.Helper()
	c := codexHarness(t, agent)
	plan := c.PlanUninstall
	if install {
		plan = c.PlanInstall
	}
	p, err := plan(h.env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(h.env.Now()); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCodexDetect(t *testing.T) {
	h := newHost(t)
	c := codexHarness(t, "")
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if det := c.Detect(h.env); det.Found || det.SettingsPath != h.codexFile() {
		t.Errorf("nothing present: %+v", det)
	}
	if err := os.MkdirAll(h.codexDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if det := c.Detect(h.env); !det.Found || !strings.Contains(det.Signal, "home") {
		t.Errorf("home directory: %+v", det)
	}
	h.env.LookPath = func(name string) (string, error) { return "/x/" + name, nil }
	if det := c.Detect(h.env); !det.Found || !strings.Contains(det.Signal, "PATH") {
		t.Errorf("on PATH: %+v", det)
	}
}

func TestCodexDefaultHome(t *testing.T) {
	h := newHost(t)
	t.Setenv("CODEX_HOME", "")
	want := filepath.Join(h.root, "home", ".codex", codexHooksName)
	if det := codexHarness(t, "").Detect(h.env); det.SettingsPath != want {
		t.Errorf("settings %q want %q", det.SettingsPath, want)
	}
}

func TestCodexInstallMissingFile(t *testing.T) {
	h := newHost(t)
	p := h.runCodex(t, "", true)
	if p.Change != harness.ChangeAdd || !p.Created || p.Harness != hook.HarnessCodex || !strings.Contains(p.Note, "/hooks") {
		t.Errorf("plan %+v", p)
	}
	sameJSON(t, h.readCodex(t), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, codexBare)+`,"timeout":10}]}]}}`)
	if strings.Contains(h.readCodex(t), "onFailure") {
		t.Error("Codex has no onFailure key")
	}
	if _, err := os.Stat(h.settings); !os.IsNotExist(err) {
		t.Error("the Claude settings must be untouched")
	}
}

func TestCodexInstallKeepsOtherHooks(t *testing.T) {
	h := newHost(t)
	original := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"x"}]}],"PreToolUse":[` + otherBashGroup + `]}}`
	h.writeFile(t, h.codexFile(), original, 0o644)
	p := h.runCodex(t, "implementer", true)
	if p.Change != harness.ChangeAdd || p.Created {
		t.Errorf("plan %+v", p)
	}
	got := h.readCodex(t)
	pre := gjson.Get(got, "hooks.PreToolUse").Array()
	if len(pre) != 2 || pre[0].Raw != otherBashGroup || gjson.Get(got, "hooks.SessionStart").Raw != gjson.Get(original, "hooks.SessionStart").Raw {
		t.Errorf("other hooks changed: %s", got)
	}
	if cmd := pre[1].Get("hooks.0.command").String(); cmd != codexBare+" --agent implementer" {
		t.Errorf("command %q", cmd)
	}
	if b, _ := filepath.Glob(h.codexFile() + backupMark + "*"); len(b) != 1 {
		t.Errorf("backups %v", b)
	}
}

func TestCodexAgentChangeUpdatesInPlace(t *testing.T) {
	h := newHost(t)
	h.runCodex(t, "implementer", true)
	if p, _ := codexHarness(t, "implementer").PlanInstall(h.env); p.Change != harness.ChangeNone {
		t.Errorf("same agent must be a no-op: %+v", p)
	}
	for _, step := range []struct {
		agent, want, inUse string
		change             harness.Change
	}{
		{"reviewer", codexBare + " --agent reviewer", "reviewer", harness.ChangeUpdate},
		{"", codexBare + " --agent reviewer", "reviewer", harness.ChangeNone},
		{"implementer", codexBare + " --agent implementer", "implementer", harness.ChangeUpdate},
	} {
		p := h.runCodex(t, step.agent, true)
		got := h.readCodex(t)
		if p.Change != step.change || len(p.Removed) != 0 || gjson.Get(got, codexCommandAt).String() != step.want || len(gjson.Get(got, "hooks.PreToolUse").Array()) != 1 {
			t.Errorf("agent %q: plan %+v got %s", step.agent, p, got)
		}
		if !p.UsesAgent || p.Agent != step.inUse {
			t.Errorf("agent %q: plan shows agent %q (uses %v), want %q", step.agent, p.Agent, p.UsesAgent, step.inUse)
		}
	}
}

func TestCodexInstallWithoutAgentKeepsInstalledAgent(t *testing.T) {
	h := newHost(t)
	stale := strings.Replace(codexBare, "agent-guard on PATH", "/old/agent-guard", 1) + " --agent reviewer"
	h.writeFile(t, h.codexFile(), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, stale)+`,"timeout":10}]}]}}`, 0o644)
	p := h.runCodex(t, "", true)
	if p.Change != harness.ChangeUpdate || p.Agent != "reviewer" || gjson.Get(h.readCodex(t), codexCommandAt).String() != codexBare+" --agent reviewer" {
		t.Errorf("plan %+v got %s", p, h.readCodex(t))
	}
	h.runCodex(t, "", false)
	if p := h.runCodex(t, "", true); p.Agent != "" || gjson.Get(h.readCodex(t), codexCommandAt).String() != codexBare {
		t.Errorf("a fresh install after uninstall has no agent: %+v", p)
	}
}

func TestCodexInstallWithoutAgentUpdatesPreviousMessageKeepingAgent(t *testing.T) {
	const agentSuffix = " --agent reviewer"
	previous := strings.NewReplacer("hook claude", "hook codex", "the Claude Code settings", "the Codex settings").Replace(previousMessageCommand) + agentSuffix
	h := newHost(t)
	h.writeFile(t, h.codexFile(), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, previous)+`,"timeout":10}]}]}}`, 0o644)
	planned, err := codexHarness(t, "").PlanInstall(h.env)
	if err != nil || planned.Change != harness.ChangeUpdate {
		t.Fatalf("plan %+v %v", planned, err)
	}
	p := h.runCodex(t, "", true)
	cmd := gjson.Get(h.readCodex(t), codexCommandAt).String()
	if p.Change != harness.ChangeUpdate || cmd != codexBare+agentSuffix || !strings.HasSuffix(cmd, "hook codex"+agentSuffix) || cmd == previous {
		t.Errorf("plan %+v command %q", p, cmd)
	}
	if again, _ := codexHarness(t, "").PlanInstall(h.env); again.Change != harness.ChangeNone {
		t.Errorf("second install must be a no-op: %+v", again)
	}
}

func TestCodexInstalledInvalidAgentFails(t *testing.T) {
	h := newHost(t)
	h.writeFile(t, h.codexFile(), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook codex --agent -x"}]}]}}`, 0o644)
	if _, err := codexHarness(t, "").PlanInstall(h.env); err == nil || !strings.Contains(err.Error(), "invalid agent name") {
		t.Errorf("err %v", err)
	}
}

func TestCodexInstallIdempotent(t *testing.T) {
	h := newHost(t)
	h.runCodex(t, "", true)
	first := h.readCodex(t)
	if p := h.runCodex(t, "", true); p.Change != harness.ChangeNone || h.readCodex(t) != first {
		t.Errorf("plan %+v", p)
	}
}

func TestCodexUninstall(t *testing.T) {
	h := newHost(t)
	h.writeFile(t, h.codexFile(), `{"hooks":{"PreToolUse":[`+otherBashGroup+`]}}`, 0o644)
	h.runCodex(t, "implementer", true)
	p := h.runCodex(t, "", false)
	if p.Change != harness.ChangeRemove || len(p.Removed) != 1 || p.Note != "" {
		t.Errorf("plan %+v", p)
	}
	sameJSON(t, h.readCodex(t), `{"hooks":{"PreToolUse":[`+otherBashGroup+`]}}`)
	if p := h.runCodex(t, "", false); p.Change != harness.ChangeNone {
		t.Errorf("second uninstall: %+v", p)
	}
}

func TestCodexLookAlikesAreNotOwn(t *testing.T) {
	const end = " >&2; exit 2; }; exec "
	for _, command := range []string{
		"agent-guard hook codex --agent",
		"agent-guard hook codex --agent a b",
		"agent-guard hook codex --other x",
		"agent-guard hook codex --agent=x",
		"agent-guard hook claude",
		"[ -x x ] && rm y; exec agent-guard hook codex",
		"[ -x x ] || { echo 'm'" + end + "agent-guard hook codex --agent x; rm y",
		"[ -x x ] || { echo 'm'" + end + "agent-guard hook claude",
	} {
		h := newHost(t)
		original := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":` + mustJSON(t, command) + `}]}]}}`
		h.writeFile(t, h.codexFile(), original, 0o644)
		if p, err := codexHarness(t, "").PlanUninstall(h.env); err != nil || p.Change != harness.ChangeNone {
			t.Errorf("%q must not be ours: %+v %v", command, p, err)
		}
	}
}

func TestClaudeDoesNotTakeAgentFlag(t *testing.T) {
	if claudeHarness(t).WithAgent != nil {
		t.Error("Claude Code has its own agent identity")
	}
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude --agent x"}]}]}}`)
	if p, err := h.plan(t, false); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("--agent is not part of a Claude entry: %+v %v", p, err)
	}
}

func TestCodexInvalidAgentName(t *testing.T) {
	for _, name := range []string{"", "a b", "a;b", "$x", "a/b", "é", "-x", "--agent", ".x", "..", "_x"} {
		if hook.ValidateAgentName(name) == nil {
			t.Errorf("%q must be rejected", name)
		}
	}
	for _, name := range []string{"implementer", "a.b-c_D9", "9x", "A"} {
		if err := hook.ValidateAgentName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func diagnoseCodex(t *testing.T, h *host) map[string]harness.Check {
	t.Helper()
	out := map[string]harness.Check{}
	for _, c := range codexHarness(t, "").Diagnose(h.env) {
		out[c.Name] = c
	}
	return out
}

func TestCodexDoctor(t *testing.T) {
	h := newHost(t)
	checks := diagnoseCodex(t, h)
	wantStatus(t, checks, checkSettings, harness.StatusFail)
	wantStatus(t, checks, checkFailOpen, harness.StatusWarn)
	wantStatus(t, checks, checkTrust, harness.StatusWarn)
	if _, ok := checks[checkSample]; ok {
		t.Error("no sample without an entry")
	}

	h.runCodex(t, "implementer", true)
	var gotCommand string
	var payload map[string]any
	h.env.RunHook = func(command string, stdin []byte, _ string) harness.HookResult {
		gotCommand = command
		if err := json.Unmarshal(stdin, &payload); err != nil {
			t.Error(err)
		}
		return harness.HookResult{}
	}
	checks = diagnoseCodex(t, h)
	for _, name := range []string{checkSettings, checkEntry, checkCommand, checkPolicy, checkSample} {
		wantStatus(t, checks, name, harness.StatusOK)
	}
	for _, name := range []string{checkOnFailure, checkVersion, checkHookForm} {
		if _, ok := checks[name]; ok {
			t.Errorf("%s does not apply to Codex", name)
		}
	}
	if !strings.Contains(checks[checkFailOpen].Detail, "fails or times out") || !strings.Contains(checks[checkTrust].Detail, "/hooks") {
		t.Errorf("warn details %+v %+v", checks[checkFailOpen], checks[checkTrust])
	}
	input, _ := payload["tool_input"].(map[string]any)
	if gotCommand != codexBare+" --agent implementer" || payload["tool_name"] != "Bash" || input["command"] != "true" {
		t.Errorf("command %q payload %v", gotCommand, payload)
	}

	h.env.RunHook = func(string, []byte, string) harness.HookResult {
		return harness.HookResult{ExitCode: hook.ExitBlock, Stderr: hook.FailurePrefix + ": boom"}
	}
	wantStatus(t, diagnoseCodex(t, h), checkSample, harness.StatusFail)
	h.env.RunHook = func(string, []byte, string) harness.HookResult {
		return harness.HookResult{ExitCode: hook.ExitBlock, Stderr: hook.BlockedPrefix + " for agent implementer (role readonly)\n"}
	}
	wantStatus(t, diagnoseCodex(t, h), checkSample, harness.StatusOK)

	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	wantStatus(t, diagnoseCodex(t, h), checkCommand, harness.StatusFail)

	h.writeFile(t, h.codexFile(), `{"hooks":{"PreToolUse":[`+otherBashGroup+`]}}`, 0o644)
	wantStatus(t, diagnoseCodex(t, h), checkEntry, harness.StatusFail)
	h.writeFile(t, h.codexFile(), `{"hooks":`, 0o644)
	wantStatus(t, diagnoseCodex(t, h), checkSettings, harness.StatusFail)
}
