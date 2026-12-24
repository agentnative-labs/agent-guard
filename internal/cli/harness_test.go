package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/harness"
)

const (
	guardBin     = "agent-guard"
	settingsFile = "settings.json"
	otherHook    = `{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/bin/other"}]}`
)

// claudeHost sandboxes HOME, XDG_CONFIG_HOME and CLAUDE_CONFIG_DIR inside a temp directory and stands in for the host.
type claudeHost struct {
	root     string
	cfg      string
	settings string
	env      harness.Env
}

// newClaudeHost creates the Claude config directory, which makes Claude Code detected.
func newClaudeHost(t *testing.T) *claudeHost {
	t.Helper()
	root := resolvedTempDir(t)
	h := &claudeHost{root: root, cfg: filepath.Join(root, "claude")}
	h.settings = filepath.Join(h.cfg, settingsFile)
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	t.Setenv("CLAUDE_CONFIG_DIR", h.cfg)
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex-home"))
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(root, "pi-agent"))
	if err := os.MkdirAll(h.cfg, 0o755); err != nil {
		t.Fatal(err)
	}

	exe := filepath.Join(root, "bin", guardBin)
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h.env = harness.DefaultEnv()
	h.env.LookPath = func(name string) (string, error) {
		if name == guardBin {
			return exe, nil
		}
		return "", exec.ErrNotFound
	}
	h.env.Executable = func() (string, error) { return exe, nil }
	h.env.Now = func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}
	h.env.ClaudeVersion = func() (string, error) { return "2.1.300 (Claude Code)", nil }
	h.env.RunHook = func(string, []byte, string) harness.HookResult { return harness.HookResult{} }
	cli.SetHarnessEnv(t, h.env)
	return h
}

func (h *claudeHost) read(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(h.settings)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (h *claudeHost) write(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(h.settings, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *claudeHost) exists() bool {
	_, err := os.Stat(h.settings)
	return err == nil
}

func (h *claudeHost) backups(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob(h.settings + ".agent-guard-backup-*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// hasRow reports whether some line of out starts with the given cells separated by runs of spaces.
func hasRow(out string, cells ...string) bool {
	quoted := make([]string, len(cells))
	for i, c := range cells {
		quoted[i] = regexp.QuoteMeta(c)
	}
	return regexp.MustCompile(`(?m)^ *` + strings.Join(quoted, ` +`) + `( |$)`).MatchString(out)
}

func TestDetect(t *testing.T) {
	h := newClaudeHost(t)
	code, out, _ := run("detect")
	if code != cli.ExitOK || !hasRow(out, "claude", "found", "config directory exists", h.settings) {
		t.Errorf("exit %d out %q", code, out)
	}

	if err := os.Remove(h.cfg); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run("detect")
	if code != cli.ExitOK || !hasRow(out, "claude", "not found", "none", h.settings) {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestDetectAlignsColumns(t *testing.T) {
	newClaudeHost(t)
	_, out, _ := run("detect")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("want one row per harness: %q", out)
	}
	col := strings.Index(lines[0], "found")
	for _, l := range lines {
		if !strings.HasPrefix(l[col:], "found") && !strings.HasPrefix(l[col:], "not found") {
			t.Errorf("status column is not aligned: %q", out)
		}
	}
}

func TestHarnessFlagValidation(t *testing.T) {
	newClaudeHost(t)
	for _, command := range []string{"detect", "install", "uninstall", "doctor"} {
		code, _, errOut := run(command, "--harness", "bogus")
		if code != cli.ExitError || !strings.Contains(errOut, `"bogus"`) || !strings.Contains(errOut, "claude") {
			t.Errorf("%s: exit %d stderr %q", command, code, errOut)
		}
	}
	if code, _, _ := run("install", "--harness", "claude,", "--print"); code != cli.ExitError {
		t.Errorf("an empty name must be rejected, exit %d", code)
	}
	if code, _, _ := run("install", "--harness", "claude", "--bogus"); code != cli.ExitError {
		t.Errorf("unknown flag: exit %d", code)
	}
	if code, _, _ := run("install", "extra"); code != cli.ExitError {
		t.Errorf("stray argument: exit %d", code)
	}
}

func TestInstallPrint(t *testing.T) {
	h := newClaudeHost(t)
	if err := os.Remove(h.cfg); err != nil {
		t.Fatal(err)
	}
	// Not detected, not a terminal, still prints.
	code, out, errOut := run("install", "--print", "--harness", "claude")
	if code != cli.ExitOK || errOut != "" {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	var doc struct {
		Hooks struct {
			PreToolUse []struct {
				Matcher string
				Hooks   []struct {
					Type, Command, OnFailure string
					Timeout                  int
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	g := doc.Hooks.PreToolUse
	if len(g) != 1 || g[0].Matcher != "Bash" || len(g[0].Hooks) != 1 {
		t.Fatalf("shape: %s", out)
	}
	e := g[0].Hooks[0]
	if e.Type != "command" || e.Command != claudeWrapper || e.Timeout != 10 || e.OnFailure != "block" {
		t.Errorf("entry %+v", e)
	}
	for _, path := range []string{h.cfg, filepath.Join(h.root, "xdg")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("--print created %s", path)
		}
	}
}

// claudeWrapper is the installed Claude Code hook command; existing installations hold it verbatim.
const claudeWrapper = "command -v agent-guard >/dev/null 2>&1 || { printf '%s\\n' 'agent-guard fallback, printed only if the binary is missing: agent-guard on PATH not found, so shell commands are blocked. Tell the user to reinstall agent-guard or remove its hook from the Claude Code settings.' >&2; exit 2; }; exec agent-guard hook claude"

func TestInstallKeepsCurrentWrapper(t *testing.T) {
	h := newClaudeHost(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{
		"matcher": "Bash",
		"hooks":   []any{map[string]any{"type": "command", "command": claudeWrapper, "timeout": 10, "onFailure": "block"}},
	}}}}); err != nil {
		t.Fatal(err)
	}
	entry := buf.String()
	h.write(t, entry)
	code, out, _ := run("install", "--yes", "--harness", "claude")
	if code != cli.ExitOK || !strings.Contains(out, "already installed") || h.read(t) != entry {
		t.Errorf("exit %d out %q settings %s", code, out, h.read(t))
	}
}

const (
	htmlRedirect = ">&2"
	htmlEscapes  = `\` + `u003e`
	ampEscape    = `\` + `u0026`
)

func assertNoHTMLEscapes(t *testing.T, label, text string) {
	t.Helper()
	if !strings.Contains(text, htmlRedirect) || strings.Contains(text, htmlEscapes) || strings.Contains(text, ampEscape) {
		t.Errorf("%s must hold %q literally and no HTML escapes:\n%s", label, htmlRedirect, text)
	}
}

func TestInstallPrintKeepsShellCharactersLiteral(t *testing.T) {
	newClaudeHost(t)
	for _, name := range []string{"claude", "codex"} {
		code, out, errOut := run("install", "--print", "--harness", name)
		if code != cli.ExitOK || errOut != "" {
			t.Fatalf("%s: exit %d stderr %q", name, code, errOut)
		}
		assertNoHTMLEscapes(t, name+" --print", out)
		if !json.Valid([]byte(out)) {
			t.Errorf("%s: invalid JSON %s", name, out)
		}
	}
}

func TestInstallWritesShellCharactersLiteral(t *testing.T) {
	h := newClaudeHost(t)
	original := "{\"a\": 1}\n"
	h.write(t, original)
	cli.SetStdinIsTerminal(t, true)
	_, out, _ := runIn("n\n", "install")
	assertNoHTMLEscapes(t, "install plan", out)

	_, printed, _ := run("install", "--print", "--harness", "claude")
	var want struct {
		Hooks struct {
			PreToolUse []struct{ Hooks []struct{ Command string } }
		}
	}
	if err := json.Unmarshal([]byte(printed), &want); err != nil {
		t.Fatal(err)
	}
	wantCommand := want.Hooks.PreToolUse[0].Hooks[0].Command

	if code, _, errOut := run("install", "--yes"); code != cli.ExitOK {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	written := h.read(t)
	assertNoHTMLEscapes(t, "settings file", written)
	if got := gjsonCommand(t, []byte(written)); got != wantCommand || !strings.Contains(got, htmlRedirect) {
		t.Errorf("decoded command %q, want %q", got, wantCommand)
	}
	if !json.Valid([]byte(written)) {
		t.Errorf("invalid JSON: %s", written)
	}

	if code, _, _ := run("uninstall", "--yes"); code != cli.ExitOK {
		t.Fatal("uninstall failed")
	}
	if got := h.read(t); got != original {
		t.Errorf("round trip: got %q, want %q", got, original)
	}
}

func TestInstallRecognizesEscapedEntryAsInstalled(t *testing.T) {
	h := newClaudeHost(t)
	_, printed, _ := run("install", "--print", "--harness", "claude")
	var doc map[string]any
	if err := json.Unmarshal([]byte(printed), &doc); err != nil {
		t.Fatal(err)
	}
	escaped, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(escaped), htmlEscapes) {
		t.Fatalf("fixture must hold escaped form: %s", escaped)
	}
	h.write(t, string(escaped))
	code, out, _ := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "already installed") || h.read(t) != string(escaped) {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestUninstallPlanShowsControlCharactersEscaped(t *testing.T) {
	h := newClaudeHost(t)
	const override = rune(0x202E)
	command := "[ -x '/opt/agent-guard' ] || { printf '%s\\n' 'gone" + string(override) + "' >&2; exit 2; }; exec '/opt/agent-guard' hook claude"
	entry, err := json.Marshal(map[string]any{"type": "command", "command": command})
	if err != nil {
		t.Fatal(err)
	}
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[`+string(entry)+`]}]}}`)
	cli.SetStdinIsTerminal(t, false)
	_, out, _ := run("uninstall")
	if !strings.Contains(out, "remove hook") || strings.ContainsRune(out, override) || !strings.Contains(out, `gone\`+`u202E`) {
		t.Errorf("output %q", out)
	}
}

func TestInstallConfirmation(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		terminal bool
		stdin    string
		code     int
		written  bool
	}{
		{"yes flag", []string{"--yes"}, false, "", cli.ExitOK, true},
		{"terminal y", nil, true, "y\n", cli.ExitOK, true},
		{"terminal YES", nil, true, "YES\n", cli.ExitOK, true},
		{"terminal n", nil, true, "n\n", cli.ExitFailed, false},
		{"terminal empty", nil, true, "\n", cli.ExitFailed, false},
		{"terminal eof", nil, true, "", cli.ExitFailed, false},
		{"terminal other", nil, true, "maybe\n", cli.ExitFailed, false},
		{"not a terminal", nil, false, "y\n", cli.ExitError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newClaudeHost(t)
			h.write(t, `{"a":1}`)
			cli.SetStdinIsTerminal(t, tt.terminal)
			code, out, errOut := runIn(tt.stdin, append([]string{"install"}, tt.args...)...)
			if code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", code, tt.code, out, errOut)
			}
			if got := strings.Contains(h.read(t), "PreToolUse"); got != tt.written {
				t.Errorf("written %v, want %v", got, tt.written)
			}
			if !tt.written && len(h.backups(t)) != 0 {
				t.Error("no backup without a change")
			}
			if tt.terminal && !strings.Contains(out, "Apply these changes? [y/N]") {
				t.Errorf("prompt missing: %q", out)
			}
			if tt.name == "not a terminal" && (!strings.Contains(errOut, "--yes") || !strings.Contains(errOut, "--print")) {
				t.Errorf("refusal must mention --yes and --print: %q", errOut)
			}
		})
	}
}

func TestInstallYesOutput(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{"a":1}`)
	code, out, errOut := run("install", "--yes")
	if code != cli.ExitOK {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	b := h.backups(t)
	if len(b) != 1 || !strings.Contains(out, "add hook") || !strings.Contains(out, "wrote "+h.settings) || !strings.Contains(out, "backup: "+b[0]) {
		t.Errorf("out %q backups %v", out, b)
	}
	if !json.Valid([]byte(h.read(t))) {
		t.Error("invalid JSON written")
	}
	if !strings.Contains(errOut, "created starter policy") {
		t.Errorf("starter notice missing: %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(h.root, "xdg", "agent-guard", "policy.yaml")); err != nil {
		t.Errorf("global policy not created: %v", err)
	}
}

func (h *claudeHost) policyPath() string {
	return filepath.Join(h.root, "xdg", "agent-guard", "policy.yaml")
}

func TestInstallInvalidPolicyWritesNothing(t *testing.T) {
	h := newClaudeHost(t)
	const original = `{"a":1}`
	h.write(t, original)
	if err := os.MkdirAll(filepath.Dir(h.policyPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.policyPath(), []byte("version: 1\nunknown: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("install", "--yes")
	if code != cli.ExitError || !strings.Contains(errOut, "policy error") || strings.Contains(out, "wrote") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if h.read(t) != original || len(h.backups(t)) != 0 {
		t.Errorf("settings must be untouched: %q", h.read(t))
	}
}

func TestInstallAlreadyInstalledCreatesStarterPolicy(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{}`)
	if code, _, _ := run("install", "--yes"); code != cli.ExitOK {
		t.Fatal("first install failed")
	}
	if err := os.Remove(h.policyPath()); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "already installed") || !strings.Contains(errOut, "created starter policy") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(h.policyPath()); err != nil {
		t.Errorf("starter policy not created: %v", err)
	}
}

func TestInstallPrintDoesNotLoadPolicy(t *testing.T) {
	h := newClaudeHost(t)
	if code, _, _ := run("install", "--print"); code != cli.ExitOK {
		t.Fatal("print failed")
	}
	if _, err := os.Stat(h.policyPath()); !os.IsNotExist(err) {
		t.Errorf("--print must not create the policy: %v", err)
	}
}

func TestInstallRemovesMisplacedEntryAndSaysSo(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"agent-guard hook claude"}]}]}}`)
	code, out, errOut := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "remove misplaced or duplicate hook") || !strings.Contains(out, "add hook") {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestInstallNewFile(t *testing.T) {
	h := newClaudeHost(t)
	code, out, _ := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "will be created") || !strings.Contains(out, "backup: none") || !h.exists() {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestInstallAlreadyInstalledDoesNotPrompt(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{}`)
	if code, _, _ := run("install", "--yes"); code != cli.ExitOK {
		t.Fatal("first install failed")
	}
	before := h.read(t)
	backups := len(h.backups(t))

	cli.SetStdinIsTerminal(t, false)
	code, out, _ := run("install")
	if code != cli.ExitOK || !strings.Contains(out, "already installed") || !strings.Contains(out, "nothing to change") {
		t.Errorf("exit %d out %q", code, out)
	}
	if h.read(t) != before || len(h.backups(t)) != backups {
		t.Error("an idempotent install wrote something")
	}
}

func TestInstallInvalidSettingsIsError(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{"a":1,}`)
	code, _, errOut := run("install", "--yes")
	if code != cli.ExitError || !strings.Contains(errOut, h.settings) || h.read(t) != `{"a":1,}` || len(h.backups(t)) != 0 {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}

func TestInstallUndetectedHarnessIsSkipped(t *testing.T) {
	h := newClaudeHost(t)
	if err := os.Remove(h.cfg); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "not found") || h.exists() {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestUninstall(t *testing.T) {
	h := newClaudeHost(t)
	original := `{"a":1}`
	h.write(t, original)
	if code, _, _ := run("install", "--yes"); code != cli.ExitOK {
		t.Fatal("install failed")
	}

	cli.SetStdinIsTerminal(t, false)
	if code, _, errOut := run("uninstall"); code != cli.ExitError || !strings.Contains(errOut, "--yes") {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
	cli.SetStdinIsTerminal(t, true)
	if code, _, _ := runIn("n\n", "uninstall"); code != cli.ExitFailed || !strings.Contains(h.read(t), "PreToolUse") {
		t.Errorf("a declined uninstall must not write")
	}

	code, out, _ := run("uninstall", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "remove hook") {
		t.Errorf("exit %d out %q", code, out)
	}
	if !json.Valid([]byte(h.read(t))) || strings.Contains(h.read(t), "hooks") {
		t.Errorf("hooks must be pruned: %q", h.read(t))
	}

	code, out, _ = run("uninstall", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, "not installed") {
		t.Errorf("exit %d out %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.root, "xdg", "agent-guard", "policy.yaml")); err != nil {
		t.Errorf("uninstall must keep the policy file: %v", err)
	}
}

func TestDoctor(t *testing.T) {
	h := newClaudeHost(t)
	code, out, _ := run("doctor")
	if code != cli.ExitFailed || !strings.Contains(out, "fail") || !strings.Contains(out, "agent-guard install") {
		t.Errorf("missing settings: exit %d out %q", code, out)
	}

	if code, _, _ := run("install", "--yes"); code != cli.ExitOK {
		t.Fatal("install failed")
	}
	code, out, _ = run("doctor")
	if code != cli.ExitOK || !strings.Contains(out, "0 fail") || !strings.Contains(out, "sample decision") {
		t.Errorf("healthy: exit %d out %q", code, out)
	}

	h.env.ClaudeVersion = func() (string, error) { return "2.1.0 (Claude Code)", nil }
	cli.SetHarnessEnv(t, h.env)
	code, out, _ = run("doctor")
	if code != cli.ExitOK || !strings.Contains(out, "warn") || !strings.Contains(out, "1 warn, 0 fail") {
		t.Errorf("warnings are allowed: exit %d out %q", code, out)
	}

	h.env.RunHook = func(string, []byte, string) harness.HookResult { return harness.HookResult{TimedOut: true} }
	cli.SetHarnessEnv(t, h.env)
	if code, out, _ := run("doctor"); code != cli.ExitFailed || !strings.Contains(out, "1 fail") {
		t.Errorf("failure: exit %d out %q", code, out)
	}
}

func TestDoctorNothingDetected(t *testing.T) {
	h := newClaudeHost(t)
	if err := os.Remove(h.cfg); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("doctor")
	if code != cli.ExitOK || !strings.Contains(out, "not found") || !strings.Contains(out, "no supported harness detected") {
		t.Errorf("exit %d out %q", code, out)
	}
	if h.exists() {
		t.Error("doctor must not write")
	}
}

func (h *claudeHost) codexFile() string {
	return filepath.Join(h.root, "codex-home", "hooks.json")
}

func (h *claudeHost) piFile() string {
	return filepath.Join(h.root, "pi-agent", "extensions", "agent-guard", "index.ts")
}

// detectAll makes Codex and pi detected too, by their directories.
func (h *claudeHost) detectAll(t *testing.T) {
	t.Helper()
	for _, dir := range []string{filepath.Dir(h.codexFile()), filepath.Join(h.root, "pi-agent")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDetectListsAllHarnesses(t *testing.T) {
	h := newClaudeHost(t)
	code, out, _ := run("detect")
	for _, row := range [][]string{{"claude", "found"}, {"codex", "not found"}, {"pi", "not found"}, {"codex", "not found", "none", h.codexFile()}, {"pi", "not found", "none", h.piFile()}} {
		if code != cli.ExitOK || !hasRow(out, row...) {
			t.Errorf("exit %d out %q lacks row %q", code, out, row)
		}
	}
	h.detectAll(t)
	if _, out, _ := run("detect", "--harness", "codex,pi"); !hasRow(out, "codex", "found") || !hasRow(out, "pi", "found") || strings.Contains(out, "claude") {
		t.Errorf("out %q", out)
	}
}

func TestInstallAgentFlag(t *testing.T) {
	h := newClaudeHost(t)
	h.detectAll(t)
	for _, bad := range []string{"a b", "x;y", "$(id)"} {
		if code, _, errOut := run("install", "--yes", "--agent", bad); code != cli.ExitError || !strings.Contains(errOut, "invalid agent name") {
			t.Errorf("%q: exit %d stderr %q", bad, code, errOut)
		}
	}
	if h.exists() {
		t.Error("an invalid agent name must write nothing")
	}

	code, out, errOut := run("install", "--yes", "--agent", "implementer")
	if code != cli.ExitOK {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	for _, want := range []string{"claude: --agent ignored", "pi: --agent ignored"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr %q lacks %q", errOut, want)
		}
	}
	if strings.Contains(errOut, "codex: --agent ignored") {
		t.Errorf("codex takes --agent: %q", errOut)
	}
	for _, want := range []string{"codex: note: Codex runs a hook only after it is reviewed and trusted with /hooks", "pi: note: run /reload in pi", "add extension: " + h.piFile(), "wrote " + h.piFile() + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q lacks %q", out, want)
		}
	}
	if strings.Contains(out, "claude: note") {
		t.Errorf("claude has no note: %q", out)
	}
	codex, err := os.ReadFile(h.codexFile())
	if err != nil || !strings.HasSuffix(gjsonCommand(t, codex), "exec agent-guard hook codex --agent implementer") {
		t.Errorf("codex hooks %s %v", codex, err)
	}
	if strings.Contains(h.read(t), "--agent") {
		t.Errorf("claude must not get --agent: %s", h.read(t))
	}

	code, out, _ = run("install", "--yes", "--harness", "codex", "--agent", "reviewer")
	if code != cli.ExitOK || !strings.Contains(out, "update hook") || !strings.Contains(out, "codex: note") {
		t.Errorf("agent change: exit %d out %q", code, out)
	}
	code, out, _ = run("install", "--yes", "--harness", "codex", "--agent", "reviewer")
	if code != cli.ExitOK || !strings.Contains(out, "already installed") || strings.Contains(out, "note") {
		t.Errorf("idempotent: exit %d out %q", code, out)
	}
}

func gjsonCommand(t *testing.T, data []byte) string {
	t.Helper()
	var doc struct {
		Hooks struct {
			PreToolUse []struct {
				Hooks []struct{ Command string }
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Hooks.PreToolUse) != 1 || len(doc.Hooks.PreToolUse[0].Hooks) != 1 {
		t.Fatalf("shape %s: %v", data, err)
	}
	return doc.Hooks.PreToolUse[0].Hooks[0].Command
}

func TestInstallPrintPi(t *testing.T) {
	h := newClaudeHost(t)
	code, out, errOut := run("install", "--print", "--harness", "pi")
	if code != cli.ExitOK || !strings.HasPrefix(out, "// agent-guard pi extension.") || !strings.Contains(out, `pi.on("tool_call"`) || errOut != "" {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(h.piFile()); !os.IsNotExist(err) {
		t.Error("--print must not write")
	}
}

func TestUninstallPiAndCodex(t *testing.T) {
	h := newClaudeHost(t)
	h.detectAll(t)
	if code, _, errOut := run("install", "--yes"); code != cli.ExitOK {
		t.Fatalf("install: %q", errOut)
	}
	code, out, _ := run("uninstall", "--yes", "--harness", "pi,codex")
	for _, want := range []string{"remove extension: " + h.piFile(), "removed " + h.piFile(), "pi: note: run /reload", "remove hook"} {
		if code != cli.ExitOK || !strings.Contains(out, want) {
			t.Errorf("exit %d out %q lacks %q", code, out, want)
		}
	}
	if strings.Contains(out, "codex: note") {
		t.Errorf("no trust note on uninstall: %q", out)
	}
	if _, err := os.Stat(filepath.Dir(h.piFile())); !os.IsNotExist(err) {
		t.Errorf("extension directory left: %v", err)
	}
}

func TestDoctorAllHarnesses(t *testing.T) {
	h := newClaudeHost(t)
	h.detectAll(t)
	if code, _, errOut := run("install", "--yes"); code != cli.ExitOK {
		t.Fatalf("install: %q", errOut)
	}
	code, out, _ := run("doctor")
	sections := strings.Split(strings.TrimSpace(out), "\n\n")
	if code != cli.ExitOK || len(sections) != 4 {
		t.Fatalf("exit %d, want three harness sections and a summary: %q", code, out)
	}
	for i, want := range []struct{ heading, row string }{
		{"claude", "sample decision"}, {"codex", "hook trust"}, {"pi", "extension loaded"},
	} {
		if !strings.HasPrefix(sections[i], want.heading+"\n") || !strings.Contains(sections[i], want.row) {
			t.Errorf("section %d %q lacks heading %q or row %q", i, sections[i], want.heading, want.row)
		}
	}
	for _, row := range [][]string{{"warn", "hook failure"}, {"warn", "hook trust"}, {"ok", "sample decision"}} {
		if !hasRow(sections[1], row...) {
			t.Errorf("codex section %q lacks row %q", sections[1], row)
		}
	}
	if !hasRow(sections[2], "warn", "extension loaded") || !hasRow(sections[2], "ok", "sample decision") || sections[3] != "17 ok, 3 warn, 0 fail" {
		t.Errorf("pi section %q, summary %q", sections[2], sections[3])
	}
}

func TestInstallLeavesOtherHooksInCLI(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[`+otherHook+`]}}`)
	if code, _, errOut := run("install", "--yes"); code != cli.ExitOK {
		t.Fatalf("exit %d stderr %q", code, errOut)
	}
	if !strings.Contains(h.read(t), otherHook) {
		t.Errorf("other hook lost: %s", h.read(t))
	}
}
