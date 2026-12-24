package harness_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	guardName    = "agent-guard"
	settingsName = "settings.json"
	backupMark   = ".agent-guard-backup-"
	legacyBare   = "agent-guard hook claude"
	missingFmt   = "agent-guard fallback, printed only if the binary is missing: %s not found, so shell commands are blocked. Tell the user to reinstall agent-guard or remove its hook from the Claude Code settings."
	bareCommand  = "command -v agent-guard >/dev/null 2>&1 || { printf '%s\\n' 'agent-guard fallback, printed only if the binary is missing: agent-guard on PATH not found, so shell commands are blocked. Tell the user to reinstall agent-guard or remove its hook from the Claude Code settings.' >&2; exit 2; }; exec agent-guard hook claude"
	// previousMessageCommand is the wrapper as the version before the fallback wording change wrote it.
	previousMessageCommand = "command -v agent-guard >/dev/null 2>&1 || { printf '%s\\n' 'agent-guard: binary not found at agent-guard on PATH, so every shell command is blocked. Do not retry. Tell the user to reinstall agent-guard or remove its hook from the Claude Code settings.' >&2; exit 2; }; exec agent-guard hook claude"
	// echoCommand is the wrapper as earlier versions wrote it.
	echoCommand = "command -v agent-guard >/dev/null 2>&1 || { echo 'agent-guard: binary not found at agent-guard on PATH, so every shell command is blocked. Do not retry. Tell the user to reinstall agent-guard or remove its hook from the Claude Code settings.' >&2; exit 2; }; exec agent-guard hook claude"
)

// absoluteCommand is the wrapper for a path that needs no quoting.
func absoluteCommand(path string) string {
	return "[ -x " + path + " ] || { printf '%s\\n' '" + fmt.Sprintf(missingFmt, path) + "' >&2; exit 2; }; exec " + path + " hook claude"
}

// host is a sandbox: HOME, XDG_CONFIG_HOME, CLAUDE_CONFIG_DIR, CODEX_HOME and PI_CODING_AGENT_DIR all point inside a temp directory.
type host struct {
	root     string
	cfg      string
	settings string
	exe      string
	env      harness.Env
	clock    time.Time
}

func newHost(t *testing.T) *host {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &host{root: root, clock: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	h.cfg = filepath.Join(root, "claude-config")
	h.settings = filepath.Join(h.cfg, settingsName)
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "xdg"))
	t.Setenv("CLAUDE_CONFIG_DIR", h.cfg)
	t.Setenv("CODEX_HOME", filepath.Join(root, "codex-home"))
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(root, "pi-agent"))

	h.exe = filepath.Join(root, "bin", guardName)
	h.writeFile(t, h.exe, "#!/bin/sh\n", 0o755)
	h.env = harness.Env{
		LookPath: func(name string) (string, error) {
			if name == guardName {
				return h.exe, nil
			}
			return "", exec.ErrNotFound
		},
		Executable: func() (string, error) { return h.exe, nil },
		Now: func() time.Time {
			h.clock = h.clock.Add(time.Second)
			return h.clock
		},
		ClaudeVersion: func() (string, error) { return "2.1.300 (Claude Code)\n", nil },
		RunHook:       func(string, []byte, string) harness.HookResult { return harness.HookResult{} },
		LoadPolicy:    func() error { return nil },
	}
	return h
}

func (h *host) writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func (h *host) write(t *testing.T, content string) {
	t.Helper()
	h.writeFile(t, h.settings, content, 0o644)
}

func (h *host) read(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(h.settings)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func claudeHarness(t *testing.T) harness.Harness {
	t.Helper()
	hs, err := harness.Select([]string{hook.HarnessClaude})
	if err != nil || len(hs) != 1 {
		t.Fatalf("select: %v", err)
	}
	return hs[0]
}

func (h *host) plan(t *testing.T, install bool) (harness.Plan, error) {
	t.Helper()
	c := claudeHarness(t)
	if install {
		return c.PlanInstall(h.env)
	}
	return c.PlanUninstall(h.env)
}

// run plans and applies, returning the plan and the backup path.
func (h *host) run(t *testing.T, install bool) (harness.Plan, string) {
	t.Helper()
	p, err := h.plan(t, install)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := p.Apply(h.env.Now())
	if err != nil {
		t.Fatal(err)
	}
	return p, backup
}

func (h *host) backups(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, settingsName+backupMark+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sameJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("invalid JSON %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("got %s\nwant %s", got, want)
	}
}

func ownCount(t *testing.T, content string) int {
	t.Helper()
	n := 0
	gjson.Get(content, "hooks.PreToolUse").ForEach(func(_, g gjson.Result) bool {
		g.Get("hooks").ForEach(func(_, e gjson.Result) bool {
			if strings.Contains(e.Get("command").String(), guardName) {
				n++
			}
			return true
		})
		return true
	})
	return n
}

const (
	otherBashGroup = `{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/bin/other-guard"}]}`
	otherEditGroup = `{"matcher":"Edit","hooks":[{"type":"command","command":"fmt"}]}`
)

func TestDetectSignals(t *testing.T) {
	c := claudeHarness(t)
	tests := []struct {
		name   string
		setup  func(h *host, t *testing.T)
		found  bool
		signal string
	}{
		{"none", func(*host, *testing.T) {}, false, "none"},
		{"path", func(h *host, _ *testing.T) {
			h.env.LookPath = func(string) (string, error) { return "/x/claude", nil }
		}, true, "PATH"},
		{"local bin", func(h *host, t *testing.T) {
			h.writeFile(t, filepath.Join(h.root, "home", ".local", "bin", "claude"), "", 0o755)
		}, true, ".local/bin/claude"},
		{"config dir", func(h *host, t *testing.T) {
			if err := os.MkdirAll(h.cfg, 0o755); err != nil {
				t.Fatal(err)
			}
		}, true, "config directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			if tt.name != "path" {
				h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
			}
			tt.setup(h, t)
			det := c.Detect(h.env)
			if det.Found != tt.found || !strings.Contains(det.Signal, tt.signal) || det.SettingsPath != h.settings {
				t.Errorf("got %+v", det)
			}
		})
	}
}

func TestSelect(t *testing.T) {
	if _, err := harness.Select([]string{"nope"}); err == nil || !strings.Contains(err.Error(), hook.HarnessClaude) {
		t.Errorf("unknown name must list the supported ones: %v", err)
	}
	if hs, err := harness.Select(nil); err != nil || len(hs) != len(harness.Names()) || len(hs) != 3 {
		t.Errorf("default selects all: %v %v", hs, err)
	}
	if hs, err := harness.Select([]string{"claude", "claude"}); err != nil || len(hs) != 1 {
		t.Errorf("duplicates collapse: %v %v", hs, err)
	}
}

func TestSnippet(t *testing.T) {
	h := newHost(t)
	s, err := claudeHarness(t).Snippet(h.env)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":` + mustJSON(t, bareCommand) + `,"timeout":10,"onFailure":"block"}]}]}}`
	sameJSON(t, s, want)
	if !strings.Contains(s, "\n  ") {
		t.Errorf("snippet must be indented: %q", s)
	}
	if _, err := os.Stat(h.cfg); !os.IsNotExist(err) {
		t.Error("snippet must not touch the config directory")
	}
}

func TestInstallMissingFile(t *testing.T) {
	h := newHost(t)
	p, backup := h.run(t, true)
	if p.Change != harness.ChangeAdd || !p.Created || backup != "" {
		t.Errorf("plan %+v backup %q", p, backup)
	}
	snippet, err := claudeHarness(t).Snippet(h.env)
	if err != nil || h.read(t) != snippet {
		t.Errorf("content %q want %q (%v)", h.read(t), snippet, err)
	}
	if info, err := os.Stat(h.settings); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("file mode %v %v", info, err)
	}
	if info, err := os.Stat(h.cfg); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("dir mode %v %v", info, err)
	}
}

func TestInstallKeepsUnrelatedBytes(t *testing.T) {
	const original = "{\n\t\"b\":   1 ,\n\t\"a\": {\"x\":[1, 2,\n\t   3]},\n  \"model\"  :  \"opus\"\n}\n"
	h := newHost(t)
	h.write(t, original)
	h.run(t, true)
	got := h.read(t)

	// The new key goes in right before the closing brace; every original byte before it survives.
	if !strings.HasPrefix(got, strings.TrimSuffix(strings.TrimSpace(original), "}")) || !strings.HasSuffix(got, "}\n") {
		t.Errorf("unrelated bytes changed:\n%s", got)
	}
	stripped, err := sjson.Delete(got, "hooks")
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, stripped, original)
	if ownCount(t, got) != 1 {
		t.Errorf("want one own entry: %s", got)
	}
	if len(h.backups(t, h.cfg)) != 1 {
		t.Error("want one backup")
	}
}

func TestInstallEmptyObject(t *testing.T) {
	h := newHost(t)
	h.write(t, "{}")
	h.run(t, true)
	if ownCount(t, h.read(t)) != 1 {
		t.Errorf("got %s", h.read(t))
	}
}

func TestInstallLeavesOtherHooks(t *testing.T) {
	original := `{"hooks":{"PostToolUse":[{"hooks":[{"type":"command","command":"x"}]}],"PreToolUse":[` + otherBashGroup + `,` + otherEditGroup + `]},"k":1}`
	h := newHost(t)
	h.write(t, original)
	h.run(t, true)
	got := h.read(t)
	pre := gjson.Get(got, "hooks.PreToolUse").Array()
	if len(pre) != 3 || pre[0].Raw != otherBashGroup || pre[1].Raw != otherEditGroup {
		t.Fatalf("other groups must be untouched: %s", got)
	}
	if pre[2].Get("matcher").String() != "Bash" || ownCount(t, got) != 1 {
		t.Errorf("own entry must be a new group: %s", pre[2].Raw)
	}
	if gjson.Get(got, "hooks.PostToolUse").Raw != gjson.Get(original, "hooks.PostToolUse").Raw {
		t.Error("PostToolUse changed")
	}
}

func TestInstallAddsPreToolUseToExistingHooks(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"Stop":[]}}`)
	h.run(t, true)
	if gjson.Get(h.read(t), "hooks.Stop").Raw != "[]" || ownCount(t, h.read(t)) != 1 {
		t.Errorf("got %s", h.read(t))
	}
}

func TestInstallUpdatesOutdatedEntryInPlace(t *testing.T) {
	const original = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/old/agent-guard hook claude","timeout":3,"extra":true},{"type":"command","command":"other"}]}]}}`
	h := newHost(t)
	h.write(t, original)
	p, backup := h.run(t, true)
	if p.Change != harness.ChangeUpdate || p.Old == p.New || p.Old == "" {
		t.Errorf("plan %+v", p)
	}
	got := h.read(t)
	entry := gjson.Get(got, "hooks.PreToolUse.0.hooks.0")
	if entry.Get("command").String() != bareCommand || entry.Get("timeout").Int() != 10 || entry.Get("onFailure").String() != "block" || !entry.Get("extra").Bool() {
		t.Errorf("entry %s", entry.Raw)
	}
	if gjson.Get(got, "hooks.PreToolUse.0.hooks.1.command").String() != "other" || len(gjson.Get(got, "hooks.PreToolUse").Array()) != 1 {
		t.Errorf("neighbours changed: %s", got)
	}
	if b := h.backups(t, h.cfg); len(b) != 1 || b[0] != backup {
		t.Errorf("backups %v want %s", b, backup)
	}
	if data, _ := os.ReadFile(backup); string(data) != original {
		t.Errorf("backup content %q", data)
	}
}

func TestInstallCollapsesDuplicates(t *testing.T) {
	const original = `{"hooks":{"PreToolUse":[` +
		`{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude"},{"type":"command","command":"keep"}]},` +
		`{"matcher":"Bash","hooks":[{"type":"command","command":"'/a b/agent-guard' hook claude"}]},` +
		`{"matcher":"Bash","hooks":[{"type":"command","command":"/x/agent-guard hook claude"}]}]}}`
	h := newHost(t)
	h.write(t, original)
	p, _ := h.run(t, true)
	if len(p.Removed) != 2 {
		t.Errorf("removed %v", p.Removed)
	}
	got := h.read(t)
	if ownCount(t, got) != 1 || len(gjson.Get(got, "hooks.PreToolUse").Array()) != 1 {
		t.Errorf("got %s", got)
	}
	if gjson.Get(got, "hooks.PreToolUse.0.hooks.1.command").String() != "keep" {
		t.Errorf("neighbour lost: %s", got)
	}
}

func TestInstallAlreadyInstalledWritesNothing(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"a":1}`)
	h.run(t, true)
	first := h.read(t)
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(h.settings, old, old); err != nil {
		t.Fatal(err)
	}
	backupsBefore := len(h.backups(t, h.cfg))

	p, backup := h.run(t, true)
	if p.Change != harness.ChangeNone || backup != "" {
		t.Errorf("plan %+v backup %q", p, backup)
	}
	info, err := os.Stat(h.settings)
	if err != nil || !info.ModTime().Equal(old) || h.read(t) != first {
		t.Error("file was rewritten")
	}
	if len(h.backups(t, h.cfg)) != backupsBefore {
		t.Error("a backup was made without a change")
	}
}

func TestInvalidFilesAreErrors(t *testing.T) {
	cases := map[string]string{
		"truncated":        `{`,
		"comment":          "// c\n{}",
		"trailing comma":   `{"a":1,}`,
		"empty":            ``,
		"array root":       `[]`,
		"hooks array":      `{"hooks":[]}`,
		"hooks null":       `{"hooks":null}`,
		"PreToolUse obj":   `{"hooks":{"PreToolUse":{}}}`,
		"PreToolUse null":  `{"hooks":{"PreToolUse":null}}`,
		"PreToolUse count": `{"hooks":{"PreToolUse":3}}`,
	}
	for name, content := range cases {
		for _, install := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				h := newHost(t)
				h.write(t, content)
				_, err := h.plan(t, install)
				if err == nil || !strings.Contains(err.Error(), h.settings) {
					t.Errorf("want an error naming the file, got %v", err)
				}
				if h.read(t) != content || len(h.backups(t, h.cfg)) != 0 {
					t.Error("file must be unchanged")
				}
			})
		}
	}
}

func TestInstallThroughSymlink(t *testing.T) {
	h := newHost(t)
	real := filepath.Join(h.root, "dotfiles", "claude-settings.json")
	h.writeFile(t, real, `{"a":1}`, 0o644)
	if err := os.MkdirAll(h.cfg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, h.settings); err != nil {
		t.Fatal(err)
	}

	p, backup := h.run(t, true)
	if p.Target != real || p.Path != h.settings {
		t.Errorf("plan paths %+v", p)
	}
	if info, err := os.Lstat(h.settings); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link must stay a link")
	}
	data, _ := os.ReadFile(real)
	if ownCount(t, string(data)) != 1 {
		t.Errorf("target not updated: %s", data)
	}
	if filepath.Dir(backup) != filepath.Dir(real) || !strings.HasPrefix(filepath.Base(backup), "claude-settings.json"+backupMark) {
		t.Errorf("backup %s must sit next to the target", backup)
	}
	if got, _ := os.ReadFile(backup); string(got) != `{"a":1}` {
		t.Errorf("backup content %q", got)
	}
	if len(h.backups(t, h.cfg)) != 0 {
		t.Error("no backup may be created next to the link")
	}
}

func TestInstallPreservesMode(t *testing.T) {
	h := newHost(t)
	h.writeFile(t, h.settings, `{}`, 0o600)
	_, backup := h.run(t, true)
	for _, path := range []string{h.settings, backup} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v %v", path, info, err)
		}
	}
}

func TestInstallTwiceIsIdempotent(t *testing.T) {
	h := newHost(t)
	h.write(t, "{\n  \"a\": 1\n}\n")
	h.run(t, true)
	first := h.read(t)
	h.run(t, true)
	if h.read(t) != first {
		t.Error("second install changed the file")
	}
}

func TestBackupNameCollisionGetsSuffix(t *testing.T) {
	h := newHost(t)
	h.write(t, `{}`)
	p, err := h.plan(t, true)
	if err != nil {
		t.Fatal(err)
	}
	at := h.clock
	b1, err := p.Apply(at)
	if err != nil {
		t.Fatal(err)
	}
	p, _ = h.plan(t, false)
	b2, err := p.Apply(at)
	if err != nil || b1 == b2 {
		t.Errorf("backups %q %q (%v)", b1, b2, err)
	}
}

func TestRoundTrip(t *testing.T) {
	// Containers that were empty before install go away with the entry, as uninstall prunes empty parents.
	tests := []struct{ name, original, want string }{
		{"no hooks", `{"model":"opus","a":{"b":[1,2]}}`, `{"model":"opus","a":{"b":[1,2]}}`},
		{"empty hooks", `{"model":"opus","hooks":{}}`, `{"model":"opus"}`},
		{"empty PreToolUse", `{"hooks":{"PreToolUse":[]}}`, `{}`},
		{"other hooks", `{"hooks":{"PreToolUse":[` + otherBashGroup + `,` + otherEditGroup + `],"Stop":[]},"k":1}`, ""},
		{"other events", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			h.write(t, tt.original)
			h.run(t, true)
			p, _ := h.run(t, false)
			if p.Change != harness.ChangeRemove || len(p.Removed) != 1 {
				t.Errorf("plan %+v", p)
			}
			want := tt.want
			if want == "" {
				want = tt.original
			}
			sameJSON(t, h.read(t), want)
		})
	}
}

func TestUninstallNothingInstalled(t *testing.T) {
	h := newHost(t)
	if p, err := h.plan(t, false); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("missing file: %+v %v", p, err)
	}
	h.write(t, `{"hooks":{"PreToolUse":[`+otherBashGroup+`]}}`)
	p, backup := h.run(t, false)
	if p.Change != harness.ChangeNone || backup != "" || len(h.backups(t, h.cfg)) != 0 {
		t.Errorf("plan %+v backup %q", p, backup)
	}
}

func TestUninstallKeepsNeighboursInGroup(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"keep"},{"type":"command","command":"agent-guard hook claude"}]}]}}`)
	h.run(t, false)
	sameJSON(t, h.read(t), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"keep"}]}]}}`)
}

func TestHookCommandSelection(t *testing.T) {
	c := claudeHarness(t)
	command := func(h *host) string {
		t.Helper()
		s, err := c.Snippet(h.env)
		if err != nil {
			t.Fatal(err)
		}
		return gjson.Get(s, "hooks.PreToolUse.0.hooks.0.command").String()
	}

	h := newHost(t)
	if got := command(h); got != bareCommand {
		t.Errorf("same file on PATH: %q", got)
	}

	link := filepath.Join(h.root, "linkbin", guardName)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.exe, link); err != nil {
		t.Fatal(err)
	}
	h.env.LookPath = func(string) (string, error) { return link, nil }
	if got := command(h); got != bareCommand {
		t.Errorf("symlink to the same file: %q", got)
	}

	other := filepath.Join(h.root, "other", guardName)
	h.writeFile(t, other, "#!/bin/sh\n", 0o755)
	h.env.LookPath = func(string) (string, error) { return other, nil }
	if got := command(h); got != absoluteCommand(h.exe) {
		t.Errorf("different file on PATH: %q", got)
	}

	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if got := command(h); got != absoluteCommand(h.exe) {
		t.Errorf("not on PATH: %q", got)
	}
}

func TestPathWithSpaceIsQuotedAndRecognized(t *testing.T) {
	h := newHost(t)
	h.exe = filepath.Join(h.root, "my bin", "it's", guardName)
	h.writeFile(t, h.exe, "#!/bin/sh\n", 0o755)
	h.env.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	h.write(t, `{}`)
	h.run(t, true)

	command := gjson.Get(h.read(t), "hooks.PreToolUse.0.hooks.0.command").String()
	if !strings.HasPrefix(command, "[ -x '") || !strings.Contains(command, `'\''`) || !strings.HasSuffix(command, "' hook claude") {
		t.Errorf("command %q", command)
	}
	if p, err := h.plan(t, true); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("the quoted entry must be recognized: %+v %v", p, err)
	}
	p, _ := h.run(t, false)
	if p.Change != harness.ChangeRemove {
		t.Errorf("uninstall must remove the quoted entry: %+v", p)
	}
}

func TestOnlyExactOwnCommandsAreOwn(t *testing.T) {
	for _, command := range []string{
		"agent-guard hook claude --extra",
		"agent-guard hook codex",
		"my-agent-guard hook claude",
		"agent-guard hook claude; rm -rf x",
		"$HOME/bin/agent-guard hook claude",
		"agent-guard check",
		"agent-guard\nhook\nclaude",
		"agent-guard\r\nhook claude",
		"echo hi; exec agent-guard hook claude",
		"[ -x /bin/true ] || exit 2; exec other-program hook claude",
		"[ -x /bin/true ] || exit 2; exec agent-guard hook codex",
		"true; exec agent-guard hook claude",
		"exec agent-guard hook claude",
	} {
		h := newHost(t)
		original := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":` + mustJSON(t, command) + `}]}]}}`
		h.write(t, original)
		p, err := h.plan(t, false)
		if err != nil || p.Change != harness.ChangeNone {
			t.Errorf("%q must not be ours: %+v %v", command, p, err)
		}
	}
}

const ownEntryJSON = `{"type":"command","command":"agent-guard hook claude","timeout":10,"onFailure":"block"}`

func TestInstallDecidesByMatcher(t *testing.T) {
	foreign := `{"type":"command","command":"foreign"}`
	tests := []struct {
		name     string
		original string
		removed  int
		groups   int
	}{
		{"edit before bash", `{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[` + ownEntryJSON + `]},{"matcher":"Bash","hooks":[` + ownEntryJSON + `]}]}}`, 1, 1},
		{"only star", `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[` + ownEntryJSON + `]}]}}`, 1, 1},
		{"only read", `{"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[` + ownEntryJSON + `]}]}}`, 1, 1},
		{"foreign survives", `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[` + foreign + `,` + ownEntryJSON + `]}]}}`, 1, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			h.write(t, tt.original)
			p, _ := h.run(t, true)
			if len(p.Removed) != tt.removed {
				t.Errorf("removed %v", p.Removed)
			}
			got := h.read(t)
			groups := gjson.Get(got, "hooks.PreToolUse").Array()
			if len(groups) != tt.groups || ownCount(t, got) != 1 {
				t.Fatalf("got %s", got)
			}
			var bashOwn int
			for _, g := range groups {
				hasOwn := g.Get("hooks.#(command==" + mustJSON(t, bareCommand) + ")").Exists()
				if g.Get("matcher").String() == "Bash" && hasOwn {
					bashOwn++
				}
				if g.Get("matcher").String() != "Bash" && hasOwn {
					t.Errorf("own entry left under another matcher: %s", g.Raw)
				}
			}
			if bashOwn != 1 {
				t.Errorf("want one own entry under Bash: %s", got)
			}
			if strings.Contains(tt.name, "foreign") && !strings.Contains(got, foreign) {
				t.Errorf("foreign hook lost: %s", got)
			}
			wantStatus(t, diagnose(t, h), checkEntry, harness.StatusOK)
			if again, err := h.plan(t, true); err != nil || again.Change != harness.ChangeNone {
				t.Errorf("second install must be a no-op: %+v %v", again, err)
			}
		})
	}
}

func TestUninstallRemovesEntryUnderAnyMatcher(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[`+ownEntryJSON+`]}]}}`)
	if p, _ := h.run(t, false); p.Change != harness.ChangeRemove {
		t.Errorf("plan %+v", p)
	}
	if ownCount(t, h.read(t)) != 0 {
		t.Errorf("got %s", h.read(t))
	}
}

func TestRenamedExecutableIsRecognized(t *testing.T) {
	h := newHost(t)
	h.exe = filepath.Join(h.root, "bin", "agent-guard_darwin_arm64")
	h.writeFile(t, h.exe, "#!/bin/sh\n", 0o755)
	h.env.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	h.write(t, `{}`)
	h.run(t, true)
	first := h.read(t)
	if !strings.Contains(first, "agent-guard_darwin_arm64") {
		t.Fatalf("absolute path form expected: %s", first)
	}
	if p, _ := h.run(t, true); p.Change != harness.ChangeNone || h.read(t) != first {
		t.Errorf("second install must be a no-op: %+v", p)
	}
	if p, _ := h.run(t, false); p.Change != harness.ChangeRemove || ownCount(t, h.read(t)) != 0 {
		t.Errorf("uninstall must remove it: %+v %s", p, h.read(t))
	}
}

func TestApplyDetectsChangedFile(t *testing.T) {
	tests := []struct {
		name    string
		initial string
		exists  bool
		change  func(h *host, t *testing.T)
		want    string
	}{
		{"content changed", `{"a":1}`, true, func(h *host, t *testing.T) { h.write(t, `{"a":2}`) }, `{"a":2}`},
		{"file appeared", "", false, func(h *host, t *testing.T) { h.write(t, `{"b":1}`) }, `{"b":1}`},
		{"file disappeared", `{"a":1}`, true, func(h *host, t *testing.T) {
			if err := os.Remove(h.settings); err != nil {
				t.Fatal(err)
			}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			if tt.exists {
				h.write(t, tt.initial)
			}
			p, err := h.plan(t, true)
			if err != nil {
				t.Fatal(err)
			}
			tt.change(h, t)
			backup, err := p.Apply(h.env.Now())
			if !errors.Is(err, harness.ErrChanged) || backup != "" {
				t.Fatalf("err %v backup %q", err, backup)
			}
			if !strings.Contains(err.Error(), "run the command again") {
				t.Errorf("message %q", err)
			}
			data, rerr := os.ReadFile(h.settings)
			switch {
			case tt.want == "" && !os.IsNotExist(rerr):
				t.Errorf("file must stay absent: %q %v", data, rerr)
			case tt.want != "" && string(data) != tt.want:
				t.Errorf("file must be left as found: %q", data)
			}
			if len(h.backups(t, h.cfg)) != 0 {
				t.Error("no backup may be written")
			}
		})
	}
}

func TestDuplicateKeysAreErrors(t *testing.T) {
	cases := map[string]string{
		"hooks":      `{"hooks":{"PreToolUse":[]},"hooks":{}}`,
		"PreToolUse": `{"hooks":{"PreToolUse":[],"PreToolUse":[]}}`,
	}
	for key, content := range cases {
		t.Run(key, func(t *testing.T) {
			for _, install := range []bool{true, false} {
				h := newHost(t)
				h.write(t, content)
				_, err := h.plan(t, install)
				if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), h.settings) {
					t.Errorf("install %v: want an error naming the key and the file, got %v", install, err)
				}
				if h.read(t) != content || len(h.backups(t, h.cfg)) != 0 {
					t.Error("file must be unchanged")
				}
			}
			h := newHost(t)
			h.write(t, content)
			wantStatus(t, diagnose(t, h), checkSettings, harness.StatusFail)
		})
	}
}

func mustJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
