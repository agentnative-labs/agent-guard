package harness_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/agentnative-labs/agent-guard/internal/harness"
)

const (
	stubFmt      = "#!/bin/sh\necho \"args:$*\"\nread line\necho \"stdin:$line\"\nexit %d\n"
	stubPayload  = "payload\n"
	stubWantFmt  = "args:hook claude\nstdin:payload\n"
	exitBlock    = 2
	exitOther    = 7
	bareLocation = "agent-guard on PATH"
)

// commandOf is the hook command the host would install.
func commandOf(t *testing.T, h *host) string {
	t.Helper()
	s, err := claudeHarness(t).Snippet(h.env)
	if err != nil {
		t.Fatal(err)
	}
	return gjson.Get(s, "hooks.PreToolUse.0.hooks.0.command").String()
}

// runShell runs command through the real sh; a nil env inherits the test environment.
func runShell(t *testing.T, command, stdin string, env []string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command("sh", "-c", command)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errOut.String()
}

type wrapperCase struct {
	name string
	dir  string
	bare bool
}

// wrapperCases name a directory under the host root.
var wrapperCases = []wrapperCase{
	{"bare", "bin", true},
	{"simple path", "simple", false},
	{"path with space", "my bin", false},
	{"path with single quote", "it's", false},
	{"path with backslash", `back\nslash`, false},
}

// stubHost points the host at an executable stub that exits with code and returns its directory.
func stubHost(t *testing.T, h *host, c wrapperCase, code int) string {
	t.Helper()
	dir := filepath.Join(h.root, c.dir)
	h.exe = filepath.Join(dir, guardName)
	h.writeFile(t, h.exe, fmt.Sprintf(stubFmt, code), 0o755)
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if c.bare {
		h.env.LookPath = func(string) (string, error) { return h.exe, nil }
	}
	return dir
}

func TestHookCommandParsesBackAsOwnEntry(t *testing.T) {
	for _, c := range wrapperCases {
		t.Run(c.name, func(t *testing.T) {
			h := newHost(t)
			stubHost(t, h, c, 0)
			h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, commandOf(t, h))+`}]}]}}`)
			if p, err := h.plan(t, true); err != nil || p.Change != harness.ChangeUpdate {
				t.Errorf("the entry must be recognized and completed with timeout and onFailure: %+v %v", p, err)
			}
			if p, err := h.plan(t, false); err != nil || p.Change != harness.ChangeRemove || len(p.Removed) != 1 {
				t.Errorf("uninstall must remove it: %+v %v", p, err)
			}
		})
	}
}

func TestHookCommandRunsThroughShell(t *testing.T) {
	for _, c := range wrapperCases {
		t.Run(c.name, func(t *testing.T) {
			for _, code := range []int{0, exitBlock, exitOther} {
				h := newHost(t)
				dir := stubHost(t, h, c, code)
				var env []string
				if c.bare {
					env = []string{"PATH=" + dir}
				}
				got, out, errOut := runShell(t, commandOf(t, h), stubPayload, env)
				if got != code || out != stubWantFmt || errOut != "" {
					t.Errorf("stub exit %d: got exit %d stdout %q stderr %q", code, got, out, errOut)
				}
			}
		})
	}
}

func TestHookCommandMissingBinaryTellsTheModel(t *testing.T) {
	for _, c := range wrapperCases {
		t.Run(c.name, func(t *testing.T) {
			h := newHost(t)
			stubHost(t, h, c, 0)
			command := commandOf(t, h)
			location, env := h.exe, []string(nil)
			if c.bare {
				location, env = bareLocation, []string{"PATH=" + t.TempDir()}
			} else if err := os.Remove(h.exe); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := runShell(t, command, stubPayload, env)
			if code != exitBlock || out != "" || !strings.Contains(errOut, fmt.Sprintf(missingFmt, location)) {
				t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
			}
		})
	}
}

func TestInstallOverLegacyEntryUpdatesInPlace(t *testing.T) {
	const original = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude","timeout":10,"onFailure":"block"}]}]}}`
	h := newHost(t)
	h.write(t, original)
	p, backup := h.run(t, true)
	if p.Change != harness.ChangeUpdate || !strings.Contains(p.Old, legacyBare) || !strings.Contains(p.New, "exec agent-guard hook claude") {
		t.Errorf("plan %+v", p)
	}
	if b := h.backups(t, h.cfg); len(b) != 1 || b[0] != backup {
		t.Errorf("backups %v want %s", b, backup)
	}
	got := h.read(t)
	if gjson.Get(got, "hooks.PreToolUse.0.hooks.0.command").String() != bareCommand || len(gjson.Get(got, "hooks.PreToolUse").Array()) != 1 {
		t.Errorf("got %s", got)
	}
	if again, _ := h.plan(t, true); again.Change != harness.ChangeNone {
		t.Errorf("second install must be a no-op: %+v", again)
	}
}

func TestInstallRewritesOutdatedWrapper(t *testing.T) {
	stale := strings.Replace(bareCommand, "agent-guard on PATH", "/old/agent-guard", 1)
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, stale)+`,"timeout":10,"onFailure":"block"}]}]}}`)
	p, _ := h.run(t, true)
	if p.Change != harness.ChangeUpdate || len(p.Removed) != 0 {
		t.Errorf("plan %+v", p)
	}
	if got := gjson.Get(h.read(t), "hooks.PreToolUse.0.hooks.0.command").String(); got != bareCommand {
		t.Errorf("command %q", got)
	}
}

func TestInstallUpdatesPreviousMessageWrapper(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, previousMessageCommand)+`,"timeout":10,"onFailure":"block"}]}]}}`)
	p, _ := h.run(t, true)
	if p.Change != harness.ChangeUpdate || len(p.Removed) != 0 {
		t.Errorf("plan %+v", p)
	}
	got := h.read(t)
	if gjson.Get(got, "hooks.PreToolUse.0.hooks.0.command").String() != bareCommand || len(gjson.Get(got, "hooks.PreToolUse").Array()) != 1 {
		t.Errorf("got %s", got)
	}
	if again, _ := h.plan(t, true); again.Change != harness.ChangeNone {
		t.Errorf("second install must be a no-op: %+v", again)
	}
}

func TestUninstallRemovesBothGenerations(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[`+
		`{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude"}]},`+
		`{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, bareCommand)+`}]}]}}`)
	p, _ := h.run(t, false)
	if p.Change != harness.ChangeRemove || len(p.Removed) != 2 || ownCount(t, h.read(t)) != 0 {
		t.Errorf("plan %+v got %s", p, h.read(t))
	}
}

func TestUninstallRemovesEveryGeneration(t *testing.T) {
	const foreign = `{"matcher":"Bash","hooks":[{"type":"command","command":"other-tool check"}]}`
	for _, tt := range []struct{ name, command string }{
		{"legacy plain", legacyBare},
		{"echo wrapper", echoCommand},
		{"previous message wrapper", previousMessageCommand},
		{"current wrapper", bareCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t)
			h.write(t, `{"hooks":{"PreToolUse":[`+foreign+`,{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, tt.command)+`}]}]}}`)
			p, _ := h.run(t, false)
			got := h.read(t)
			if p.Change != harness.ChangeRemove || len(p.Removed) != 1 || ownCount(t, got) != 0 {
				t.Errorf("plan %+v got %s", p, got)
			}
			if pre := gjson.Get(got, "hooks.PreToolUse").Array(); len(pre) != 1 || pre[0].Raw != foreign {
				t.Errorf("foreign hook changed: %s", got)
			}
		})
	}
}

func TestExecSeparatorInExecutablePath(t *testing.T) {
	h := newHost(t)
	stubHost(t, h, wrapperCase{"path with exec separator", "x; exec y", false}, 0)
	h.write(t, `{}`)
	h.run(t, true)
	if p, _ := h.run(t, true); p.Change != harness.ChangeNone {
		t.Errorf("second install must be a no-op: %+v", p)
	}
	if n := ownCount(t, h.read(t)); n != 1 {
		t.Errorf("%d own entries after two installs", n)
	}
	if p, _ := h.run(t, false); p.Change != harness.ChangeRemove || ownCount(t, h.read(t)) != 0 {
		t.Errorf("uninstall left the entry: %+v %s", p, h.read(t))
	}
}

func TestDoctorLegacyEntryWarns(t *testing.T) {
	h := newHost(t)
	h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude","onFailure":"block"}]}]}}`)
	checks := diagnose(t, h)
	wantStatus(t, checks, checkHookForm, harness.StatusWarn)
	if d := checks[checkHookForm].Detail; !strings.Contains(d, "older version") || !strings.Contains(d, "agent-guard install") {
		t.Errorf("detail %q", d)
	}
	wantStatus(t, checks, checkCommand, harness.StatusOK)
}

func TestDoctorWrapperHasNoFormWarning(t *testing.T) {
	h := installed(t)
	if _, ok := diagnose(t, h)[checkHookForm]; ok {
		t.Error("a current wrapper must not warn")
	}
}

func TestDoctorWrapperWithMissingBinaryFails(t *testing.T) {
	h := newHost(t)
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	h.write(t, `{}`)
	h.run(t, true)
	if err := os.Remove(h.exe); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, diagnose(t, h), checkCommand, harness.StatusFail)
}

func TestWrapperLookAlikesAreNotOwn(t *testing.T) {
	const tail = "; exec agent-guard hook claude"
	const end = " >&2; exit 2; }" + tail
	for _, command := range []string{
		"[ -x x ] && rm y" + tail,
		"[ -x x ] || rm y" + tail,
		"[ -x x ] || { rm y; }" + tail,
		"[ -x x y ] || { echo 'm'" + end,
		"[ -x $(rm y) ] || { echo 'm'" + end,
		"command -v other >/dev/null 2>&1 || { echo 'm'" + end,
		"rm y; [ -x x ] || { echo 'm'" + end,
		"[ -x x ] || { echo m" + end,
		"[ -x x ] || { echo 'm' 'n'" + end,
		"[ -x x ] || { echo 'm'; rm y" + end,
		"[ -x x ] || { echo 'm' >&2; rm y; exit 2; }" + tail,
		"[ -x x ] || { printf '%s' 'm'" + end,
		"[ -x x ] || { printf 'm'" + end,
		"[ -x x ] || { echo 'm' >&2; exit 0; }" + tail,
	} {
		h := newHost(t)
		h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, command)+`}]}]}}`)
		if p, err := h.plan(t, false); err != nil || p.Change != harness.ChangeNone {
			t.Errorf("%q must not be ours: %+v %v", command, p, err)
		}
	}
}

func TestEchoWrapperIsOwnAndOutdated(t *testing.T) {
	for _, command := range []string{
		echoCommand,
		"[ -x '/old path/agent-guard' ] || { echo 'any \"message\"' >&2; exit 2; }; exec '/old path/agent-guard' hook claude",
		`[ -x /old/agent-guard ] || { echo "double quoted" >&2; exit 2; }; exec /old/agent-guard hook claude`,
	} {
		h := newHost(t)
		h.write(t, `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":`+mustJSON(t, command)+`,"timeout":10,"onFailure":"block"}]}]}}`)
		p, _ := h.run(t, true)
		if p.Change != harness.ChangeUpdate || len(p.Removed) != 0 {
			t.Errorf("%q: plan %+v", command, p)
		}
		if got := gjson.Get(h.read(t), "hooks.PreToolUse.0.hooks.0.command").String(); got != bareCommand {
			t.Errorf("command %q", got)
		}
	}
}

func TestDoctorRunsWholeWrapperThroughShell(t *testing.T) {
	h := installed(t)
	var got string
	h.env.RunHook = func(command string, _ []byte, _ string) harness.HookResult {
		got = command
		return harness.HookResult{}
	}
	diagnose(t, h)
	if got != bareCommand {
		t.Errorf("sample ran %q", got)
	}
}
