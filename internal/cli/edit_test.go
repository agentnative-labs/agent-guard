package cli_test

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

const (
	validPolicy   = "version: 1\nagents:\n  explorer: readonly\n"
	invalidPolicy = "version: 1\nbogus_key: 1\n"
	policyName    = "policy.yaml"
)

// fakeEditor records the command line it is given and runs onRun in place of the editor.
type fakeEditor struct {
	argv   []string
	status int
	onRun  func(path string)
}

func (f *fakeEditor) run(argv []string, _ io.Reader, _, _ io.Writer) (int, error) {
	f.argv = slices.Clone(argv)
	if f.onRun != nil {
		f.onRun(argv[len(argv)-1])
	}
	return f.status, nil
}

func writeFile(t *testing.T) func(content string) func(path string) {
	t.Helper()
	return func(content string) func(path string) {
		return func(path string) {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
}

// editSetup prepares a terminal session with a global policy (empty means no file) and the given editor variables.
func editSetup(t *testing.T, policy, visual, editor string) (string, *fakeEditor) {
	t.Helper()
	cfg := setup(t, policy)
	t.Setenv("VISUAL", visual)
	t.Setenv("EDITOR", editor)
	cli.SetStdinIsTerminal(t, true)
	cli.SetColor(t, false)
	f := &fakeEditor{}
	cli.SetEditorRunner(t, f.run)
	return filepath.Join(cfg, policyName), f
}

func TestPathDefaultLocation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	code, out, errOut := run("path")
	want := filepath.Join(home, ".config", "agent-guard", policyName)
	if code != cli.ExitOK || out != want+"\n" || errOut != "" {
		t.Errorf("got %d %q %q, want %q", code, out, errOut, want)
	}
	code, out, _ = run("path", "--dir")
	if code != cli.ExitOK || out != filepath.Dir(want)+"\n" {
		t.Errorf("--dir: got %d %q", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Errorf("path created something under the home directory: %v", err)
	}
}

func TestPathHonorsXDGConfigHome(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	code, out, _ := run("path")
	if want := filepath.Join(xdg, "agent-guard", policyName) + "\n"; code != cli.ExitOK || out != want {
		t.Errorf("got %d %q, want %q", code, out, want)
	}
	code, out, _ = run("path", "--dir")
	if want := filepath.Join(xdg, "agent-guard") + "\n"; code != cli.ExitOK || out != want {
		t.Errorf("--dir: got %d %q, want %q", code, out, want)
	}
	entries, err := os.ReadDir(xdg)
	if err != nil || len(entries) != 0 {
		t.Errorf("path created files: %v %v", entries, err)
	}
}

func TestPathRejectsUnknownArguments(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, args := range [][]string{{"path", "extra"}, {"path", "--bogus"}} {
		code, out, errOut := run(args...)
		if code != cli.ExitError || out != "" || errOut == "" {
			t.Errorf("%v: got %d %q %q", args, code, out, errOut)
		}
	}
}

func TestPathIsNeverStyled(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cli.SetColor(t, true)
	for _, args := range [][]string{{"path"}, {"path", "--dir"}} {
		_, out, _ := run(args...)
		if strings.Contains(out, escape) {
			t.Errorf("%v: escape sequence in %q", args, out)
		}
	}
}

func TestEditVisualWinsOverEditor(t *testing.T) {
	path, f := editSetup(t, policyYAML, "vis", "ed")
	f.onRun = writeFile(t)(validPolicy)
	if code, _, errOut := run("edit"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if want := []string{"vis", path}; !slices.Equal(f.argv, want) {
		t.Errorf("argv %q, want %q", f.argv, want)
	}
}

func TestEditSplitsArgumentsAndAppendsPathLast(t *testing.T) {
	path, f := editSetup(t, policyYAML, "", `code --wait -n "a b"`)
	f.onRun = writeFile(t)(validPolicy)
	if code, _, errOut := run("edit"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if want := []string{"code", "--wait", "-n", "a b", path}; !slices.Equal(f.argv, want) {
		t.Errorf("argv %q, want %q", f.argv, want)
	}
}

func TestEditSkipsBlankValues(t *testing.T) {
	path, f := editSetup(t, policyYAML, "  \t", "ed")
	f.onRun = writeFile(t)(validPolicy)
	if code, _, errOut := run("edit"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if want := []string{"ed", path}; !slices.Equal(f.argv, want) {
		t.Errorf("argv %q, want %q", f.argv, want)
	}
}

func TestEditWithoutEditorVariables(t *testing.T) {
	path, f := editSetup(t, policyYAML, " ", "")
	code, out, errOut := run("edit")
	if code != cli.ExitError || out != "" || f.argv != nil {
		t.Errorf("got %d %q, editor ran: %v", code, out, f.argv)
	}
	for _, part := range []string{"VISUAL", "EDITOR", `export EDITOR="code --wait"`, "agent-guard path"} {
		if !strings.Contains(errOut, part) {
			t.Errorf("message lacks %q: %q", part, errOut)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != policyYAML {
		t.Errorf("policy file changed: %q", data)
	}
}

func TestEditRefusesWithoutTerminal(t *testing.T) {
	_, f := editSetup(t, policyYAML, "", "ed")
	cli.SetStdinIsTerminal(t, false)
	code, out, errOut := run("edit")
	if code != cli.ExitError || out != "" || f.argv != nil {
		t.Errorf("got %d %q, editor ran: %v", code, out, f.argv)
	}
	if !strings.Contains(errOut, "must be run by the user in a terminal") {
		t.Errorf("message: %q", errOut)
	}
}

func TestEditRejectsUnbalancedQuotes(t *testing.T) {
	_, f := editSetup(t, policyYAML, `vim "-u NONE`, "")
	code, _, errOut := run("edit")
	if code != cli.ExitError || f.argv != nil || !strings.Contains(errOut, "VISUAL") {
		t.Errorf("got %d %q, editor ran: %v", code, errOut, f.argv)
	}
}

func TestEditExpandsTildeInProgram(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path, f := editSetup(t, policyYAML, "", "~/bin/nvim -n")
	f.onRun = writeFile(t)(validPolicy)
	if code, _, errOut := run("edit"); code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if want := []string{filepath.Join(home, "bin", "nvim"), "-n", path}; !slices.Equal(f.argv, want) {
		t.Errorf("argv %q, want %q", f.argv, want)
	}
}

func TestEditRejectsUnexpandableTilde(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, editor := range []string{"~other/bin/vim", "~"} {
		_, f := editSetup(t, policyYAML, "", editor)
		code, _, errOut := run("edit")
		if code != cli.ExitError || f.argv != nil || !strings.Contains(errOut, "EDITOR") {
			t.Errorf("%q: got %d %q, editor ran: %v", editor, code, errOut, f.argv)
		}
	}
	_, f := editSetup(t, policyYAML, "", "~/bin/nvim")
	t.Setenv("HOME", "")
	code, _, errOut := run("edit")
	if code != cli.ExitError || f.argv != nil || !strings.Contains(errOut, "home directory is unknown") {
		t.Errorf("unknown home: got %d %q, editor ran: %v", code, errOut, f.argv)
	}
}

func TestEditRejectsShellMetacharacters(t *testing.T) {
	_, f := editSetup(t, policyYAML, "", "vim; rm x")
	code, _, _ := run("edit")
	if code != cli.ExitError || f.argv != nil {
		t.Errorf("got %d, editor ran: %v", code, f.argv)
	}
}

func TestEditCreatesStarterFirst(t *testing.T) {
	path, f := editSetup(t, "", "", "ed")
	var seen string
	f.onRun = func(p string) {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Error(err)
		}
		seen = string(data)
	}
	code, _, errOut := run("edit")
	if code != cli.ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if seen == "" || !strings.Contains(errOut, "created starter policy at "+path) {
		t.Errorf("starter not there before the editor ran (%d bytes) or no notice: %q", len(seen), errOut)
	}
}

func TestEditValidFile(t *testing.T) {
	path, f := editSetup(t, policyYAML, "", "ed")
	f.onRun = writeFile(t)(validPolicy)
	code, out, errOut := run("edit")
	if code != cli.ExitOK || errOut != "" {
		t.Fatalf("got %d %q", code, errOut)
	}
	if want := "policy is valid: " + path + "\n"; out != want {
		t.Errorf("out %q, want %q", out, want)
	}
}

func TestEditInvalidFileIsLeftAlone(t *testing.T) {
	path, f := editSetup(t, policyYAML, "", "ed")
	f.onRun = writeFile(t)(invalidPolicy)
	code, out, errOut := run("edit")
	if code != cli.ExitFailed {
		t.Fatalf("exit %d, want %d", code, cli.ExitFailed)
	}
	if !strings.Contains(errOut, "line 2") || !strings.Contains(errOut, path) {
		t.Errorf("error lacks the path or line number: %q", errOut)
	}
	if !strings.Contains(out, "every hook call is blocked") || !strings.Contains(out, "agent-guard edit") {
		t.Errorf("warning missing: %q", out)
	}
	if data, _ := os.ReadFile(path); string(data) != invalidPolicy {
		t.Errorf("file was modified: %q", data)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("extra files next to the policy: %v", entries)
	}
}

func TestEditUnchangedFileGetsHint(t *testing.T) {
	_, f := editSetup(t, policyYAML, "", "ed")
	code, out, _ := run("edit")
	if code != cli.ExitOK || !strings.Contains(out, "wait flag") {
		t.Errorf("got %d %q", code, out)
	}
	f.onRun = writeFile(t)(validPolicy)
	_, out, _ = run("edit")
	if strings.Contains(out, "wait flag") {
		t.Errorf("hint printed for a changed file: %q", out)
	}
}

func TestEditReportsNonZeroEditorStatus(t *testing.T) {
	_, f := editSetup(t, policyYAML, "", "ed")
	f.status = 3
	f.onRun = writeFile(t)(validPolicy)
	code, out, _ := run("edit")
	if code != cli.ExitOK || !strings.Contains(out, "editor exited with status 3") {
		t.Errorf("got %d %q", code, out)
	}
}

func TestEditOutputIsUnchangedWithoutColor(t *testing.T) {
	_, f := editSetup(t, policyYAML, "", "ed")
	f.status = 1
	f.onRun = writeFile(t)(validPolicy)
	cli.SetColor(t, true)
	_, on, _ := run("edit")
	cli.SetColor(t, false)
	f.onRun = writeFile(t)(validPolicy + "# again\n")
	_, off, _ := run("edit")
	if !strings.Contains(on, escape) {
		t.Fatalf("no escapes with color on: %q", on)
	}
	if stripSGR(on) != off {
		t.Errorf("stripped %q differs from plain %q", stripSGR(on), off)
	}
}
