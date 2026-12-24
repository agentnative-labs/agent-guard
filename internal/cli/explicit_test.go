package cli_test

import (
	"os"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

const (
	harnessFlag    = "--harness"
	notDetectedMsg = "was not detected on this machine"
	notFoundMsg    = "not found, skipped"
)

// failingCheck is the doctor row that fails for a harness whose hook file is missing.
var failingCheck = map[string]string{
	"claude": "settings file",
	"codex":  "settings file",
	"pi":     "extension file",
}

// undetectedHost leaves Claude Code and pi undetected.
func undetectedHost(t *testing.T) *claudeHost {
	t.Helper()
	h := newClaudeHost(t)
	if err := os.Remove(h.cfg); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *claudeHost) fileFor(name string) string {
	if name == "pi" {
		return h.piFile()
	}
	return h.settings
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestInstallWithoutHarnessFlagSkipsUndetected(t *testing.T) {
	h := undetectedHost(t)
	code, out, _ := run("install", "--yes")
	if code != cli.ExitOK || !strings.Contains(out, notFoundMsg) || strings.Contains(out, notDetectedMsg) || exists(h.settings) || exists(h.piFile()) {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestExplicitHarnessIsInstalledWhenUndetected(t *testing.T) {
	for _, name := range []string{"claude", "pi"} {
		h := undetectedHost(t)
		code, out, errOut := run("install", harnessFlag, name, "--yes")
		path := h.fileFor(name)
		if code != cli.ExitOK || !strings.Contains(out, notDetectedMsg) || !strings.Contains(out, path) || strings.Contains(out, notFoundMsg) || !exists(path) {
			t.Errorf("%s: exit %d out %q stderr %q", name, code, out, errOut)
		}
		if code, out, _ := run("doctor", harnessFlag, name); code != cli.ExitOK || strings.Contains(out, notFoundMsg) {
			t.Errorf("%s: doctor after install: exit %d out %q", name, code, out)
		}
		if code, out, _ := run("uninstall", harnessFlag, name, "--yes"); code != cli.ExitOK || strings.Contains(out, notFoundMsg) {
			t.Errorf("%s: uninstall: exit %d out %q", name, code, out)
		}
		if name == "pi" && exists(path) {
			t.Errorf("pi extension must be removed")
		}
	}
}

func TestUninstallExplicitUndetectedHarness(t *testing.T) {
	for _, name := range []string{"claude", "pi"} {
		undetectedHost(t)
		if code, out, _ := run("uninstall", harnessFlag, name, "--yes"); code != cli.ExitOK || strings.Contains(out, notFoundMsg) || !strings.Contains(out, "not installed") {
			t.Errorf("%s: exit %d out %q", name, code, out)
		}
	}
}

func TestDoctorExplicitUndetectedHarnessReportsFailures(t *testing.T) {
	for _, name := range []string{"claude", "pi"} {
		h := undetectedHost(t)
		code, out, _ := run("doctor", harnessFlag, name)
		if code != cli.ExitFailed || strings.Contains(out, notFoundMsg) || !hasRow(out, "fail", failingCheck[name]) || !strings.Contains(out, "agent-guard install") {
			t.Errorf("%s: exit %d out %q", name, code, out)
		}
		if code, out, _ := run("doctor"); code != cli.ExitOK || !strings.Contains(out, "no supported harness detected") {
			t.Errorf("%s: doctor without the flag: exit %d out %q", name, code, out)
		}
		if exists(h.fileFor(name)) {
			t.Errorf("%s: doctor must not write", name)
		}
	}
}

func TestDetectedHarnessGetsNoNote(t *testing.T) {
	h := newClaudeHost(t)
	code, out, errOut := run("install", harnessFlag, "claude", "--yes")
	if code != cli.ExitOK || strings.Contains(out, notDetectedMsg) || !strings.Contains(out, "add hook:") || !strings.Contains(out, "wrote "+h.settings) {
		t.Errorf("exit %d out %q stderr %q", code, out, errOut)
	}
}

func TestExplicitCodexIsInstalledWhenUndetected(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"without --agent", nil, "agent: none (the default role applies)"},
		{"with --agent", []string{"--agent", "worker"}, "agent: worker"},
	} {
		h := undetectedHost(t)
		code, out, errOut := run(append([]string{"install", harnessFlag, "codex", "--yes"}, tt.args...)...)
		file := h.codexFile()
		if code != cli.ExitOK || !strings.Contains(out, notDetectedMsg) || !strings.Contains(out, file) || !strings.Contains(out, tt.want) || strings.Contains(out, notFoundMsg) || !exists(file) {
			t.Errorf("%s: exit %d out %q stderr %q", tt.name, code, out, errOut)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		command := gjsonCommand(t, data)
		const hookCmd = "exec agent-guard hook codex"
		if tt.args == nil && !strings.HasSuffix(command, hookCmd) || tt.args != nil && !strings.HasSuffix(command, hookCmd+" --agent worker") {
			t.Errorf("%s: hook command %q", tt.name, command)
		}
		if code, out, _ := run("doctor", harnessFlag, "codex"); code != cli.ExitOK || strings.Contains(out, notFoundMsg) {
			t.Errorf("%s: doctor after install: exit %d out %q", tt.name, code, out)
		}
		if code, out, _ := run("uninstall", harnessFlag, "codex", "--yes"); code != cli.ExitOK || strings.Contains(out, notFoundMsg) {
			t.Errorf("%s: uninstall: exit %d out %q", tt.name, code, out)
		}
	}
}

func TestCodexExplicitUndetectedDoctorReportsFailure(t *testing.T) {
	h := undetectedHost(t)
	code, out, _ := run("doctor", harnessFlag, "codex")
	if code != cli.ExitFailed || strings.Contains(out, notFoundMsg) || !hasRow(out, "fail", failingCheck["codex"]) || exists(h.codexFile()) {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestGenericIsNotAHarness(t *testing.T) {
	newClaudeHost(t)
	for _, cmd := range []string{"install", "uninstall", "doctor", "detect"} {
		code, _, errOut := run(cmd, harnessFlag, "generic")
		if code != cli.ExitError || !strings.Contains(errOut, `unknown harness "generic"`) {
			t.Errorf("%s: exit %d stderr %q", cmd, code, errOut)
		}
	}
}
