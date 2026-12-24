package cli_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/version"
)

func TestExportOpenCode(t *testing.T) {
	setup(t, policyYAML)
	code, out, errOut := run("export", "opencode", "--cwd", t.TempDir())
	if code != cli.ExitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	var doc struct {
		Permissions []struct{ Action, Resource, Effect string }
		Agents      map[string]struct {
			Permissions []struct{ Action, Resource, Effect string }
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if len(doc.Permissions) == 0 || doc.Permissions[0].Resource != "git push *" {
		t.Errorf("top-level permissions: %+v", doc.Permissions)
	}
	if len(doc.Agents["explorer"].Permissions) == 0 || len(doc.Agents["implementer"].Permissions) == 0 {
		t.Errorf("agents: %+v", doc.Agents)
	}
	if !strings.Contains(out, `"resource": "*>*"`) {
		t.Errorf("html characters are escaped in %s", out)
	}
	for _, want := range []string{
		"agent explorer: skipped sed: cannot be expressed as an OpenCode pattern",
		"agent explorer: role readonly, ",
		"agent implementer: role writer is unrestricted",
	} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	if strings.Contains(errOut, `"permissions"`) {
		t.Errorf("JSON leaked to stderr")
	}
}

func TestExportIsDeterministic(t *testing.T) {
	setup(t, policyYAML)
	dir := t.TempDir()
	_, first, firstErr := run("export", "opencode", "--cwd", dir)
	_, second, secondErr := run("export", "opencode", "--cwd", dir)
	if first != second || firstErr != secondErr {
		t.Error("two runs differ")
	}
}

func TestExportErrors(t *testing.T) {
	setup(t, policyYAML)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no harness", []string{"export"}, "opencode"},
		{"unknown harness", []string{"export", "vim"}, `unknown harness "vim" (supported: opencode)`},
		{"bad flag", []string{"export", "opencode", "--nope"}, "nope"},
		{"extra argument", []string{"export", "opencode", "extra"}, "unexpected argument"},
	}
	for _, tt := range tests {
		code, out, errOut := run(tt.args...)
		if code != cli.ExitError || out != "" || !strings.Contains(errOut, tt.want) {
			t.Errorf("%s: exit %d stdout %q stderr %q", tt.name, code, out, errOut)
		}
	}

	setup(t, "version: 1\nunknown: true\n")
	if code, out, _ := run("export", "opencode"); code != cli.ExitError || out != "" {
		t.Errorf("policy error: exit %d stdout %q", code, out)
	}
}

func TestVersion(t *testing.T) {
	want := "agent-guard " + version.Version + "\n"
	for _, arg := range []string{"version", "--version"} {
		if code, out, _ := run(arg); code != cli.ExitOK || out != want {
			t.Errorf("%s: exit %d stdout %q, want %q", arg, code, out, want)
		}
	}
	if version.Version != version.Dev {
		t.Errorf("default version is %q", version.Version)
	}
}
