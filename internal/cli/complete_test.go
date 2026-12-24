package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

const emDash = "\u2014"

func TestHelpPrintsUsageToStdout(t *testing.T) {
	cli.SetColor(t, false)
	for _, spelling := range []string{"help", "--help", "-h"} {
		code, out, errOut := run(spelling)
		if code != cli.ExitOK || out != wantUsage || errOut != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", spelling, code, out, errOut)
		}
	}
}

func TestCompletionCommandPrintsScript(t *testing.T) {
	for _, shell := range []string{"zsh", "bash"} {
		code, out, errOut := run("completion", shell)
		if code != cli.ExitOK || out == "" || errOut != "" {
			t.Fatalf("%s: exit %d, %d bytes, stderr %q", shell, code, len(out), errOut)
		}
		for _, name := range cli.UsageCommands() {
			if !strings.Contains(out, "'"+name+"'") && !strings.Contains(out, "'"+name+":") {
				t.Errorf("%s: command %q is not offered", shell, name)
			}
		}
		for _, hidden := range []string{"'__complete'", "'__complete:"} {
			if strings.Contains(out, hidden) {
				t.Errorf("%s: the hidden command is offered as %s", shell, hidden)
			}
		}
		if strings.Contains(out, "@@") || strings.Contains(out, emDash) {
			t.Errorf("%s: placeholder or em dash left in the script", shell)
		}
	}
}

func TestCompletionCommandErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing shell", []string{"completion"}, "completion: missing SHELL (zsh or bash)"},
		{"unknown shell", []string{"completion", "fish"}, `completion: unknown shell "fish" (zsh or bash)`},
		{"extra argument", []string{"completion", "zsh", "bash"}, `completion: unexpected argument "bash"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := run(tt.args...)
			if code != cli.ExitError || out != "" || !strings.Contains(errOut, tt.want) {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

func TestCompleteAgents(t *testing.T) {
	const roles = "version: 1\nagents:\n  implementer: writer\n  explorer: readonly\n  \"bad name\": readonly\n"
	tests := []struct {
		name   string
		policy string
		args   []string
		want   string
	}{
		{"sorted names with roles", roles, []string{"__complete", "agents"}, "explorer\treadonly\nimplementer\twriter\n"},
		{"broken policy", "version: [", []string{"__complete", "agents"}, ""},
		{"unknown kind", roles, []string{"__complete", "bogus"}, ""},
		{"missing kind", roles, []string{"__complete"}, ""},
		{"extra argument", roles, []string{"__complete", "agents", "x"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setup(t, tt.policy)
			code, out, errOut := run(tt.args...)
			if code != cli.ExitOK || out != tt.want || errOut != "" {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

func TestCompleteSurvivesAPanic(t *testing.T) {
	cli.SetCandidateLines(t, func() string { panic("boom") })
	code, out, errOut := run("__complete", "agents")
	if code != cli.ExitOK || out != "" || errOut != "" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestCompleteAgentsNeverCreatesThePolicy(t *testing.T) {
	cfg := setup(t, "")
	code, out, errOut := run("__complete", "agents")
	if code != cli.ExitOK || out != "" || errOut != "" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	entries, err := os.ReadDir(cfg)
	if err != nil || len(entries) != 0 {
		t.Errorf("config dir %s changed: %v %v", filepath.Base(cfg), entries, err)
	}
}
