package cli_test

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/ui"
)

const wantUsage = `usage: agent-guard COMMAND [ARGS]

commands:
  detect [--harness h,...]                    list supported harnesses found on this machine
  install [--harness h,...] [--agent NAME] [--yes] [--print]
                                              add the guard hook to each detected harness, or print the snippet;
                                              a harness named with --harness is set up even when not detected;
                                              --agent sets the role for harnesses without agent identity (codex)
  uninstall [--harness h,...] [--yes]         remove the guard hook from each detected harness;
                                              a harness named with --harness is processed even when not detected
  doctor [--harness h,...]                    check that each hook is wired and a sample decision works;
                                              a harness named with --harness is checked even when not detected
  check --agent NAME [--cwd DIR] -- COMMAND   decide and explain a shell command
  test [FILE]                                 run a YAML table of policy test cases
  hook HARNESS [--agent NAME]                 harness entry point, reads the hook payload on stdin;
                                              --agent is the identity when the payload carries none, then $AGENT_GUARD_ACTIVE_AGENT;
                                              HARNESS is claude, codex, pi, or generic (the neutral JSON contract
                                              for a hand-written shim: command, cwd, agent)
  export HARNESS [--cwd DIR]                  write native per-agent permission rules as JSON to stdout
                                              (supported: opencode); lossy, what patterns cannot express is denied
  path [--dir]                                print the global policy file path (or its directory with --dir)
  edit                                        open the global policy in $VISUAL or $EDITOR, then validate it
  version                                     print the version (also --version)
  help                                        print this help (also --help, -h)
  completion SHELL                            print a shell completion script (zsh or bash)
  init [DIR]                                  write a starter .agent-guard.yaml at the project root (default .)
  trust [DIR]                                 review and approve the project's .agent-guard.yaml (default .)
  untrust [DIR]                               remove the approvals of the project's .agent-guard.yaml (default .)
`

func TestUsageIsUnchangedWithoutColor(t *testing.T) {
	cli.SetColor(t, false)
	for _, args := range [][]string{nil, {"bogus"}} {
		_, _, errOut := run(args...)
		if !strings.HasSuffix(errOut, wantUsage) {
			t.Errorf("%v: usage differs from the expected text:\n%q", args, errOut)
		}
	}
}

func TestUsageColor(t *testing.T) {
	cli.SetColor(t, true)
	_, _, on := run()
	if !strings.Contains(on, escape) {
		t.Fatalf("no escapes in %q", on)
	}
	if got := stripSGR(on); got != wantUsage {
		t.Errorf("stripped usage differs:\n%q", got)
	}

	p := ui.New(io.Discard, true)
	const (
		installSynopsis = "[--harness h,...] [--agent NAME] [--yes] [--print]"
		descLine        = "a harness named with --harness is set up even when not detected;"
	)
	for name, want := range map[string]string{
		"usage label":    p.Heading("usage:") + " agent-guard",
		"commands label": p.Heading("commands:") + "\n",
		"command name":   "  " + p.Emph("install") + " " + p.Muted(installSynopsis) + "\n",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("%s: %q not found in %q", name, want, on)
		}
	}
	for _, line := range strings.Split(on, "\n") {
		if strings.Contains(line, descLine) && strings.Contains(line, escape) {
			t.Errorf("description line is styled: %q", line)
		}
	}
	if !strings.Contains(stripSGR(on), descLine) {
		t.Errorf("description line %q missing", descLine)
	}
}

func TestUsageEntryWithoutDescriptionHasOwnLine(t *testing.T) {
	got := cli.RenderUsage([]cli.UsageRow{
		{Name: "alpha", Synopsis: "[X]"},
		{Name: "beta", Desc: []string{"first", "second"}},
		{Name: "gamma"},
	})
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	want := []string{
		"usage: agent-guard COMMAND [ARGS]",
		"",
		"commands:",
		"  alpha [X]",
		"  beta" + strings.Repeat(" ", 40) + "first",
		strings.Repeat(" ", 46) + "second",
		"  gamma",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("got:\n%q\nwant:\n%q", lines, want)
	}
}

func TestUsageListsEveryCommand(t *testing.T) {
	listed := cli.UsageCommands()
	for _, name := range cli.HandlerNames() {
		if cli.IsVersionFlag(name) || cli.IsHelpFlag(name) || cli.IsHiddenCommand(name) {
			continue
		}
		if !slices.Contains(listed, name) {
			t.Errorf("command %q is missing from the usage table", name)
		}
	}
	for _, name := range listed {
		if !cli.HasHandler(name) {
			t.Errorf("usage entry %q has no handler in the dispatch table", name)
		}
	}
}
