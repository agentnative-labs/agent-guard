// Package cli dispatches the agent-guard subcommands.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/ui"
)

// Exit codes: check uses OK for allowed and Failed for denied; test uses them for all passed and any failed; trust, install and uninstall use Failed when the user declines; doctor uses it when a check fails.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitError  = 2
)

const (
	programName = "agent-guard"

	cmdCheck   = "check"
	cmdTest    = "test"
	cmdHook    = "hook"
	cmdInit    = "init"
	cmdTrust   = "trust"
	cmdUntrust = "untrust"

	cmdExport   = "export"
	cmdVersion  = "version"
	flagVersion = "--version"

	cmdDetect    = "detect"
	cmdInstall   = "install"
	cmdUninstall = "uninstall"
	cmdDoctor    = "doctor"

	usage = `usage: agent-guard COMMAND [ARGS]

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
                                              --agent is the identity when the payload carries none;
                                              HARNESS is claude, codex, pi, or generic (the neutral JSON contract
                                              for a hand-written shim: command, cwd, agent)
  export HARNESS [--cwd DIR]                  write native per-agent permission rules as JSON to stdout
                                              (supported: opencode); lossy, what patterns cannot express is denied
  version                                     print the version (also --version)
  init [DIR]                                  write a starter .agent-guard.yaml at the project root (default .)
  trust [DIR]                                 review and approve the project's .agent-guard.yaml (default .)
  untrust [DIR]                               remove the approvals of the project's .agent-guard.yaml (default .)
`
)

type handler func(args []string, stdin io.Reader, stdout, stderr io.Writer) int

var handlers = map[string]handler{
	cmdCheck:   runCheck,
	cmdTest:    runTest,
	cmdHook:    runHook,
	cmdInit:    runInit,
	cmdTrust:   runTrust,
	cmdUntrust: runUntrust,

	cmdExport:   runExport,
	cmdVersion:  runVersion,
	flagVersion: runVersion,

	cmdDetect:    runDetect,
	cmdInstall:   runInstall,
	cmdUninstall: runUninstall,
	cmdDoctor:    runDoctor,
}

// Run executes the subcommand named by args[0] and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printf(stderr, "%s", usage)
		return ExitError
	}
	h, ok := handlers[args[0]]
	if !ok {
		printf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return ExitError
	}
	return h(args[1:], stdin, stdout, stderr)
}

// colorEnabled is a variable so tests can force the color decision.
var colorEnabled = func(w io.Writer) bool { return ui.ColorEnabled(w, ui.DefaultEnv()) }

// newPrinter decides the color of one writer; a command calls it once per stream it styles.
func newPrinter(w io.Writer) *ui.Printer {
	return ui.New(w, colorEnabled(w))
}

// verdictStyled styles the leading verdict word of line when it is there and leaves the rest as is.
func verdictStyled(p *ui.Printer, v engine.Verdict, line string) string {
	rest, ok := strings.CutPrefix(line, v.String())
	if !ok {
		return line
	}
	if v == engine.VerdictAllowed {
		return p.Success(v.String()) + rest
	}
	return p.Failure(v.String()) + rest
}

func noticeStarterCreated(w io.Writer, path string, created bool) {
	if created {
		printf(w, "agent-guard: created starter policy at %s\n", path)
	}
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
