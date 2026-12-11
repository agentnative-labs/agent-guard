// Package cli dispatches the agent-guard subcommands.
package cli

import (
	"fmt"
	"io"
)

// Exit codes: check uses OK for allowed and Failed for denied; test uses them for all passed and any failed; trust uses Failed when the user declines.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitError  = 2
)

const (
	cmdCheck   = "check"
	cmdTest    = "test"
	cmdHook    = "hook"
	cmdInit    = "init"
	cmdTrust   = "trust"
	cmdUntrust = "untrust"

	usage = `usage: agent-guard COMMAND [ARGS]

commands:
  check --agent NAME [--cwd DIR] -- COMMAND   decide and explain a shell command
  test [FILE]                                 run a YAML table of policy test cases
  hook HARNESS                                harness entry point, reads the hook payload on stdin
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

func noticeStarterCreated(w io.Writer, path string, created bool) {
	if created {
		printf(w, "agent-guard: created starter policy at %s\n", path)
	}
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
