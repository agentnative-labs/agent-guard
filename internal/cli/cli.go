// Package cli dispatches the agent-guard subcommands.
package cli

import (
	"fmt"
	"io"
)

// Exit codes: check uses OK for allowed and Failed for denied; test uses them for all passed and any failed.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitError  = 2
)

const (
	cmdCheck = "check"
	cmdTest  = "test"

	usage = `usage: agent-guard COMMAND [ARGS]

commands:
  check --agent NAME [--cwd DIR] -- COMMAND   decide and explain a shell command
  test [FILE]                                 run a YAML table of policy test cases
`
)

type handler func(args []string, stdout, stderr io.Writer) int

var handlers = map[string]handler{
	cmdCheck: runCheck,
	cmdTest:  runTest,
}

// Run executes the subcommand named by args[0] and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printf(stderr, "%s", usage)
		return ExitError
	}
	h, ok := handlers[args[0]]
	if !ok {
		printf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return ExitError
	}
	return h(args[1:], stdout, stderr)
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
