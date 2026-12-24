package cli

import (
	"io"

	"github.com/agentnative-labs/agent-guard/internal/version"
)

func runVersion(_ []string, _ io.Reader, stdout, _ io.Writer) int {
	p := newPrinter(stdout)
	p.Printf("%s %s\n", p.Emph(programName), version.Version)
	return ExitOK
}

// runHelp prints to stdout, unlike the usage shown for a mistake, which goes to stderr.
func runHelp(_ []string, _ io.Reader, stdout, _ io.Writer) int {
	printf(stdout, "%s", usage(stdout))
	return ExitOK
}
