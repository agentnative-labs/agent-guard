package cli

import (
	"io"

	"github.com/semiherdogan/agent-guard/internal/version"
)

func runVersion(_ []string, _ io.Reader, stdout, _ io.Writer) int {
	p := newPrinter(stdout)
	p.Printf("%s %s\n", p.Emph(programName), version.Version)
	return ExitOK
}
