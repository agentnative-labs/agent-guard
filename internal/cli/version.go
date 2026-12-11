package cli

import (
	"io"

	"github.com/semiherdogan/agent-guard/internal/version"
)

func runVersion(_ []string, _ io.Reader, stdout, _ io.Writer) int {
	printf(stdout, "agent-guard %s\n", version.Version)
	return ExitOK
}
