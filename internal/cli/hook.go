package cli

import (
	"io"

	"github.com/semiherdogan/agent-guard/internal/hook"
)

func runHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return hook.Run(args, stdin, stdout, stderr)
}
