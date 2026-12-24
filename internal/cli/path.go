package cli

import (
	"io"
	"path/filepath"

	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const flagDir = "dir"

func runPath(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs, dir := newPathFlagSet(stderr)
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() > 0 {
		errorf(stderr, "path: unexpected argument %q\n\n%s", fs.Arg(0), usage(stderr))
		return ExitError
	}
	p, err := policy.GlobalPath()
	if err != nil {
		errorf(stderr, "path: %v\n", err)
		return ExitError
	}
	if *dir {
		p = filepath.Dir(p)
	}
	printf(stdout, "%s\n", p)
	return ExitOK
}
