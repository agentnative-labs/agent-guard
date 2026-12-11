package cli

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/export"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

const jsonIndent = "  "

var exportHarnesses = []string{export.HarnessOpenCode}

func runExport(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printf(stderr, "export: missing HARNESS (supported: %s)\n\n%s", strings.Join(exportHarnesses, ", "), usage(stderr))
		return ExitError
	}
	name := args[0]
	if name != export.HarnessOpenCode {
		printf(stderr, "export: unknown harness %q (supported: %s)\n", name, strings.Join(exportHarnesses, ", "))
		return ExitError
	}
	fs := flag.NewFlagSet(cmdExport, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cwd := fs.String("cwd", "", "working directory (default: the process directory)")
	if err := fs.Parse(args[1:]); err != nil {
		return ExitError
	}
	if fs.NArg() > 0 {
		printf(stderr, "export: unexpected argument %q\n\n%s", fs.Arg(0), usage(stderr))
		return ExitError
	}

	dir := *cwd
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			printf(stderr, "export: %v\n", err)
			return ExitError
		}
		dir = wd
	}

	resolved, err := policy.Resolve(dir)
	if err != nil {
		printf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, resolved.Path, resolved.Created)

	cfg, notes := export.OpenCode(resolved.Policy)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", jsonIndent)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cfg); err != nil {
		printf(stderr, "export: %v\n", err)
		return ExitError
	}
	for _, n := range notes {
		printf(stderr, "%s\n", n)
	}
	return ExitOK
}
