package cli

import (
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/agentnative-labs/agent-guard/internal/hook"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	maxCompleteArgs = 1
	candidateSep    = "\t"
)

func runCompletion(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	supported := strings.Join(shellNames, " or ")
	if len(args) == 0 {
		errorf(stderr, "completion: missing SHELL (%s)\n\n%s", supported, usage(stderr))
		return ExitError
	}
	if len(args) > maxCompleteArgs {
		errorf(stderr, "completion: unexpected argument %q\n\n%s", args[maxCompleteArgs], usage(stderr))
		return ExitError
	}
	script, ok := completionScript(args[0])
	if !ok {
		errorf(stderr, "completion: unknown shell %q (%s)\n", args[0], supported)
		return ExitError
	}
	printf(stdout, "%s", script)
	return ExitOK
}

// runComplete answers the shell scripts. It runs on every Tab, so any failure prints nothing on either stream and exits 0.
func runComplete(args []string, _ io.Reader, stdout, _ io.Writer) (code int) {
	defer func() {
		if recover() != nil {
			code = ExitOK
		}
	}()
	if len(args) != maxCompleteArgs || valueKind(args[0]) != kindAgent {
		return ExitOK
	}
	// The text is built before anything is written, so a panic never leaves partial output.
	out := candidateLines()
	printf(stdout, "%s", out)
	return ExitOK
}

// candidateLines is a variable so a test can force a failure.
var candidateLines = agentCandidates

// agentCandidates lists NAME<TAB>ROLE lines of the policy for the working directory; it never creates a policy file.
func agentCandidates() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	resolved, err := policy.ResolveExisting(dir)
	if err != nil {
		return ""
	}
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(resolved.Policy.Agents)) {
		if hook.ValidateAgentName(name) != nil || strings.ContainsFunc(name, unicode.IsControl) {
			continue
		}
		b.WriteString(name + candidateSep + stripControl(resolved.Policy.Agents[name]) + "\n")
	}
	return b.String()
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}
