// Package hook adapts harness hook protocols to the decision engine.
package hook

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

// Exit codes of the hook command; the harness contract gives them their meaning.
const (
	ExitAllow = 0
	ExitBlock = 2
)

const HarnessClaude = "claude"

// Prefixes the hook writes to stderr when it blocks; doctor recognizes a working decision by them.
const (
	BlockedPrefix = "agent-guard: blocked"
	FailurePrefix = "agent-guard: guard failure, command blocked"
)

// adapter reads one harness payload from stdin, decides, and returns the exit code.
type adapter func(stdin io.Reader, stdout, stderr io.Writer) int

var adapters = map[string]adapter{
	HarnessClaude: runClaude,
}

// Run executes `hook HARNESS`; every failure path blocks.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			failClosed(stderr, fmt.Sprintf("panic: %v", r))
			code = ExitBlock
		}
	}()
	if len(args) != 1 {
		failClosed(stderr, fmt.Sprintf("hook expects exactly one HARNESS, supported: %s", supported()))
		return ExitBlock
	}
	run, ok := adapters[args[0]]
	if !ok {
		failClosed(stderr, fmt.Sprintf("unknown harness %q, supported: %s", args[0], supported()))
		return ExitBlock
	}
	return run(stdin, stdout, stderr)
}

// request is what a harness payload reduces to.
type request struct {
	agent   string
	cwd     string
	command string
}

// decide resolves the policy for the payload's cwd, or the process directory when the payload has none.
func decide(req request) (engine.Decision, policy.Resolved, error) {
	cwd := req.cwd
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return engine.Decision{}, policy.Resolved{}, err
		}
		cwd = wd
	}
	resolved, err := policy.Resolve(cwd)
	if err != nil {
		return engine.Decision{}, resolved, fmt.Errorf("policy error: %w", err)
	}
	return engine.Decide(resolved.Policy, req.agent, cwd, req.command), resolved, nil
}

// blockReason is the text the model sees: a header, then one line per denied explanation, then a note when an untrusted repository file was skipped.
func blockReason(d engine.Decision, repo policy.RepoFile) string {
	var b strings.Builder
	fmt.Fprintf(&b, BlockedPrefix+" for agent %s (role %s)\n", d.AgentName(), d.Role)
	for _, x := range d.Explanations {
		if x.Verdict == engine.VerdictDenied {
			fmt.Fprintf(&b, "%s\n", x.Line(d.Role))
		}
	}
	if repo.Status == policy.RepoUntrusted {
		fmt.Fprintf(&b, "note: %s is not trusted, so its rules were not applied; ask the user to run agent-guard trust\n", repo.Path)
	}
	return b.String()
}

func failClosed(stderr io.Writer, detail string) {
	printf(stderr, FailurePrefix+": %s\n", detail)
}

func supported() string {
	names := make([]string, 0, len(adapters))
	for name := range adapters {
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
