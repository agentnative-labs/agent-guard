// Package hook adapts harness hook protocols to the decision engine.
package hook

import (
	"fmt"
	"io"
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

func decide(req request) (engine.Decision, error) {
	loaded, err := policy.Load()
	if err != nil {
		return engine.Decision{}, fmt.Errorf("policy error: %w", err)
	}
	return engine.Decide(loaded.Policy, req.agent, req.cwd, req.command), nil
}

// blockReason is the text the model sees: a header, then one line per denied explanation.
func blockReason(d engine.Decision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "agent-guard: blocked for agent %s (role %s)\n", d.AgentName(), d.Role)
	for _, x := range d.Explanations {
		if x.Verdict == engine.VerdictDenied {
			fmt.Fprintf(&b, "%s\n", x.Line(d.Role))
		}
	}
	return b.String()
}

func failClosed(stderr io.Writer, detail string) {
	printf(stderr, "agent-guard: guard failure, command blocked: %s\n", detail)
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
