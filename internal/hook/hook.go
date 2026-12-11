// Package hook adapts harness hook protocols to the decision engine.
package hook

import (
	"encoding/json"
	"errors"
	"flag"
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

const (
	HarnessClaude = "claude"
	HarnessCodex  = "codex"
	HarnessPi     = "pi"
	// HarnessGeneric is a hook name only: the documented stdin contract for harnesses agent-guard does not support.
	HarnessGeneric = "generic"
)

// AgentFlag names the agent identity used when the payload carries none.
const AgentFlag = "agent"

// Prefixes the hook writes to stderr when it blocks; doctor recognizes a working decision by them.
const (
	BlockedPrefix = "agent-guard: policy decision, blocked"
	FailurePrefix = "agent-guard: guard failure, command blocked"
)

// outputLead starts every blocking message so it begins on its own line after the harness's bracketed command label.
const outputLead = "\n"

// HasPrefix reports whether a hook's stderr starts with prefix, ignoring the leading newline.
func HasPrefix(stderr, prefix string) bool {
	return strings.HasPrefix(strings.TrimLeft(stderr, outputLead), prefix)
}

const (
	invalidPayload = "invalid hook payload: "
	hookCommand    = "hook"
)

// parser reduces one harness payload to a request; check false means there is no shell command to decide.
type parser func(data []byte) (req request, check bool, err error)

var adapters = map[string]parser{
	HarnessClaude: parseClaude,
	HarnessCodex:  parseCodex,
	HarnessPi:     parsePi,
	// The pi extension and hand-written shims share one neutral payload.
	HarnessGeneric: parseGeneric,
}

// Run executes `hook HARNESS [--agent NAME]`; every failure path blocks.
func Run(args []string, stdin io.Reader, _, stderr io.Writer) (code int) {
	defer func() {
		if r := recover(); r != nil {
			failClosed(stderr, fmt.Sprintf("panic: %v", r))
			code = ExitBlock
		}
	}()
	if len(args) == 0 {
		failClosed(stderr, fmt.Sprintf("hook expects HARNESS [--%s NAME], supported: %s", AgentFlag, supported()))
		return ExitBlock
	}
	parse, ok := adapters[args[0]]
	if !ok {
		failClosed(stderr, fmt.Sprintf("unknown harness %q, supported: %s", args[0], supported()))
		return ExitBlock
	}
	fallbackAgent, err := parseAgentFlag(args[1:])
	if err != nil {
		failClosed(stderr, fmt.Sprintf("%v; usage: hook HARNESS [--%s NAME], supported: %s", err, AgentFlag, supported()))
		return ExitBlock
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		failClosed(stderr, err.Error())
		return ExitBlock
	}
	req, check, err := parse(data)
	if err != nil {
		failClosed(stderr, err.Error())
		return ExitBlock
	}
	if !check {
		return ExitAllow
	}
	if req.agent == "" {
		req.agent = fallbackAgent
	}
	return decideAndReport(req, stderr)
}

func parseAgentFlag(args []string) (string, error) {
	fs := flag.NewFlagSet(hookCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	agent := fs.String(AgentFlag, "", "")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return *agent, nil
}

// decideAndReport never prints an allow decision, so the harness's own permission prompts still apply.
func decideAndReport(req request, stderr io.Writer) int {
	d, resolved, err := decide(req)
	if err != nil {
		failClosed(stderr, err.Error())
		return ExitBlock
	}
	if d.Verdict == engine.VerdictAllowed {
		return ExitAllow
	}
	printf(stderr, "%s", blockReason(d, resolved.Repo))
	return ExitBlock
}

// decodeObject reads the top-level payload object; JSON null decodes to an empty map.
func decodeObject(data []byte) (map[string]json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, errors.New(invalidPayload + err.Error())
	}
	return top, nil
}

// stringFields reads several exact keys with stringField.
func stringFields(obj map[string]json.RawMessage, keys ...string) ([]string, error) {
	out := make([]string, len(keys))
	for i, key := range keys {
		var err error
		if out[i], err = stringField(obj, key); err != nil {
			return nil, errors.New(invalidPayload + key + ": " + err.Error())
		}
	}
	return out, nil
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
	fmt.Fprintf(&b, outputLead+BlockedPrefix+" for agent %s (role %s)\n", d.AgentName(), d.Role)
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
	printf(stderr, outputLead+FailurePrefix+": %s\n", detail)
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
