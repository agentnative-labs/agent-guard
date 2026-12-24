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
	"strconv"
	"strings"
	"unicode"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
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

// Prefixes that start every block text; doctor recognizes a working decision by them.
const (
	BlockedPrefix = "agent-guard: blocked"
	FailurePrefix = "agent-guard: guard failure, command blocked"
)

const (
	invalidPayload = "invalid hook payload: "
	hookCommand    = "hook"
	lineBreak      = "\n"
	itemLead       = "- "
)

// parser reduces one harness payload to a request; check false means there is no shell command to decide.
type parser func(data []byte) (req request, check bool, err error)

// reporter hands a block text to the harness and returns the exit code; it must block even when its output fails.
type reporter func(stdout, stderr io.Writer, text string) int

// adapter is one harness protocol: how its payload reads and how it is told about a block.
type adapter struct {
	parse  parser
	report reporter
}

var adapters = map[string]adapter{
	HarnessClaude: {parse: parseClaude, report: reportClaude},
	HarnessCodex:  {parse: parseCodex, report: reportExitCode},
	HarnessPi:     {parse: parsePi, report: reportExitCode},
	// The pi extension and hand-written shims share one neutral payload.
	HarnessGeneric: {parse: parseGeneric, report: reportExitCode},
}

// Run executes `hook HARNESS [--agent NAME]`; every failure path blocks.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	// Until the harness and its flags are known, there is no protocol but the exit code.
	report := reporter(reportExitCode)
	defer func() {
		if r := recover(); r != nil {
			code = report(stdout, stderr, failureText(fmt.Sprintf("panic: %v", r)))
		}
	}()
	fail := func(detail string) int { return report(stdout, stderr, failureText(detail)) }
	if len(args) == 0 {
		return fail(fmt.Sprintf("hook expects HARNESS [--%s NAME], supported: %s", AgentFlag, supported()))
	}
	a, ok := adapters[args[0]]
	if !ok {
		return fail(fmt.Sprintf("unknown harness %q, supported: %s", args[0], supported()))
	}
	fallbackAgent, err := parseAgentFlag(args[1:])
	if err != nil {
		return fail(fmt.Sprintf("%v; usage: hook HARNESS [--%s NAME], supported: %s", err, AgentFlag, supported()))
	}
	report = a.report
	data, err := io.ReadAll(stdin)
	if err != nil {
		return fail(err.Error())
	}
	req, check, err := a.parse(data)
	if err != nil {
		return fail(err.Error())
	}
	if !check {
		return ExitAllow
	}
	if req.agent == "" {
		req.agent = fallbackAgent
	}
	if req.agent == "" {
		if req.agent, err = envAgent(); err != nil {
			return fail(err.Error())
		}
	}
	d, resolved, err := decide(req)
	if err != nil {
		return fail(err.Error())
	}
	// An allow is never reported, so the harness's own permission prompts still apply.
	if d.Verdict == engine.VerdictAllowed {
		return ExitAllow
	}
	return report(stdout, stderr, blockText(d, resolved.Repo))
}

// reportExitCode is the plain contract: the text on stderr and exit code 2.
func reportExitCode(_, stderr io.Writer, text string) int {
	printf(stderr, "%s%s", text, lineBreak)
	return ExitBlock
}

// NewFlagSet is the flag set of the hook command after its harness argument.
func NewFlagSet(output io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(hookCommand, flag.ContinueOnError)
	fs.SetOutput(output)
	return fs, fs.String(AgentFlag, "", "")
}

func parseAgentFlag(args []string) (string, error) {
	fs, agent := NewFlagSet(io.Discard)
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return *agent, nil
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

// blockText is the text the model sees, without a trailing newline: a header, one line per denied item with its
// cause, each distinct advice once in first-appearance order, then a note when an untrusted repository file was skipped.
func blockText(d engine.Decision, repo policy.RepoFile) string {
	lines := []string{fmt.Sprintf("%s for agent %s (role %s)", BlockedPrefix, d.AgentName(), d.Role)}
	var advice []string
	for _, x := range d.Explanations {
		if x.Verdict != engine.VerdictDenied {
			continue
		}
		lines = append(lines, itemLead+escapeControl(x.Source)+": "+escapeControl(x.Reason))
		for _, a := range x.AdviceLines() {
			if a = escapeControl(a); !slices.Contains(advice, a) {
				advice = append(advice, a)
			}
		}
	}
	lines = append(lines, advice...)
	if repo.Status == policy.RepoUntrusted {
		lines = append(lines, fmt.Sprintf("note: %s is not trusted, so its rules were not applied; ask the user to run agent-guard trust", repo.Path))
	}
	return strings.Join(lines, lineBreak)
}

// escapeControl keeps a command's newlines and other control characters from splitting its item line.
func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		quoted := strconv.QuoteRune(r)
		b.WriteString(quoted[1 : len(quoted)-1])
	}
	return b.String()
}

func failureText(detail string) string {
	return FailurePrefix + ": " + detail
}

// Harnesses lists the harness names the hook command accepts, sorted.
func Harnesses() []string {
	names := make([]string, 0, len(adapters))
	for name := range adapters {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func supported() string {
	return strings.Join(Harnesses(), ", ")
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
