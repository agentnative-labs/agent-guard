package hook

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const panicHarness = "panicking"

func panicking([]byte) (request, bool, error) { panic("boom") }

func TestRunRecoversFromAdapterPanic(t *testing.T) {
	t.Cleanup(func() { delete(adapters, panicHarness) })
	const want = FailurePrefix + ": panic: boom"
	run := func(report reporter) (int, string, string) {
		adapters[panicHarness] = adapter{parse: panicking, report: report}
		var out, errOut bytes.Buffer
		code := Run([]string{panicHarness}, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	if code, out, errOut := run(reportExitCode); code != ExitBlock || out != "" || errOut != want+"\n" {
		t.Errorf("exit code protocol: exit %d stdout %q stderr %q", code, out, errOut)
	}
	code, out, errOut := run(reportClaude)
	if reason, ok := ClaudeDenyReason(out); code != ExitAllow || !ok || reason != want || errOut != "" {
		t.Errorf("claude protocol: exit %d stdout %q stderr %q", code, out, errOut)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestClaudeFallsBackToExitCodeWhenStdoutFails(t *testing.T) {
	var errOut bytes.Buffer
	const text = BlockedPrefix + " for agent x (role y)\n- rm x: cause"
	if code := reportClaude(failingWriter{}, &errOut, text); code != ExitBlock || errOut.String() != text+"\n" {
		t.Errorf("exit %d stderr %q", code, errOut.String())
	}
}

func TestBlockTextPrintsEachAdviceOnce(t *testing.T) {
	const (
		innerAdvice = "inner advice"
		outerAdvice = "outer advice"
	)
	d := engine.Decision{Verdict: engine.VerdictDenied, Agent: "a", Role: "r", Explanations: []engine.Explanation{
		{Source: "xargs x", Verdict: engine.VerdictDenied, Reason: "outer cause", Advice: outerAdvice, InnerAdvice: []string{innerAdvice, outerAdvice}},
		{Source: "y", Verdict: engine.VerdictDenied, Reason: "cause\n- fake: z", Advice: innerAdvice + "\x1b"},
	}}
	want := BlockedPrefix + " for agent a (role r)\n- xargs x: outer cause\n- y: cause\\n- fake: z\n" +
		innerAdvice + "\n" + outerAdvice + "\n" + innerAdvice + "\\x1b"
	if got := blockText(d, policy.RepoFile{}); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

func TestClaudeDenyReason(t *testing.T) {
	var out bytes.Buffer
	if code := reportClaude(&out, &bytes.Buffer{}, "a <b> & \"c\"\nd"); code != ExitAllow {
		t.Fatalf("exit %d", code)
	}
	if reason, ok := ClaudeDenyReason(out.String()); !ok || reason != "a <b> & \"c\"\nd" {
		t.Errorf("reason %q ok %v from %q", reason, ok, out.String())
	}
	for _, stdout := range []string{
		"",
		"not json",
		`{}`,
		`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"x"}}`,
		`{"hookSpecificOutput":{"hookEventName":"PostToolUse","permissionDecision":"deny","permissionDecisionReason":"x"}}`,
		`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":1}}`,
		`{"hookSpecificOutput":"deny"}`,
	} {
		if _, ok := ClaudeDenyReason(stdout); ok {
			t.Errorf("%q must not read as a deny", stdout)
		}
	}
}
