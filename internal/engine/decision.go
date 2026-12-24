// Package engine decides whether a shell command may run for an agent under a policy.
package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/policy"
)

type Verdict int

const (
	VerdictAllowed Verdict = iota + 1
	VerdictDenied
)

func (v Verdict) String() string {
	if v == VerdictAllowed {
		return "allowed"
	}
	return "denied"
}

// Subject names what an Explanation is about.
type Subject string

const (
	SubjectCommand       Subject = "command"
	SubjectParse         Subject = "parse error"
	SubjectProtectedPath Subject = "protected path"
)

// Explanation is the decision for one simple command, unanalysable construct or the whole input.
type Explanation struct {
	Subject Subject
	Source  string
	Verdict Verdict
	// Layer and Matched identify the allow entry or rule that allowed it, or the protected path that denied it; Reason is the specific cause of a deny.
	Layer   policy.Layer
	Matched string
	Reason  string
	// Advice is what the model should do instead; it is shared by many denials, so the hook prints each distinct advice once.
	Advice string
	// InnerAdvice is the advice of the command a rule such as xargs delegated to; the cause stays inside Reason.
	InnerAdvice []string
}

type Decision struct {
	Verdict      Verdict
	Agent        string
	Role         string
	Cwd          string
	Explanations []Explanation
}

// NoAgentLabel is the display name of a decision made without an agent.
const NoAgentLabel = "none"

// AgentName is the agent for display, NoAgentLabel when there was none.
func (d Decision) AgentName() string {
	if d.Agent == "" {
		return NoAgentLabel
	}
	return d.Agent
}

// Line renders one explanation for the role it was decided under.
func (x Explanation) Line(role string) string {
	if x.Verdict == VerdictAllowed {
		line := fmt.Sprintf("%s: %s, role %s, rule %q", x.Verdict, x.Layer, role, x.Matched)
		if x.Reason != "" {
			line += " (" + x.Reason + ")"
		}
		return line
	}
	return fmt.Sprintf("%s: role %s, %s %q: %s", x.Verdict, role, x.Subject, x.Source, x.Message())
}

const adviceSeparator = ". "

// AdviceLines are the non-empty advice sentences of the explanation, inner command first.
func (x Explanation) AdviceLines() []string {
	var lines []string
	for _, a := range append(slices.Clone(x.InnerAdvice), x.Advice) {
		if a != "" {
			lines = append(lines, a)
		}
	}
	return lines
}

// Message is the cause followed by the advice, if any.
func (x Explanation) Message() string {
	return strings.Join(append([]string{x.Reason}, x.AdviceLines()...), adviceSeparator)
}
