package engine_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
)

func TestSyntaxCheckToolsThroughReadonly(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	tests := []struct {
		command string
		want    engine.Verdict
	}{
		{"shellcheck scripts/build-site.sh", engine.VerdictAllowed},
		{"shellcheck -x scripts/a.sh | head -20", engine.VerdictAllowed},
		{"node --check site/demo/a.js", engine.VerdictAllowed},
		{"bash -n scripts/build-site.sh && shellcheck scripts/build-site.sh", engine.VerdictAllowed},
		{"fd -e sh | xargs shellcheck", engine.VerdictAllowed},
		{"node site/demo/a.js", engine.VerdictDenied},
		{"bash scripts/build-site.sh", engine.VerdictDenied},
		{"sh scripts/build-site.sh", engine.VerdictDenied},
		{"zsh -n scripts/build-site.sh", engine.VerdictDenied},
		{"bash -c 'ls; rm x'", engine.VerdictDenied},
		{"bash -c 'ls'", engine.VerdictAllowed},
		{"sh -c 'ls'", engine.VerdictAllowed},
		{"bash -c ls extra", engine.VerdictDenied},
		{"for f in site/demo/*.js; do node --check \"$f\"; done", engine.VerdictDenied},
		{"fd -e js | xargs node --check", engine.VerdictDenied},
		{"fd -e sh | xargs bash -n", engine.VerdictDenied},
		{"fd -e sh | xargs sh -n", engine.VerdictDenied},
		{"NODE_OPTIONS=--require=./x node --check a.js", engine.VerdictDenied},
		{"bash -n +n <<< 'touch /tmp/x'", engine.VerdictDenied},
		{"echo 'rm -rf x' | sh -n +n", engine.VerdictDenied},
	}
	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			if d := decide(p, agentReadonly, tt.command); d.Verdict != tt.want {
				t.Fatalf("got %s, want %s: %+v", d.Verdict, tt.want, d.Explanations)
			}
		})
	}
}

func TestSyntaxCheckReasonsThroughEngine(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	for command, want := range map[string]string{
		"for f in site/demo/*.js; do node --check \"$f\"; done": "literal file operand",
		"fd -e js | xargs node --check":                         "appends operands from stdin",
		"node a.js":                                             "node --check FILE",
		"bash a.sh":                                             "bash -n FILE",
	} {
		d := decide(p, agentReadonly, command)
		if d.Verdict != engine.VerdictDenied {
			t.Fatalf("%q: got %s", command, d.Verdict)
		}
		found := false
		for _, x := range d.Explanations {
			found = found || strings.Contains(x.Reason, want)
		}
		if !found {
			t.Errorf("%q: no reason contains %q: %+v", command, want, d.Explanations)
		}
	}
}
