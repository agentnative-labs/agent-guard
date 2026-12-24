package engine_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	unseenAgent  = "r"
	unseenAgents = "agents:\n  r: reader\n"
	xargsRule    = "      xargs: inner-command-checked\n"
)

func reasonsOf(d engine.Decision) string {
	var out []string
	for _, x := range d.Explanations {
		out = append(out, x.Reason)
	}
	return strings.Join(out, "\n")
}

func checkVerdicts(t *testing.T, p *policy.Policy, tests []struct {
	command string
	want    engine.Verdict
},
) {
	t.Helper()
	for _, tt := range tests {
		if d := decide(p, unseenAgent, tt.command); d.Verdict != tt.want {
			t.Errorf("%q: got %s, want %s (%s)", tt.command, d.Verdict, tt.want, reasonsOf(d))
		}
	}
}

func TestXargsDenyEntryExtendedByOperands(t *testing.T) {
	p := globalPolicy(t, "version: 1\nroles:\n  reader:\n    allow: [cat, echo]\n    deny: [\"cat .env\"]\n    rules:\n"+xargsRule+unseenAgents)
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo .env | xargs cat", engine.VerdictDenied},
		{"echo .env | xargs -I {} cat {}", engine.VerdictDenied},
		{"echo a | xargs cat a.txt", engine.VerdictAllowed},
		{"cat .env", engine.VerdictDenied},
		{"cat a.txt", engine.VerdictAllowed},
	})
	const want = `the command run by xargs is denied: operands added from stdin could turn it into the denied form "cat .env"`
	if got := reasonsOf(decide(p, unseenAgent, "echo .env | xargs cat")); !strings.Contains(got, want) {
		t.Errorf("reason %q, want it to contain %q", got, want)
	}
}

func TestXargsMultiWordDenyEntryExtended(t *testing.T) {
	p := globalPolicy(t, "version: 1\nroles:\n  reader:\n    allow: [\"make check\", echo]\n    deny: [\"make check deploy\"]\n    rules:\n"+xargsRule+unseenAgents)
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo deploy | xargs make check", engine.VerdictDenied},
		{"echo x | xargs make check lint", engine.VerdictAllowed},
	})
}

func TestXargsDenyAlwaysExtendedByOperands(t *testing.T) {
	p := globalPolicy(t, "version: 1\ndeny_always: [\"git push\"]\nroles:\n  reader:\n    allow: [git, echo]\n    rules:\n"+xargsRule+unseenAgents)
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo push | xargs git", engine.VerdictDenied},
		{"echo push | xargs git -C repo", engine.VerdictDenied},
		{"echo x | xargs git log", engine.VerdictAllowed},
	})
}

func TestXargsRoleDenyExtendedAfterGitNormalization(t *testing.T) {
	p := globalPolicy(t, "version: 1\nroles:\n  reader:\n    allow: [git, echo]\n    deny: [\"git push\"]\n    rules:\n"+xargsRule+unseenAgents)
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo push | xargs git", engine.VerdictDenied},
		{"echo push | xargs git -C repo", engine.VerdictDenied},
		{"echo push | xargs git --no-pager", engine.VerdictDenied},
		{"echo x | xargs git -C repo status", engine.VerdictAllowed},
	})
	const want = `the command run by xargs is denied: operands added from stdin could turn it into the denied form "git push"`
	for _, c := range []string{"echo push | xargs git", "echo push | xargs git -C repo", "echo push | xargs git --no-pager"} {
		if got := reasonsOf(decide(p, unseenAgent, c)); !strings.Contains(got, want) {
			t.Errorf("%q: reason %q, want it to contain %q", c, got, want)
		}
	}
}

func TestXargsPlainAllowBeatsRule(t *testing.T) {
	p := globalPolicy(t, "version: 1\nroles:\n  reader:\n    allow: [rg, echo]\n    rules:\n      rg: no-preprocessor\n"+xargsRule+unseenAgents)
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo a | xargs rg foo", engine.VerdictAllowed},
	})
}

func TestXargsExtendingDenyRespectsLayers(t *testing.T) {
	lower, err := policy.Parse([]byte("version: 1\ndefault_role: reader\nroles:\n  reader:\n    allow: [echo]\n    deny: [\"cat .env\"]\n    rules:\n" + xargsRule + unseenAgents))
	if err != nil {
		t.Fatal(err)
	}
	higher, err := policy.Parse([]byte("version: 1\nroles:\n  reader:\n    allow: [cat]\n"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Merge(
		policy.Source{Layer: policy.LayerBuiltIn, File: lower},
		policy.Source{Layer: policy.LayerGlobal, File: higher},
	)
	if err != nil {
		t.Fatal(err)
	}
	checkVerdicts(t, p, []struct {
		command string
		want    engine.Verdict
	}{
		{"echo .env | xargs cat", engine.VerdictAllowed},
		{"cat .env", engine.VerdictAllowed},
	})

	// The built-in readonly allows cat; a deny entry in the higher global layer still wins through xargs.
	p = globalPolicy(t, baseAgents+"roles:\n  readonly:\n    deny: [\"cat .env\"]\n")
	if d := decide(p, agentReadonly, "echo .env | xargs cat"); d.Verdict != engine.VerdictDenied {
		t.Errorf("higher layer deny: got %s (%s)", d.Verdict, reasonsOf(d))
	}
}

func TestXargsRuleGovernedReason(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	const want = `the command run by xargs is denied: "git" is only allowed in the forms its rule checks, and operands added from stdin cannot be checked`
	if got := reasonsOf(decide(p, agentReadonly, "echo a | xargs git log")); !strings.Contains(got, want) {
		t.Errorf("reason %q, want it to contain %q", got, want)
	}
}
