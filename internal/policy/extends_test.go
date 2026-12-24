package policy_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	researcherPolicy = `version: 1
roles:
  researcher:
    extends: readonly
    allow:
      - curl
agents:
  researcher: researcher
`
	researcherAgent = "researcher"
)

func decideGlobal(t *testing.T, global, agent, command string) engine.Decision {
	t.Helper()
	p, err := merge(t, global)
	if err != nil {
		t.Fatal(err)
	}
	return engine.Decide(p, agent, t.TempDir(), command)
}

func TestGlobalExtendsInheritsParent(t *testing.T) {
	for command, want := range map[string]engine.Verdict{
		"ls":              engine.VerdictAllowed,
		"git status":      engine.VerdictAllowed,
		"git push":        engine.VerdictDenied,
		"sed -n 1p f":     engine.VerdictAllowed,
		"sed -i s/a/b/ f": engine.VerdictDenied,
		"curl example":    engine.VerdictAllowed,
		"rg foo":          engine.VerdictAllowed,
		"rm x":            engine.VerdictDenied,
	} {
		if d := decideGlobal(t, researcherPolicy, researcherAgent, command); d.Verdict != want {
			t.Errorf("%q: got %s, want %s", command, d.Verdict, want)
		}
	}

	p, err := merge(t, researcherPolicy)
	if err != nil {
		t.Fatal(err)
	}
	child := p.Roles["researcher"]
	if !hasAllow(child, "ls", policy.LayerBuiltIn) || !hasAllow(child, "curl", policy.LayerGlobal) || child.Rules["git"].Layer != policy.LayerBuiltIn {
		t.Errorf("entries must keep their original layer: %+v", child)
	}
	if got := decideGlobal(t, researcherPolicy, researcherAgent, "ls").Explanations[0].Layer; got != policy.LayerBuiltIn {
		t.Errorf("inherited allow explained by %s", got)
	}
	if got := decideGlobal(t, researcherPolicy, researcherAgent, "curl x").Explanations[0].Layer; got != policy.LayerGlobal {
		t.Errorf("own allow explained by %s", got)
	}
}

func TestGlobalExtendsOwnDenyAndRules(t *testing.T) {
	const src = `version: 1
roles:
  researcher:
    extends: readonly
    deny: [ls]
    rules:
      sed: no-inplace
agents:
  researcher: researcher
  explorer: readonly
`
	if d := decideGlobal(t, src, researcherAgent, "ls"); d.Verdict != engine.VerdictDenied {
		t.Errorf("own deny must win over the inherited allow: %+v", d)
	}
	if d := decideGlobal(t, src, "explorer", "ls"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("the parent must be unaffected: %+v", d)
	}
	const substitute = "sed s/a/b/ f"
	if d := decideGlobal(t, src, researcherAgent, substitute); d.Verdict != engine.VerdictAllowed {
		t.Errorf("own rule must override the inherited one: %+v", d)
	}
	if d := decideGlobal(t, src, "explorer", substitute); d.Verdict != engine.VerdictDenied {
		t.Errorf("the parent keeps its rule: %+v", d)
	}
}

func TestGlobalExtendsChainAndUnrestricted(t *testing.T) {
	const src = `version: 1
roles:
  a:
    extends: b
    allow: [one]
  b:
    extends: c
    allow: [two]
  c:
    allow: [three]
  free:
    extends: writer
agents:
  a: a
  free: free
`
	for _, command := range []string{"one", "two", "three"} {
		if d := decideGlobal(t, src, "a", command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("chain %q: %+v", command, d)
		}
	}
	if d := decideGlobal(t, src, "a", "four"); d.Verdict != engine.VerdictDenied {
		t.Errorf("chain must stay restricted: %+v", d)
	}
	p, err := merge(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Roles["free"].Unrestricted() {
		t.Error("a child of an unrestricted role must be unrestricted")
	}
	if d := decideGlobal(t, src, "free", "anything"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("%+v", d)
	}
}

func TestGlobalExtendsParentDefinedLater(t *testing.T) {
	const src = `version: 1
roles:
  child:
    extends: parent
  parent:
    allow: [tool]
agents:
  child: child
`
	if d := decideGlobal(t, src, "child", "tool"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("%+v", d)
	}
}

func TestGlobalExtendsErrors(t *testing.T) {
	tests := []struct {
		name, src string
		want      []string
	}{
		{"undefined parent", "version: 1\nroles:\n  kid: {extends: ghost}\n", []string{"kid", "ghost", "undefined"}},
		{"self", "version: 1\nroles:\n  loop: {extends: loop}\n", []string{"loop", "cycle"}},
		{"cycle", "version: 1\nroles:\n  a: {extends: b}\n  b: {extends: a}\n", []string{"a", "b", "cycle"}},
		{"existing built-in role", "version: 1\nroles:\n  readonly: {extends: writer}\n", []string{"readonly", "cannot be re-parented"}},
		{"parent only in a project layer", "version: 1\nroles:\n  kid: {extends: mine}\nprojects:\n  p:\n    define_roles:\n      mine: {allow: [x]}\n", []string{"kid", "mine", "undefined"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := merge(t, tt.src)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, part := range tt.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("err = %v, want it to contain %q", err, part)
				}
			}
		})
	}
}

func TestGlobalExtendsErrorNamesFile(t *testing.T) {
	e := newEnv(t, "version: 1\nroles:\n  readonly: {extends: writer}\n")
	_, err := policy.LoadFrom(e.globalPath)
	if err == nil || !strings.Contains(err.Error(), e.globalPath) {
		t.Errorf("err = %v, want it to name %s", err, e.globalPath)
	}
}

func TestProjectRolesCannotExtend(t *testing.T) {
	for _, src := range []string{
		"version: 1\nprojects:\n  p:\n    roles:\n      readonly: {extends: writer}\n",
		"version: 1\nroles:\n  readonly: {rules: {sed: print-only}}\nprojects:\n  p:\n    roles:\n      readonly: {extends: writer}\n",
	} {
		if _, err := policy.Parse([]byte(src)); err == nil {
			t.Errorf("%q: roles in a project layer must not decode extends", src)
		}
	}
}

func TestGlobalExtendsAcrossLayers(t *testing.T) {
	e := newEnv(t, `version: 1
roles:
  researcher:
    extends: readonly
    allow: [curl]
projects:
  github.com/example/demo:
    roles:
      readonly:
        allow: [late]
agents:
  researcher: researcher
`)
	e.writeRepo(`version: 1
define_roles:
  deep:
    extends: researcher
    allow: [mine]
agents:
  deeper: deep
`)
	e.trustRepo()
	r := e.mustResolve()
	if !hasAllow(r.Policy.Roles["researcher"], "late", policy.LayerProjectEntry) {
		t.Error("a projects entry on the parent must reach the child")
	}
	for command, want := range map[string]engine.Verdict{
		"late":       engine.VerdictAllowed,
		"curl x":     engine.VerdictAllowed,
		"git status": engine.VerdictAllowed,
		"mine":       engine.VerdictAllowed,
		"rm x":       engine.VerdictDenied,
	} {
		if d := engine.Decide(r.Policy, "deeper", e.root, command); d.Verdict != want {
			t.Errorf("deeper %q: got %s", command, d.Verdict)
		}
	}
	if d := engine.Decide(r.Policy, researcherAgent, e.root, "late"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("researcher: %+v", d)
	}
}
