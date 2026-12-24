package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/policy"
)

func parse(t *testing.T, src string) policy.File {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

func merge(t *testing.T, global string) (*policy.Policy, error) {
	t.Helper()
	builtin, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return policy.Merge(
		policy.Source{Layer: policy.LayerBuiltIn, File: builtin},
		policy.Source{Layer: policy.LayerGlobal, File: parse(t, global)},
	)
}

func TestBuiltinShape(t *testing.T) {
	p, err := policy.Merge(mustBuiltin(t))
	if err != nil {
		t.Fatal(err)
	}
	if p.DefaultRole != "unrestricted" || len(p.Agents) != 0 || len(p.DenyAlways) != 0 {
		t.Errorf("unexpected built-in shape: %+v", p)
	}
	for _, name := range []string{"readonly", "writer", "unrestricted"} {
		if p.Roles[name] == nil {
			t.Errorf("missing role %s", name)
		}
	}
	if p.Roles["readonly"].Unrestricted() || !p.Roles["writer"].Unrestricted() {
		t.Error("unrestricted classification is wrong")
	}
}

func mustBuiltin(t *testing.T) policy.Source {
	t.Helper()
	f, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return policy.Source{Layer: policy.LayerBuiltIn, File: f}
}

func TestStrictDecoding(t *testing.T) {
	for _, src := range []string{
		"version: 1\nbogus: 1\n",
		"version: 1\nroles:\n  r:\n    allow: [a]\n    extra: 1\n",
		"version: 1\nprojects:\n  p:\n    nope: {}\n",
		"version: 1\n---\nversion: 1\ndeny_always: [rm]\n",
		"version: 1\n---\nnot: [valid\n",
	} {
		if _, err := policy.Parse([]byte(src)); err == nil {
			t.Errorf("expected a decode error for %q", src)
		}
	}
	for _, src := range []string{"", "---\nversion: 1\n"} {
		if _, err := policy.Parse([]byte(src)); err != nil {
			t.Errorf("%q: %v", src, err)
		}
	}
}

func TestProjectsAreNotAppliedByTheGlobalMerge(t *testing.T) {
	p, err := merge(t, "version: 1\nprojects:\n  github.com/x/y:\n    roles:\n      readonly:\n        allow: [\"./dev\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range p.Roles["readonly"].Allow {
		if e.Text == "./dev" {
			t.Error("a projects entry applies only when its project is resolved")
		}
	}
}

func TestValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"wrong version", "version: 2\n", "unsupported version"},
		{"missing version", "default_role: readonly\n", "unsupported version"},
		{"agent to undefined role", "version: 1\nagents:\n  a: ghost\n", "undefined role"},
		{"undefined default role", "version: 1\ndefault_role: ghost\n", "default_role"},
		{"unregistered rule", "version: 1\nroles:\n  readonly:\n    rules:\n      sed: nope\n", "unregistered rule"},
		{"empty allow entry", "version: 1\nroles:\n  readonly:\n    allow: [\"  \"]\n", "empty"},
		{"empty deny entry", "version: 1\nroles:\n  readonly:\n    deny: [\"\"]\n", "empty"},
		{"empty deny_always entry", "version: 1\ndeny_always: [\"\"]\n", "empty"},
		{"empty project entry", "version: 1\nprojects:\n  p:\n    roles:\n      readonly:\n        allow: [\"\"]\n", "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := merge(t, tt.src)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestMergeLayers(t *testing.T) {
	p, err := merge(t, `version: 1
default_role: readonly
deny_always: ["git push"]
roles:
  readonly:
    allow: ["git stash"]
    deny: ["cat secrets"]
    rules:
      sed: no-inplace
  custom:
    allow: [ls]
agents:
  explorer: readonly
`)
	if err != nil {
		t.Fatal(err)
	}
	ro := p.Roles["readonly"]
	last := ro.Allow[len(ro.Allow)-1]
	if last.Text != "git stash" || last.Layer != policy.LayerGlobal || ro.Allow[0].Layer != policy.LayerBuiltIn {
		t.Errorf("allow lists must append and keep their layer: first=%+v last=%+v", ro.Allow[0], last)
	}
	if len(ro.Deny) != 1 || ro.Deny[0].Layer != policy.LayerGlobal {
		t.Errorf("deny = %+v", ro.Deny)
	}
	if ref := ro.Rules["sed"]; ref.Name != "no-inplace" || ref.Layer != policy.LayerGlobal {
		t.Errorf("rule override = %+v", ref)
	}
	if ref := ro.Rules["git"]; ref.Layer != policy.LayerBuiltIn {
		t.Errorf("untouched rule must keep the built-in layer: %+v", ref)
	}
	if p.DefaultRole != "readonly" || len(p.DenyAlways) != 1 || p.Roles["custom"] == nil {
		t.Errorf("unexpected merge: %+v", p)
	}
	if policy.LayerBuiltIn.String() != "built-in" || policy.LayerGlobal.String() != "global policy" || policy.LayerGlobal <= policy.LayerBuiltIn {
		t.Error("layers must be ordered and named")
	}
}

func TestRoleFor(t *testing.T) {
	p, err := merge(t, "version: 1\nagents:\n  explorer: readonly\n  implementer: writer\n")
	if err != nil {
		t.Fatal(err)
	}
	for agent, want := range map[string]string{
		"explorer":    "readonly",
		"implementer": "writer",
		"stranger":    "unrestricted",
		"":            "unrestricted",
	} {
		if got := p.RoleFor(agent); got != want {
			t.Errorf("RoleFor(%q) = %q, want %q", agent, got, want)
		}
	}
}

func TestEntryMatching(t *testing.T) {
	p, err := merge(t, "version: 1\nroles:\n  readonly:\n    allow: [\"git diff\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	var diff policy.Entry
	for _, e := range p.Roles["readonly"].Allow {
		if e.Text == "git diff" {
			diff = e
		}
	}
	if !diff.Matches([]string{"git", "diff", "--stat"}) || diff.Matches([]string{"git", "difftool"}) || diff.Matches([]string{"git"}) {
		t.Error("entries must match as token prefixes")
	}
	if !p.Roles["writer"].Allow[0].Matches([]string{"anything", "at", "all"}) {
		t.Error("* must match any command")
	}
}

func TestEntryExtends(t *testing.T) {
	entry := policy.Entry{Text: "git stash pop", Tokens: []string{"git", "stash", "pop"}}
	wildcard := policy.Entry{Text: policy.Wildcard, Tokens: []string{policy.Wildcard}}
	tests := []struct {
		name  string
		entry policy.Entry
		argv  []string
		want  bool
	}{
		{"prefix shorter than entry", entry, []string{"git", "stash"}, true},
		{"one token", entry, []string{"git"}, true},
		{"equal length", entry, []string{"git", "stash", "pop"}, false},
		{"longer", entry, []string{"git", "stash", "pop", "x"}, false},
		{"mismatching token", entry, []string{"git", "log"}, false},
		{"empty argv is a prefix of every entry", entry, nil, true},
		{"wildcard already matches", wildcard, []string{"git"}, false},
		{"wildcard with empty argv", wildcard, nil, false},
	}
	for _, tt := range tests {
		if got := tt.entry.Extends(tt.argv); got != tt.want {
			t.Errorf("%s: Extends(%q) = %v, want %v", tt.name, tt.argv, got, tt.want)
		}
	}
}

func TestLoadFrom(t *testing.T) {
	dir := t.TempDir()

	if l, err := policy.LoadFrom(filepath.Join(dir, "missing.yaml")); err != nil || l.Policy == nil {
		t.Errorf("a missing file means built-in only: %v", err)
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("version: 1\nunknown: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.LoadFrom(bad); err == nil {
		t.Error("an invalid file must be an error")
	}

	if _, err := policy.LoadFrom(dir); err == nil {
		t.Error("an unreadable file must be an error")
	}
}

func TestGlobalPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg")
	got, err := policy.GlobalPath()
	if err != nil || got != filepath.Join("/xdg", "agent-guard", "policy.yaml") {
		t.Errorf("got %q, %v", got, err)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/home/u")
	got, err = policy.GlobalPath()
	if err != nil || got != filepath.Join("/home/u", ".config", "agent-guard", "policy.yaml") {
		t.Errorf("got %q, %v", got, err)
	}
}
