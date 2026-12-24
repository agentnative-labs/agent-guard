package policy_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	fakeHomeDir   = "/home/u"
	readSSHKey    = "cat ~/.ssh/id_rsa"
	unrestricted  = "unrestricted"
	builtinSSH    = "~/.ssh"
	globalKubeDir = "~/.kube"
)

var fakeHome = policy.Home{Dir: fakeHomeDir, User: "u"}

func mergeHome(t *testing.T, home policy.Home, global string) (*policy.Policy, error) {
	t.Helper()
	return policy.MergeWithHome(home, mustBuiltin(t), policy.Source{Layer: policy.LayerGlobal, File: parse(t, global)})
}

func TestProtectedPathsAppendWithLayers(t *testing.T) {
	p, err := mergeHome(t, fakeHome, "version: 1\nprotected_paths: [\"~/.kube/\", \"/etc/secrets\", \"/home/u/.docker/config.json\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []policy.ProtectedPath{
		{Text: builtinSSH, Path: "/home/u/.ssh", Layer: policy.LayerBuiltIn},
		{Text: "~/.aws", Path: "/home/u/.aws", Layer: policy.LayerBuiltIn},
		{Text: "~/.gnupg", Path: "/home/u/.gnupg", Layer: policy.LayerBuiltIn},
		{Text: "~/.config/gh", Path: "/home/u/.config/gh", Layer: policy.LayerBuiltIn},
		{Text: "~/.kube/", Path: "/home/u/.kube", Layer: policy.LayerGlobal},
		{Text: "/etc/secrets", Path: "/etc/secrets", Layer: policy.LayerGlobal},
		{Text: "/home/u/.docker/config.json", Path: "/home/u/.docker/config.json", Layer: policy.LayerGlobal},
	}
	if !reflect.DeepEqual(p.ProtectedPaths, want) || p.Home != fakeHome {
		t.Errorf("got %+v, home %+v", p.ProtectedPaths, p.Home)
	}
}

func TestProtectedPathsUnknownHome(t *testing.T) {
	p, err := mergeHome(t, policy.Home{}, "version: 1\nprotected_paths: [\"~/a/../.kube\"]\n")
	if err != nil {
		t.Fatalf("an unknown home directory is not an error: %v", err)
	}
	if got := p.ProtectedPaths[0].Path; got != builtinSSH {
		t.Errorf("built-in path = %q", got)
	}
	if got := p.ProtectedPaths[len(p.ProtectedPaths)-1].Path; got != globalKubeDir {
		t.Errorf("global path = %q", got)
	}
}

func TestCurrentHomeFromEnvironment(t *testing.T) {
	t.Setenv("HOME", fakeHomeDir+"/")
	t.Setenv("USER", fakeHome.User)
	if got := policy.CurrentHome(); got != fakeHome {
		t.Errorf("got %+v", got)
	}
	for _, value := range []string{"", "relative"} {
		t.Setenv("HOME", value)
		if got := policy.CurrentHome(); got.Dir != "" {
			t.Errorf("HOME=%q: got %+v", value, got)
		}
	}
}

func TestProtectedPathsValidation(t *testing.T) {
	for entry, want := range map[string]string{
		`""`:   "empty",
		`"  "`: "empty",
		".ssh": "absolute",
		`"~"`:  "absolute", "~other/x": "absolute",
		"/":         "root",
		"/a/..":     "root",
		"~/":        "home directory itself",
		"~/a/..":    "home directory itself",
		"/home/u/":  "home directory itself",
		"/HOME/U":   "home directory itself",
		"~/../../x": "",
	} {
		_, err := mergeHome(t, fakeHome, "version: 1\nprotected_paths: ["+entry+"]\n")
		if want == "" {
			if err != nil {
				t.Errorf("%s: %v", entry, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "protected_paths") {
			t.Errorf("%s: err = %v, want %q", entry, err, want)
		}
	}
	if _, err := mergeHome(t, policy.Home{}, "version: 1\nprotected_paths: [\"~/\"]\n"); err == nil {
		t.Error("the home directory itself must be rejected with an unknown home too")
	}
}

func TestProtectedPathsRejectedInProjectLayers(t *testing.T) {
	for _, src := range []string{
		"version: 1\nprojects:\n  p:\n    protected_paths: [\"~/.x\"]\n",
		"version: 1\nprojects:\n  p:\n    roles:\n      readonly: {ignore_protected_paths: true}\n",
		"version: 1\nprojects:\n  p:\n    define_roles:\n      free: {extends: readonly, ignore_protected_paths: true}\n",
	} {
		if _, err := policy.Parse([]byte(src)); err == nil {
			t.Errorf("%q: a projects entry must not decode it", src)
		}
	}
	for _, src := range []string{
		"version: 1\nprotected_paths: [\"~/.x\"]\n",
		"version: 1\nroles:\n  readonly: {ignore_protected_paths: true}\n",
		"version: 1\ndefine_roles:\n  free: {extends: readonly, ignore_protected_paths: true}\n",
	} {
		if _, err := policy.ParseProjectFile([]byte(src)); err == nil {
			t.Errorf("%q: a repository file must not decode it", src)
		}
	}
}

func TestIgnoreProtectedPathsInheritance(t *testing.T) {
	p, err := mergeHome(t, fakeHome, `version: 1
roles:
  free:
    extends: unrestricted
  guarded:
    extends: unrestricted
    ignore_protected_paths: false
  reader:
    extends: readonly
    ignore_protected_paths: true
  reader-child:
    extends: reader
  guarded-child:
    extends: guarded
  exempt-writer:
    extends: writer
    ignore_protected_paths: true
`)
	if err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string]bool{
		"readonly":      false,
		"writer":        false,
		unrestricted:    true,
		"free":          true,
		"guarded":       false,
		"reader":        true,
		"reader-child":  true,
		"guarded-child": false,
		"exempt-writer": true,
	} {
		if got := p.Roles[role].IgnoreProtectedPaths; got != want {
			t.Errorf("%s: ignore_protected_paths = %v, want %v", role, got, want)
		}
	}
}

func TestIgnoreProtectedPathsGlobalOverride(t *testing.T) {
	const global = `version: 1
roles:
  unrestricted:
    ignore_protected_paths: false
  writer:
    ignore_protected_paths: true
agents:
  implementer: writer
`
	p, err := mergeHome(t, fakeHome, global)
	if err != nil {
		t.Fatal(err)
	}
	if d := engine.Decide(p, "", t.TempDir(), readSSHKey); d.Verdict != engine.VerdictDenied {
		t.Errorf("unrestricted without the exemption: %+v", d)
	}
	if d := engine.Decide(p, "implementer", t.TempDir(), readSSHKey); d.Verdict != engine.VerdictAllowed {
		t.Errorf("exempt writer: %+v", d)
	}
}

func TestDefinedRoleInheritsExemption(t *testing.T) {
	e := newEnv(t, "version: 1\n")
	e.writeRepo(`version: 1
define_roles:
  free:
    extends: unrestricted
  guarded:
    extends: writer
agents:
  ops: free
  builder: guarded
`)
	e.trustRepo()
	l, err := policy.LoadFromWithHome(e.globalPath, fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Resolve(e.root)
	if err != nil {
		t.Fatal(err)
	}
	if r.Policy.Home != fakeHome {
		t.Fatalf("home = %+v", r.Policy.Home)
	}
	if d := engine.Decide(r.Policy, "ops", e.root, readSSHKey); d.Verdict != engine.VerdictAllowed {
		t.Errorf("a child of unrestricted inherits the exemption: %+v", d)
	}
	if d := engine.Decide(r.Policy, "builder", e.root, readSSHKey); d.Verdict != engine.VerdictDenied {
		t.Errorf("a child of writer is protected: %+v", d)
	}
}
