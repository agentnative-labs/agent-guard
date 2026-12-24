package policy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	fixtureOrigin = "[remote \"origin\"]\n\turl = git@github.com:Example/Demo.git\n"
	fixtureKey    = "github.com/example/demo"
	explorerOnly  = "version: 1\nagents:\n  explorer: readonly\n"

	resolveTimeout = 5 * time.Second
	rootUID        = 0
)

// env is a global policy in a temp config dir plus a project with an origin remote.
type env struct {
	t          *testing.T
	globalPath string
	root       string
}

func newEnv(t *testing.T, global string) *env {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "agent-guard")
	writeFile(t, filepath.Join(cfg, "policy.yaml"), global)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, ".git", "config"), fixtureOrigin)
	return &env{t: t, globalPath: filepath.Join(cfg, "policy.yaml"), root: root}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *env) repoPath() string { return filepath.Join(e.root, policy.ProjectFileName) }

func (e *env) writeRepo(content string) { writeFile(e.t, e.repoPath(), content) }

// trustRepo records the current repository file content as trusted for the fixture project.
func (e *env) trustRepo() {
	e.t.Helper()
	data, err := os.ReadFile(e.repoPath())
	if err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	path := trust.Path(filepath.Dir(e.globalPath))
	store, err := trust.Load(path)
	if err != nil {
		e.t.Fatal(err)
	}
	store.Add(fixtureKey, e.repoPath(), hex.EncodeToString(sum[:]), time.Now())
	if err := trust.Save(path, store); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) resolve() (policy.Resolved, error) {
	e.t.Helper()
	l, err := policy.LoadFrom(e.globalPath)
	if err != nil {
		return policy.Resolved{}, err
	}
	return l.Resolve(e.root)
}

func (e *env) mustResolve() policy.Resolved {
	e.t.Helper()
	r, err := e.resolve()
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) decide(agent, command string) engine.Decision {
	e.t.Helper()
	return engine.Decide(e.mustResolve().Policy, agent, e.root, command)
}

func hasAllow(role *policy.ResolvedRole, text string, layer policy.Layer) bool {
	for _, x := range role.Allow {
		if x.Text == text && x.Layer == layer {
			return true
		}
	}
	return false
}

func TestLayerNames(t *testing.T) {
	if policy.LayerRepoFile.String() != "repo file (trusted)" || policy.LayerProjectEntry.String() != "global projects entry" ||
		policy.LayerRepoFile <= policy.LayerGlobal || policy.LayerProjectEntry <= policy.LayerRepoFile {
		t.Error("project layers must be ordered above the global policy and named")
	}
}

func TestUntrustedRepoFileIsIgnoredAndNotParsed(t *testing.T) {
	e := newEnv(t, explorerOnly)
	e.writeRepo("version: 1\nroles:\n  ghost: {allow: [x]}\nnot: [valid\n")
	r := e.mustResolve()
	if r.Repo.Status != policy.RepoUntrusted || r.Repo.Path != e.repoPath() || r.Project.Key != fixtureKey || r.Project.Root != e.root {
		t.Errorf("resolved %+v", r)
	}
}

func TestTrustedRepoFileIsMerged(t *testing.T) {
	e := newEnv(t, explorerOnly)
	e.writeRepo("version: 1\nroles:\n  readonly:\n    allow: [\"./tool\"]\n")
	e.trustRepo()
	r := e.mustResolve()
	if r.Repo.Status != policy.RepoTrusted || !hasAllow(r.Policy.Roles["readonly"], "./tool", policy.LayerRepoFile) {
		t.Fatalf("resolved %+v", r.Repo)
	}
	d := engine.Decide(r.Policy, "explorer", e.root, "./tool lint")
	if d.Verdict != engine.VerdictAllowed || d.Explanations[0].Line(d.Role) != `allowed: repo file (trusted), role readonly, rule "./tool"` {
		t.Errorf("%+v", d)
	}

	e.writeRepo("version: 1\nroles:\n  readonly:\n    allow: [\"./tool\", rm]\n")
	if r := e.mustResolve(); r.Repo.Status != policy.RepoUntrusted || hasAllow(r.Policy.Roles["readonly"], "./tool", policy.LayerRepoFile) {
		t.Errorf("a changed file must no longer be trusted: %+v", r.Repo)
	}
}

func TestTrustedButInvalidIsAnError(t *testing.T) {
	for _, content := range []string{
		"version: 1\nnot: [valid\n",
		"version: 2\n",
		"version: 1\nroles:\n  readonly:\n    rules: {sed: print-only}\n",
		"version: 1\nroles:\n  ghost: {allow: [x]}\n",
	} {
		e := newEnv(t, explorerOnly)
		e.writeRepo(content)
		e.trustRepo()
		if _, err := e.resolve(); err == nil {
			t.Errorf("%q: want an error", content)
		}
	}
}

func TestUnusableRepoFiles(t *testing.T) {
	e := newEnv(t, explorerOnly)
	target := filepath.Join(t.TempDir(), "elsewhere.yaml")
	writeFile(t, target, "version: 1\n")
	if err := os.Symlink(target, e.repoPath()); err != nil {
		t.Fatal(err)
	}
	if r := e.mustResolve(); r.Repo.Status != policy.RepoUnusable || !strings.Contains(r.Repo.Reason, "symbolic link") {
		t.Errorf("symlink: %+v", r.Repo)
	}

	e = newEnv(t, explorerOnly)
	e.writeRepo("version: 1\n" + strings.Repeat("#", policy.MaxProjectFileSize))
	if r := e.mustResolve(); r.Repo.Status != policy.RepoUnusable || !strings.Contains(r.Repo.Reason, "larger") {
		t.Errorf("oversized: %+v", r.Repo)
	}

	e = newEnv(t, explorerOnly)
	if err := os.Mkdir(e.repoPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := e.mustResolve(); r.Repo.Status != policy.RepoUnusable || !strings.Contains(r.Repo.Reason, "regular") {
		t.Errorf("directory: %+v", r.Repo)
	}
}

func TestFIFORepoFileDoesNotBlock(t *testing.T) {
	e := newEnv(t, explorerOnly)
	if err := syscall.Mkfifo(e.repoPath(), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan policy.Resolved, 1)
	go func() {
		r, err := e.resolve()
		if err != nil {
			t.Error(err)
		}
		done <- r
	}()
	select {
	case r := <-done:
		if r.Repo.Status != policy.RepoUnusable || !strings.Contains(r.Repo.Reason, "regular") {
			t.Errorf("FIFO: %+v", r.Repo)
		}
	case <-time.After(resolveTimeout):
		t.Fatalf("resolve did not return within %s", resolveTimeout)
	}
}

func TestUnreadableRepoFileIsUnusable(t *testing.T) {
	if os.Geteuid() == rootUID {
		t.Skip("root reads files regardless of mode")
	}
	e := newEnv(t, explorerOnly)
	e.writeRepo("version: 1\n")
	if err := os.Chmod(e.repoPath(), 0); err != nil {
		t.Fatal(err)
	}
	r, err := e.resolve()
	if err != nil || r.Repo.Status != policy.RepoUnusable || !strings.Contains(r.Repo.Reason, "permission denied") {
		t.Errorf("mode 000: %+v, %v", r.Repo, err)
	}
}

func TestTrustStoreReadOnlyForUsableRepoFile(t *testing.T) {
	e := newEnv(t, explorerOnly)
	writeFile(t, trust.Path(filepath.Dir(e.globalPath)), "corrupt")
	if r, err := e.resolve(); err != nil || r.Repo.Status != policy.RepoNone {
		t.Errorf("no repository file must not read the trust store: %+v, %v", r.Repo, err)
	}
	e.writeRepo("version: 1\n")
	if _, err := e.resolve(); err == nil {
		t.Error("a corrupt trust store must be an error when a repository file exists")
	}
}

func TestPrecedenceAcrossLayers(t *testing.T) {
	e := newEnv(t, `version: 1
agents:
  explorer: readonly
roles:
  readonly:
    deny: [cat, ls]
projects:
  github.com/example/demo:
    roles:
      readonly:
        allow: [tool]
        deny: ["cat secret"]
`)
	e.writeRepo("version: 1\nroles:\n  readonly:\n    allow: [cat, make]\n    deny: [make, tool]\n")
	e.trustRepo()
	for _, tt := range []struct {
		why, command string
		verdict      engine.Verdict
		layer        policy.Layer
	}{
		{"global deny beats built-in allow", "ls", engine.VerdictDenied, 0},
		{"repo allow beats global deny", "cat x", engine.VerdictAllowed, policy.LayerRepoFile},
		{"projects deny beats repo allow", "cat secret", engine.VerdictDenied, 0},
		{"projects allow beats repo deny", "tool run", engine.VerdictAllowed, policy.LayerProjectEntry},
		{"deny wins within a layer", "make install", engine.VerdictDenied, 0},
		{"built-in still applies", "wc -l f", engine.VerdictAllowed, policy.LayerBuiltIn},
	} {
		d := e.decide("explorer", tt.command)
		if d.Verdict != tt.verdict || (tt.layer != 0 && d.Explanations[0].Layer != tt.layer) {
			t.Errorf("%s: %q: %+v", tt.why, tt.command, d)
		}
	}
}

func TestDefineRolesExtends(t *testing.T) {
	e := newEnv(t, `version: 1
projects:
  github.com/example/demo:
    roles:
      readonly:
        allow: [late]
    define_roles:
      writer-plus:
        extends: writer
`)
	e.writeRepo(`version: 1
define_roles:
  prod-readonly:
    extends: readonly
    allow: [gl]
    deny: [cat .env]
  base:
    allow: [one]
  derived:
    extends: base
    allow: [two]
agents:
  ops: prod-readonly
  derived-agent: derived
`)
	e.trustRepo()
	r := e.mustResolve()
	child := r.Policy.Roles["prod-readonly"]
	if child == nil || child.Rules["git"].Layer != policy.LayerBuiltIn || !hasAllow(child, "late", policy.LayerProjectEntry) || !hasAllow(child, "ls", policy.LayerBuiltIn) {
		t.Fatalf("child must inherit final entries and rules with their layers: %+v", child)
	}
	for command, want := range map[string]engine.Verdict{
		"git status":      engine.VerdictAllowed,
		"git push":        engine.VerdictDenied,
		"sed -n 1p f":     engine.VerdictAllowed,
		"sed -i s/a/b/ f": engine.VerdictDenied,
		"gl logs":         engine.VerdictAllowed,
		"late x":          engine.VerdictAllowed,
		"cat .env":        engine.VerdictDenied,
		"cat README":      engine.VerdictAllowed,
		"rm x":            engine.VerdictDenied,
	} {
		if d := engine.Decide(r.Policy, "ops", e.root, command); d.Verdict != want {
			t.Errorf("ops %q: got %s", command, d.Verdict)
		}
	}
	if d := engine.Decide(r.Policy, "derived-agent", e.root, "one && two"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("same-layer extends: %+v", d)
	}
	if !r.Policy.Roles["writer-plus"].Unrestricted() {
		t.Error("a child of an unrestricted role must be unrestricted")
	}
}

func TestProjectLayerErrors(t *testing.T) {
	tests := []struct {
		name, global, repo, want string
	}{
		{"cycle", explorerOnly, "version: 1\ndefine_roles:\n  a: {extends: b}\n  b: {extends: a}\n", "cycle"},
		{"self cycle", explorerOnly, "version: 1\ndefine_roles:\n  a: {extends: a}\n", "cycle"},
		{"collision with built-in", explorerOnly, "version: 1\ndefine_roles:\n  readonly: {allow: [x]}\n", "already a defined role"},
		{"extends undefined", explorerOnly, "version: 1\ndefine_roles:\n  a: {extends: ghost}\n", "undefined role"},
		{"roles undefined", explorerOnly, "version: 1\nroles:\n  ghost: {allow: [x]}\n", "not a defined role"},
		{"agent undefined", explorerOnly, "version: 1\nagents:\n  x: ghost\n", "undefined role"},
		{"repo and projects define the same role",
			"version: 1\nprojects:\n  github.com/example/demo:\n    define_roles:\n      shared: {allow: [x]}\n",
			"version: 1\ndefine_roles:\n  shared: {allow: [y]}\n", "already a defined role"},
		{"repo cannot see projects roles",
			"version: 1\nprojects:\n  github.com/example/demo:\n    define_roles:\n      mine: {allow: [x]}\n",
			"version: 1\nagents:\n  a: mine\n", "undefined role"},
	}
	for _, tt := range tests {
		e := newEnv(t, tt.global)
		e.writeRepo(tt.repo)
		e.trustRepo()
		_, err := e.resolve()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestProjectEntriesValidatedAtGlobalLoad(t *testing.T) {
	for name, global := range map[string]string{
		"repo-only role":         "version: 1\nprojects:\n  github.com/other/repo:\n    agents:\n      a: repo-role\n",
		"extends repo-only role": "version: 1\nprojects:\n  /some/path:\n    define_roles:\n      x: {extends: repo-role}\n",
		"colliding keys":         "version: 1\nprojects:\n  github.com/a/b: {}\n  GitHub.com/A/B: {}\n",
		"rules in entry":         "version: 1\nprojects:\n  github.com/a/b:\n    roles:\n      readonly:\n        rules: {sed: print-only}\n",
		"default_role in entry":  "version: 1\nprojects:\n  github.com/a/b:\n    default_role: readonly\n",
		"deny_always in entry":   "version: 1\nprojects:\n  github.com/a/b:\n    deny_always: [x]\n",
	} {
		e := newEnv(t, global)
		if _, err := policy.LoadFrom(e.globalPath); err == nil {
			t.Errorf("%s: want a load error", name)
		}
	}
	for name, repo := range map[string]string{
		"default_role": "version: 1\ndefault_role: readonly\n",
		"deny_always":  "version: 1\ndeny_always: [x]\n",
		"rules":        "version: 1\nroles:\n  readonly:\n    rules: {sed: print-only}\n",
		"unknown":      "version: 1\nnope: 1\n",
	} {
		if _, err := policy.ParseProjectFile([]byte(repo)); err == nil {
			t.Errorf("repository file with %s must not parse", name)
		}
	}
}

func TestProjectEntryKeys(t *testing.T) {
	e := newEnv(t, "version: 1\nagents:\n  explorer: readonly\nprojects:\n  GitHub.com/Example/Demo:\n    roles:\n      readonly:\n        allow: [tool]\n")
	if r := e.mustResolve(); !hasAllow(r.Policy.Roles["readonly"], "tool", policy.LayerProjectEntry) {
		t.Error("a mixed-case key must match the normalized origin")
	}

	noGit, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e = newEnv(t, "version: 1\nprojects:\n  "+noGit+":\n    roles:\n      readonly:\n        allow: [tool]\n")
	l, err := policy.LoadFrom(e.globalPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Resolve(noGit)
	if err != nil || r.Project.Key != noGit || !hasAllow(r.Policy.Roles["readonly"], "tool", policy.LayerProjectEntry) {
		t.Errorf("a path key must match a project without git: %+v, %v", r.Project, err)
	}
}

func TestProjectEntryValidationAtLoadAndResolve(t *testing.T) {
	e := newEnv(t, "version: 1\nprojects:\n  github.com/example/demo:\n    define_roles:\n      shared: {allow: [x]}\n")
	e.writeRepo("version: 1\ndefine_roles:\n  shared: {allow: [y]}\n")
	e.trustRepo()
	if _, err := e.resolve(); err == nil || !strings.Contains(err.Error(), "already a defined role") {
		t.Errorf("a role defined by both the repo file and the projects entry must be rejected: %v", err)
	}

	e = newEnv(t, "version: 1\nprojects:\n  github.com/example/demo: {}\n  github.com/other/repo:\n    agents:\n      a: ghost\n")
	if _, err := policy.LoadFrom(e.globalPath); err == nil || !strings.Contains(err.Error(), "github.com/other/repo") {
		t.Errorf("an invalid entry for an unrelated project must fail the load: %v", err)
	}
}

func TestProjectPathKeysAreCleaned(t *testing.T) {
	noGit, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, "version: 1\nprojects:\n  "+noGit+"/:\n    roles:\n      readonly:\n        allow: [tool]\n")
	l, err := policy.LoadFrom(e.globalPath)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := l.Resolve(noGit); err != nil || !hasAllow(r.Policy.Roles["readonly"], "tool", policy.LayerProjectEntry) {
		t.Errorf("a path key with a trailing slash must match: %v", err)
	}

	e = newEnv(t, "version: 1\nprojects:\n  /a/b: {}\n  /a/./b/: {}\n")
	if _, err := policy.LoadFrom(e.globalPath); err == nil || !strings.Contains(err.Error(), "name the same project") {
		t.Errorf("path keys equal after cleaning must collide: %v", err)
	}
}

func TestDenyAlwaysCannotBeLiftedByProjectLayers(t *testing.T) {
	const pushAllowed = "    roles:\n      readonly:\n        allow: [\"git push\"]\n      unrestricted:\n        allow: [\"git push\"]\n"
	e := newEnv(t, "version: 1\ndeny_always: [\"git push\"]\nagents:\n  explorer: readonly\nprojects:\n  github.com/example/demo:\n"+pushAllowed)
	e.writeRepo("version: 1\nroles:\n  readonly:\n    allow: [\"git push\"]\n  unrestricted:\n    allow: [\"git push\"]\n")
	e.trustRepo()
	r := e.mustResolve()
	if r.Repo.Status != policy.RepoTrusted || !hasAllow(r.Policy.Roles["readonly"], "git push", policy.LayerRepoFile) ||
		!hasAllow(r.Policy.Roles["unrestricted"], "git push", policy.LayerProjectEntry) {
		t.Fatalf("both project layers must apply: %+v", r.Repo)
	}
	for _, agent := range []string{"explorer", ""} {
		d := engine.Decide(r.Policy, agent, e.root, "git push origin main")
		if d.Verdict != engine.VerdictDenied || len(d.Explanations) == 0 || !strings.Contains(d.Explanations[0].Reason, "deny_always") {
			t.Errorf("agent %q: %+v", agent, d)
		}
	}
}

func TestProjectStarterExamplesAreValid(t *testing.T) {
	data := policy.ProjectStarter()
	if _, err := policy.ParseProjectFile(data); err != nil {
		t.Fatalf("starter: %v", err)
	}
	uncommented := uncomment(t, data)
	f, err := policy.ParseProjectFile(uncommented)
	if err != nil {
		t.Fatalf("uncommented starter does not parse: %v", err)
	}
	if _, err := policy.Merge(mustBuiltin(t), policy.Source{Layer: policy.LayerRepoFile, Project: f.ProjectLayer}); err != nil {
		t.Fatalf("uncommented starter does not validate: %v", err)
	}
	for _, key := range []string{"roles", "define_roles", "agents", "extends"} {
		if !strings.Contains(string(uncommented), key+":") {
			t.Errorf("example for %s missing", key)
		}
	}
}

// uncomment enables every example line and checks that each comment follows the starter convention.
func uncomment(t *testing.T, data []byte) []byte {
	t.Helper()
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, explainPrefix):
		case strings.HasPrefix(line, examplePrefix):
			out = append(out, strings.TrimPrefix(line, examplePrefix))
		case strings.HasPrefix(line, "#"):
			t.Errorf("comment line is neither explanation nor example: %q", line)
		default:
			out = append(out, line)
		}
	}
	return []byte(strings.Join(out, "\n"))
}
