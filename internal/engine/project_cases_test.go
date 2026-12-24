package engine_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	backendKey      = "github.com/acme/backend"
	backendOrigin   = "[remote \"origin\"]\n\turl = git@github.com:Acme/backend.git\n"
	backendRepoFile = "version: 1\nroles:\n  readonly:\n    allow: [\"./dev\", \"make check\"]\n"
	backendGlobal   = "version: 1\nagents:\n  explorer: readonly\n"
	backendProjects = backendGlobal + "projects:\n  github.com/Acme/backend:\n    roles:\n      readonly:\n        allow: [\"./dev\", \"make check\"]\n"
	portedAgent     = "explorer"
)

// Ported from readonly-guard.test.mjs PROJECT_ALLOWED and PROJECT_BLOCKED; the old project config allowed "./dev" and "make check".
var projectCases = []struct {
	command string
	want    engine.Verdict
}{
	{"./dev lint", engine.VerdictAllowed},
	{"./dev db:fresh", engine.VerdictAllowed},
	{"./dev", engine.VerdictAllowed},
	// Was allowed by the old guard: VAR is outside the safe environment prefix set, which restricted roles deny.
	{"VAR=1 ./dev test src", engine.VerdictDenied},
	{"make check -j2", engine.VerdictAllowed},
	{"./dev ps | head -5", engine.VerdictAllowed},
	{"xargs ./dev test", engine.VerdictAllowed},

	{"dev lint", engine.VerdictDenied},
	{"make install", engine.VerdictDenied},
	{"make", engine.VerdictDenied},
	{"./dev lint > out.txt", engine.VerdictDenied},
	{"./dev $(rm x)", engine.VerdictDenied},
	{"./dev lint && rm x", engine.VerdictDenied},
}

func backendProject(t *testing.T, global string) (string, string) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "agent-guard")
	globalPath := filepath.Join(cfg, "policy.yaml")
	writeTestFile(t, globalPath, global)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, ".git", "config"), backendOrigin)
	return globalPath, root
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func resolveAt(t *testing.T, globalPath, dir string) *policy.Policy {
	t.Helper()
	l, err := policy.LoadFrom(globalPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Resolve(dir)
	if err != nil {
		t.Fatal(err)
	}
	return r.Policy
}

func runProjectCases(t *testing.T, p *policy.Policy, cwd string) {
	t.Helper()
	for _, c := range projectCases {
		if d := engine.Decide(p, portedAgent, cwd, c.command); d.Verdict != c.want {
			for _, x := range d.Explanations {
				t.Log(x.Line(d.Role))
			}
			t.Errorf("%q: got %s, want %s", c.command, d.Verdict, c.want)
		}
	}
}

func TestProjectCasesFromProjectsEntry(t *testing.T) {
	globalPath, root := backendProject(t, backendProjects)
	runProjectCases(t, resolveAt(t, globalPath, root), root)

	other, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if d := engine.Decide(resolveAt(t, globalPath, other), portedAgent, other, "./dev lint"); d.Verdict != engine.VerdictDenied {
		t.Error("the project allowlist must not apply outside the project")
	}
}

func TestProjectCasesFromTrustedRepoFile(t *testing.T) {
	globalPath, root := backendProject(t, backendGlobal)
	repoPath := filepath.Join(root, policy.ProjectFileName)
	writeTestFile(t, repoPath, backendRepoFile)
	sum := sha256.Sum256([]byte(backendRepoFile))
	var store trust.Store
	store.Add(backendKey, repoPath, hex.EncodeToString(sum[:]), time.Now())
	if err := trust.Save(trust.Path(filepath.Dir(globalPath)), store); err != nil {
		t.Fatal(err)
	}
	runProjectCases(t, resolveAt(t, globalPath, root), root)
}
