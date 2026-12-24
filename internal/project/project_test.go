package project_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/project"
)

const findTimeout = 5 * time.Second

const (
	originConfig = "[core]\n\tbare = false\n[remote  \"upstream\"]\n\turl = git@github.com:other/repo.git\n[ remote \"origin\" ]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\turl = git@github.com:Example/Demo.git\n"
	wantKey      = "github.com/example/demo"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tempDir returns a symlink-free temp dir so roots compare equal to resolved paths.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func find(t *testing.T, dir string) project.Project {
	t.Helper()
	p, err := project.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlainRepository(t *testing.T) {
	root := tempDir(t)
	write(t, filepath.Join(root, ".git", "config"), originConfig)
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{root, nested} {
		got := find(t, dir)
		if got != (project.Project{Root: root, Key: wantKey, HasGit: true}) {
			t.Errorf("%s: %+v", dir, got)
		}
	}
}

func TestWorktree(t *testing.T) {
	base := tempDir(t)
	mainRepo := filepath.Join(base, "main")
	write(t, filepath.Join(mainRepo, ".git", "config"), originConfig)
	gitDir := filepath.Join(mainRepo, ".git", "worktrees", "wt")
	write(t, filepath.Join(gitDir, "commondir"), "../..\n")
	wt := filepath.Join(base, "wt")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+gitDir+"\n")

	got := find(t, wt)
	if got != (project.Project{Root: wt, Key: wantKey, HasGit: true}) {
		t.Errorf("%+v", got)
	}
}

func TestSubmodule(t *testing.T) {
	super := tempDir(t)
	write(t, filepath.Join(super, ".git", "config"), "[remote \"origin\"]\n\turl = https://github.com/example/super.git\n")
	write(t, filepath.Join(super, ".git", "modules", "sub", "config"), "[remote \"origin\"]\n\turl = https://github.com/Example/Sub\n")
	sub := filepath.Join(super, "sub")
	write(t, filepath.Join(sub, ".git"), "gitdir: ../.git/modules/sub\n")

	got := find(t, sub)
	if got != (project.Project{Root: sub, Key: "github.com/example/sub", HasGit: true}) {
		t.Errorf("%+v", got)
	}
}

func TestPathFallbacks(t *testing.T) {
	noRemote := tempDir(t)
	write(t, filepath.Join(noRemote, ".git", "config"), "[core]\n\tbare = false\n[remote \"origin2\"]\n\turl = git@h:o/r\n")
	if got := find(t, noRemote); got != (project.Project{Root: noRemote, Key: noRemote, HasGit: true}) {
		t.Errorf("no remote: %+v", got)
	}

	brokenFile := tempDir(t)
	write(t, filepath.Join(brokenFile, ".git"), "not a gitdir line\n")
	if got := find(t, brokenFile); got != (project.Project{Root: brokenFile, Key: brokenFile, HasGit: true}) {
		t.Errorf("malformed .git file: %+v", got)
	}

	noGit := filepath.Join(tempDir(t), "Mixed")
	if err := os.Mkdir(noGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := find(t, noGit); got != (project.Project{Root: noGit, Key: noGit}) {
		t.Errorf("no git: %+v", got)
	}
}

func TestSymlinkedDirectory(t *testing.T) {
	base := tempDir(t)
	root := filepath.Join(base, "repo")
	write(t, filepath.Join(root, ".git", "config"), originConfig)
	link := filepath.Join(base, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if got := find(t, link); got.Root != root || got.Key != wantKey {
		t.Errorf("%+v", got)
	}

	noRemote := filepath.Join(base, "plain")
	write(t, filepath.Join(noRemote, ".git", "config"), "")
	plainLink := filepath.Join(base, "plain-link")
	if err := os.Symlink(noRemote, plainLink); err != nil {
		t.Fatal(err)
	}
	if got := find(t, plainLink); got.Key != noRemote {
		t.Errorf("path key must be the resolved root: %+v", got)
	}
}

// findPromptly fails instead of hanging when Find blocks, for example on a FIFO.
func findPromptly(t *testing.T, dir string) project.Project {
	t.Helper()
	done := make(chan project.Project, 1)
	go func() {
		p, err := project.Find(dir)
		if err != nil {
			t.Error(err)
		}
		done <- p
	}()
	select {
	case p := <-done:
		return p
	case <-time.After(findTimeout):
		t.Fatalf("Find(%s) did not return within %s", dir, findTimeout)
		return project.Project{}
	}
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFIFOMetadataDoesNotBlock(t *testing.T) {
	configFIFO := tempDir(t)
	mkfifo(t, filepath.Join(configFIFO, ".git", "config"))
	if got := findPromptly(t, configFIFO); got != (project.Project{Root: configFIFO, Key: configFIFO, HasGit: true}) {
		t.Errorf("FIFO config: %+v", got)
	}

	gitFIFO := tempDir(t)
	mkfifo(t, filepath.Join(gitFIFO, ".git"))
	if got := findPromptly(t, gitFIFO); got.Key != gitFIFO || got.Root != gitFIFO {
		t.Errorf("FIFO .git: %+v", got)
	}
}

func TestMissingDirectory(t *testing.T) {
	dir := filepath.Join(tempDir(t), "gone")
	if got := find(t, dir); got != (project.Project{Root: dir, Key: dir}) {
		t.Errorf("%+v", got)
	}
}

func TestNormalizeURL(t *testing.T) {
	for _, tt := range []struct{ raw, want string }{
		{"https://github.com/Example/Demo.git", wantKey},
		{"https://github.com/example/demo/", wantKey},
		{"https://github.com/example/demo.git/", wantKey},
		{"ssh://git@github.com/example/demo.git", wantKey},
		{"ssh://git@github.com:2222/example/demo.git", wantKey},
		{"git@github.com:Example/Demo.git", wantKey},
		{"github.com:example/demo", wantKey},
		{"https://user:secret@GitHub.com:8443/Example/Demo", wantKey},
		{"git://github.com/example/demo", wantKey},
		{"https://gitlab.com/group/sub/repo.git", "gitlab.com/group/sub/repo"},
		{"/srv/git/demo.git", ""},
		{"../demo", ""},
		{"file:///srv/git/demo.git", ""},
		{"", ""},
		{"https://github.com/", ""},
	} {
		if got := project.NormalizeURL(tt.raw); got != tt.want {
			t.Errorf("NormalizeURL(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestConfigValueForms(t *testing.T) {
	for _, tt := range []struct{ config, want string }{
		{"[REMOTE \"origin\"]\nURL = \"git@github.com:example/demo.git\" ; comment\n", wantKey},
		{"[remote \"origin\"]\n\turl=git@github.com:example/demo.git # comment\n", wantKey},
		{"# [remote \"origin\"]\n[remote \"Origin\"]\n\turl = git@github.com:x/y\n", ""},
	} {
		config, want := tt.config, tt.want
		root := tempDir(t)
		write(t, filepath.Join(root, ".git", "config"), config)
		key := find(t, root).Key
		if want == "" {
			want = root
		}
		if key != want {
			t.Errorf("%q: key %q, want %q", config, key, want)
		}
	}
}
