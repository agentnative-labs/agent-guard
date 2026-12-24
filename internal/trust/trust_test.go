package trust_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	projectKey = "github.com/example/demo"
	hashA      = "aaaa"
	hashB      = "bbbb"
)

var now = time.Date(2026, 12, 11, 10, 0, 0, 0, time.FixedZone("x", 3600))

func storePath(t *testing.T) string {
	t.Helper()
	return trust.Path(filepath.Join(t.TempDir(), "agent-guard"))
}

func TestMissingFileIsEmpty(t *testing.T) {
	s, err := trust.Load(storePath(t))
	if err != nil || len(s.Records) != 0 || s.Trusted(projectKey, hashA) {
		t.Errorf("%+v, %v", s, err)
	}
}

func TestRecordReplaceAndMatch(t *testing.T) {
	path := storePath(t)
	var s trust.Store
	s.Add(projectKey, "/clone-1/.agent-guard.yaml", hashA, now)
	s.Add(projectKey, "/clone-1/.agent-guard.yaml", hashB, now)
	s.Add("github.com/other/repo", "/other/.agent-guard.yaml", hashA, now)
	if err := trust.Save(path, s); err != nil {
		t.Fatal(err)
	}

	got, err := trust.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 2 || got.Records[0].SHA256 != hashB || got.Records[0].TrustedAt != "2026-12-11T09:00:00Z" {
		t.Errorf("same project and path must be replaced: %+v", got.Records)
	}
	if !got.Trusted(projectKey, hashB) {
		t.Error("the same content from another clone must be trusted")
	}
	if got.Trusted(projectKey, hashA) {
		t.Error("the replaced hash must no longer be trusted for this project")
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Errorf("temp file left behind: %v, %v", entries, err)
	}
}

func TestRemove(t *testing.T) {
	var s trust.Store
	s.Add(projectKey, "/a/.agent-guard.yaml", hashA, now)
	s.Add(projectKey, "/b/.agent-guard.yaml", hashA, now)
	s.Add("github.com/other/repo", "/c/.agent-guard.yaml", hashA, now)
	if n := s.Remove(projectKey); n != 2 || len(s.Records) != 1 {
		t.Errorf("removed %d, left %+v", n, s.Records)
	}
	if n := s.Remove(projectKey); n != 0 {
		t.Errorf("second remove: %d", n)
	}
}

func TestCorruptOrWrongVersion(t *testing.T) {
	for name, content := range map[string]string{
		"not json":      "not json",
		"wrong version": `{"version":2,"records":[]}`,
		"no version":    `{"records":[]}`,
		"unknown field": `{"version":1,"records":[],"extra":true}`,
		"trailing data": `{"version":1,"records":[]} {}`,
		"bad record":    `{"version":1,"records":[{"project":1}]}`,
	} {
		path := storePath(t)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := trust.Load(path); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
