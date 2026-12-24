package policy_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	starterFile    = "starter.yaml"
	explainPrefix  = "## "
	examplePrefix  = "# "
	wantPolicyMode = os.FileMode(0o644)

	concurrentLoads = 16
)

func readStarter(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(starterFile)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStarterEqualsBuiltinOnly(t *testing.T) {
	file, err := policy.Parse(readStarter(t))
	if err != nil {
		t.Fatalf("strict parse: %v", err)
	}
	got, err := policy.Merge(mustBuiltin(t), policy.Source{Layer: policy.LayerGlobal, File: file})
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.Merge(mustBuiltin(t))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("starter changes the policy:\n got %+v\nwant %+v", got, want)
	}
}

func TestStarterExamplesAreValid(t *testing.T) {
	var out []string
	examples := 0
	for _, line := range strings.Split(string(readStarter(t)), "\n") {
		switch {
		case strings.HasPrefix(line, explainPrefix):
		case strings.HasPrefix(line, examplePrefix):
			out = append(out, strings.TrimPrefix(line, examplePrefix))
			examples++
		case strings.HasPrefix(line, "#"):
			t.Errorf("comment line is neither explanation nor example: %q", line)
		default:
			out = append(out, line)
		}
	}
	if examples == 0 {
		t.Fatal("no example lines")
	}
	file, err := policy.Parse([]byte(strings.Join(out, "\n")))
	if err != nil {
		t.Fatalf("uncommented starter does not parse: %v", err)
	}
	if _, err := policy.Merge(mustBuiltin(t), policy.Source{Layer: policy.LayerGlobal, File: file}); err != nil {
		t.Fatalf("uncommented starter does not validate: %v", err)
	}
	for _, key := range []string{"deny_always", "protected_paths", "roles", "agents", "projects"} {
		if !strings.Contains(strings.Join(out, "\n"), "\n"+key+":") {
			t.Errorf("example for %s missing", key)
		}
	}
}

func TestLoadFromCreatesStarterOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "agent-guard", "policy.yaml")

	first, err := policy.LoadFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.Path != path || first.Policy == nil {
		t.Errorf("first load: %+v", first)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(readStarter(t)) {
		t.Errorf("created content mismatch: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != wantPolicyMode {
		t.Errorf("mode %v, %v", info, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Errorf("temp file left behind: %v, %v", entries, err)
	}

	second, err := policy.LoadFrom(path)
	if err != nil || second.Created {
		t.Errorf("second load: %+v, %v", second, err)
	}
}

func TestLoadFromConcurrentFirstRuns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-guard")
	path := filepath.Join(dir, "policy.yaml")

	var wg sync.WaitGroup
	errs := make([]error, concurrentLoads)
	created := make([]bool, concurrentLoads)
	for i := range concurrentLoads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := policy.LoadFrom(path)
			errs[i], created[i] = err, l.Created
		}()
	}
	wg.Wait()

	creators := 0
	for i := range concurrentLoads {
		if errs[i] != nil {
			t.Errorf("load %d: %v", i, errs[i])
		}
		if created[i] {
			creators++
		}
	}
	if creators != 1 {
		t.Errorf("%d loads reported Created, want 1", creators)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(readStarter(t)) {
		t.Errorf("content mismatch: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("temp files left behind: %v, %v", entries, err)
	}
}

func TestLoadFromKeepsExistingFile(t *testing.T) {
	for name, tt := range map[string]struct {
		content string
		wantErr bool
	}{
		"empty":   {content: "", wantErr: true},
		"invalid": {content: "version: 1\nunknown: 1\n", wantErr: true},
		"custom":  {content: "version: 1\ndeny_always: [\"rm\"]\n"},
	} {
		path := filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := policy.LoadFrom(path)
		if (err != nil) != tt.wantErr || l.Created {
			t.Errorf("%s: %+v, %v", name, l, err)
		}
		got, rerr := os.ReadFile(path)
		if rerr != nil || string(got) != tt.content {
			t.Errorf("%s: file was overwritten: %q, %v", name, got, rerr)
		}
	}
}

func TestLoadFromUncreatableLocation(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(blocker, "cfg"))
	l, err := policy.Load()
	if err != nil || l.Created || l.Policy == nil {
		t.Errorf("got %+v, %v", l, err)
	}
}
