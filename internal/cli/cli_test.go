package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const policyYAML = `version: 1
deny_always: ["git push"]
agents:
  explorer: readonly
  implementer: writer
`

// setup points XDG_CONFIG_HOME at a temp dir; policy may be empty for no global file.
func setup(t *testing.T, policy string) string {
	t.Helper()
	t.Setenv(hook.AgentEnv, "")
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfg := filepath.Join(dir, "agent-guard")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if policy != "" {
		if err := os.WriteFile(filepath.Join(cfg, "policy.yaml"), []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg
}

func run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := cli.Run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheck(t *testing.T) {
	setup(t, policyYAML)
	tests := []struct {
		args []string
		code int
		out  []string
	}{
		{[]string{"check", "--agent", "explorer", "--", "git diff --stat | head -5"}, cli.ExitOK,
			[]string{"allowed (agent explorer, role readonly)", `allowed: built-in, role readonly, rule "git: read-only"`, `rule "head"`}},
		{[]string{"check", "--agent", "explorer", "--", "sed -i s/a/b/ f"}, cli.ExitFailed,
			[]string{"denied (agent explorer, role readonly)", `denied: role readonly, command "sed -i s/a/b/ f": `}},
		{[]string{"check", "--agent", "explorer", "--", "echo $(rm x)"}, cli.ExitFailed,
			[]string{`substitution "$(rm x)"`}},
		{[]string{"check", "--agent", "explorer", "--", "bash -c 'ls; rm x'"}, cli.ExitFailed,
			[]string{`allowed: built-in, role readonly, rule "ls"`, `denied: role readonly, command "rm x"`}},
		{[]string{"check", "--", "git -C . push"}, cli.ExitFailed,
			[]string{"denied (agent none, role unrestricted)", "deny_always"}},
		{[]string{"check", "--", "make", "build", ">", "out.txt"}, cli.ExitOK,
			[]string{`allowed: built-in, role unrestricted, rule "*"`}},
		{[]string{"check", "--agent", "explorer", "--cwd", "/tmp", "--", "ls"}, cli.ExitOK,
			[]string{"allowed (agent explorer, role readonly)"}},
	}
	for _, tt := range tests {
		code, out, errOut := run(tt.args...)
		if code != tt.code {
			t.Errorf("%v: exit %d, want %d (stderr %q)", tt.args, code, tt.code, errOut)
		}
		for _, want := range tt.out {
			if !strings.Contains(out, want) {
				t.Errorf("%v: output %q lacks %q", tt.args, out, want)
			}
		}
	}
}

func TestCheckProtectedPath(t *testing.T) {
	cfg := setup(t, policyYAML)
	t.Setenv("HOME", filepath.Join(cfg, "home"))
	code, out, errOut := run("check", "--agent", "implementer", "--cwd", cfg, "--", "cat ~/.aws/credentials")
	if code != cli.ExitFailed {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
	for _, want := range []string{"denied (agent implementer, role writer)", `denied: role writer, protected path "~/.aws/credentials": `, "built-in protected_paths ~/.aws", "ask the user"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}
	if code, out, _ := run("check", "--cwd", cfg, "--", "cat ~/.aws/credentials"); code != cli.ExitOK {
		t.Errorf("the unrestricted default role is exempt: %q", out)
	}
}

func TestCheckUsageAndPolicyErrors(t *testing.T) {
	setup(t, policyYAML)
	if code, _, errOut := run("check", "--agent", "explorer"); code != cli.ExitError || errOut == "" {
		t.Errorf("missing command: exit %d stderr %q", code, errOut)
	}
	if code, _, _ := run("check", "--nope", "--", "ls"); code != cli.ExitError {
		t.Errorf("bad flag: exit %d", code)
	}

	cfg := setup(t, "version: 1\nunknown: true\n")
	code, _, errOut := run("check", "--", "ls")
	if code != cli.ExitError || !strings.Contains(errOut, filepath.Join(cfg, "policy.yaml")) {
		t.Errorf("invalid policy: exit %d stderr %q", code, errOut)
	}
}

func TestCheckWithoutGlobalPolicy(t *testing.T) {
	setup(t, "")
	if code, _, _ := run("check", "--", "rm x"); code != cli.ExitOK {
		t.Errorf("exit %d", code)
	}
}

func TestStarterNotice(t *testing.T) {
	cfg := setup(t, "")
	cases := writeCases(t, "cases:\n  - {command: ls, expect: allow}\n")
	want := "agent-guard: created starter policy at " + filepath.Join(cfg, "policy.yaml") + "\n"
	if _, _, errOut := run("test", cases); errOut != want {
		t.Errorf("first test stderr %q, want %q", errOut, want)
	}
	if _, _, errOut := run("test", cases); errOut != "" {
		t.Errorf("second test stderr %q", errOut)
	}
}

// check is a dry run: it must not create the config directory or the starter policy, even where the path cannot be a directory.
func TestCheckNeverCreatesGlobalPolicy(t *testing.T) {
	t.Setenv(hook.AgentEnv, "")
	root := t.TempDir()
	blocker := filepath.Join(root, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(root, "home"))
	for name, xdg := range map[string]string{
		"missing directory": filepath.Join(root, "xdg"),
		"not a directory":   filepath.Join(blocker, "cfg"),
	} {
		t.Setenv("XDG_CONFIG_HOME", xdg)
		cfg := filepath.Join(xdg, "agent-guard")
		code, out, errOut := run("check", "--agent", "explorer", "--cwd", t.TempDir(), "--", "ls")
		if code != cli.ExitOK || !strings.Contains(out, "allowed (agent explorer, role unrestricted)") {
			t.Errorf("%s: exit %d out %q", name, code, out)
		}
		want := "agent-guard: note: no global policy file exists at " + filepath.Join(cfg, "policy.yaml") + "; the built-in policy was used\n"
		if errOut != want {
			t.Errorf("%s: stderr %q, want %q", name, errOut, want)
		}
		if _, err := os.Lstat(cfg); err == nil {
			t.Errorf("%s: config directory exists after check: %v", name, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Errorf("check wrote next to the blocker: %v, %v", entries, err)
	}
	if info, err := os.Stat(blocker); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Errorf("blocker changed: %v, %v", info, err)
	}
}

func TestCheckWithGlobalPolicyPrintsNoNote(t *testing.T) {
	cfg := setup(t, policyYAML)
	code, out, errOut := run("check", "--agent", "explorer", "--", "ls")
	if code != cli.ExitOK || !strings.Contains(out, "allowed (agent explorer, role readonly)") || errOut != "" {
		t.Errorf("exit %d out %q stderr %q", code, out, errOut)
	}
	if got, err := os.ReadFile(filepath.Join(cfg, "policy.yaml")); err != nil || string(got) != policyYAML {
		t.Errorf("global policy changed: %q, %v", got, err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}} {
		code, _, errOut := run(args...)
		if code != cli.ExitError {
			t.Errorf("%v: exit %d", args, code)
		}
		for _, name := range []string{"check", "test", "hook", "init [DIR]", "trust [DIR]", "untrust [DIR]"} {
			if !strings.Contains(errOut, name) {
				t.Errorf("%v: usage %q lacks %q", args, errOut, name)
			}
		}
	}
}

func writeCases(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cases.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTestCommand(t *testing.T) {
	cfg := setup(t, policyYAML)

	pass := writeCases(t, "cases:\n  - {command: \"ls\", agent: explorer, expect: allow}\n  - {command: \"rm x\", agent: explorer, expect: deny, cwd: /tmp}\n")
	code, out, _ := run("test", pass)
	if code != cli.ExitOK || !strings.Contains(out, "2 cases, 2 passed, 0 failed") {
		t.Errorf("pass: exit %d out %q", code, out)
	}

	fail := writeCases(t, "cases:\n  - {command: \"rm x\", agent: explorer, expect: allow}\n  - {command: \"ls\", agent: explorer, expect: allow}\n")
	code, out, _ = run("test", fail)
	for _, want := range []string{`FAIL command "rm x" agent "explorer": expected allow, got deny`, `denied: role readonly`, "2 cases, 1 passed, 1 failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("fail output %q lacks %q", out, want)
		}
	}
	if code != cli.ExitFailed {
		t.Errorf("fail: exit %d", code)
	}

	for name, body := range map[string]string{
		"bad expect":    "cases:\n  - {command: ls, expect: maybe}\n",
		"unknown field": "cases:\n  - {command: ls, expect: allow, nope: 1}\n",
		"no command":    "cases:\n  - {expect: allow}\n",
	} {
		if code, _, errOut := run("test", writeCases(t, body)); code != cli.ExitError || errOut == "" {
			t.Errorf("%s: exit %d stderr %q", name, code, errOut)
		}
	}
	if code, _, _ := run("test", filepath.Join(cfg, "nope.yaml")); code != cli.ExitError {
		t.Errorf("missing file: exit %d", code)
	}

	// Default file lives next to the global policy.
	if err := os.WriteFile(filepath.Join(cfg, "policy-tests.yaml"), []byte("cases:\n  - {command: ls, agent: explorer, expect: allow}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := run("test"); code != cli.ExitOK || !strings.Contains(out, "1 passed") {
		t.Errorf("default file: exit %d out %q", code, out)
	}
}

func TestPortedReadonlyCases(t *testing.T) {
	cfg := setup(t, "")
	policyData, err := os.ReadFile(filepath.Join("..", "engine", "testdata", "readonly_policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "policy.yaml"), policyData, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := run("test", filepath.Join("..", "engine", "testdata", "readonly_cases.yaml"))
	if code != cli.ExitOK {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
}
