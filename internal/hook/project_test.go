package hook_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentnative-labs/agent-guard/internal/hook"
	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	demoOrigin   = "[remote \"origin\"]\n\turl = git@github.com:Example/Demo.git\n"
	demoKey      = "github.com/example/demo"
	toolRepoFile = "version: 1\nroles:\n  readonly:\n    allow: [\"./tool\"]\n"
)

// demoProject writes a git root with an origin remote and the tool repository file; trusted records it in the trust store next to policyPath.
func demoProject(t *testing.T, policyPath string, trusted bool) (string, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte(demoOrigin), 0o600); err != nil {
		t.Fatal(err)
	}
	repoPath := filepath.Join(root, policy.ProjectFileName)
	if err := os.WriteFile(repoPath, []byte(toolRepoFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if trusted {
		sum := sha256.Sum256([]byte(toolRepoFile))
		var store trust.Store
		store.Add(demoKey, repoPath, hex.EncodeToString(sum[:]), time.Now())
		if err := trust.Save(trust.Path(filepath.Dir(policyPath)), store); err != nil {
			t.Fatal(err)
		}
	}
	return root, repoPath
}

func payload(t *testing.T, cwd, command string) string {
	t.Helper()
	body := map[string]any{"hook_event_name": "PreToolUse", "agent_type": "explorer", "tool_name": "Bash", "tool_input": map[string]string{"command": command}}
	if cwd != "" {
		body["cwd"] = cwd
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestClaudeUntrustedRepoFileNote(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, repoPath := demoProject(t, path, false)

	code, out, errOut := runHook(payload(t, root, "./tool lint"), "claude")
	want := "agent-guard: blocked for agent explorer (role readonly)\n" +
		"- ./tool lint: \"./tool\" is not in this role's allowlist\n" +
		"For reads, use an allowlisted read command; for file changes, delegate to a writer agent.\n" +
		"note: " + repoPath + " is not trusted, so its rules were not applied; ask the user to run agent-guard trust"
	if reason := claudeDeny(t, code, out, errOut); reason != want {
		t.Errorf("reason\n%s\nwant\n%s", reason, want)
	}

	if code, out, errOut := runHook(payload(t, root, "ls"), "claude"); code != hook.ExitAllow || out != "" || errOut != "" {
		t.Errorf("allowed must stay silent: exit %d stdout %q stderr %q", code, out, errOut)
	}
}

func TestClaudeTrustedRepoFileApplies(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, _ := demoProject(t, path, true)
	if code, out, errOut := runHook(payload(t, root, "./tool lint"), "claude"); code != hook.ExitAllow || out != "" || errOut != "" {
		t.Errorf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	code, out, errOut := runHook(payload(t, root, "rm x"), "claude")
	if reason := claudeDeny(t, code, out, errOut); strings.Contains(reason, "note:") {
		t.Errorf("trusted file must not get the note: %q", reason)
	}
}

func TestClaudeWithoutCwdUsesProcessDirectory(t *testing.T) {
	path := setup(t, mappedPolicy)
	root, _ := demoProject(t, path, true)
	t.Chdir(root)
	if code, _, errOut := runHook(payload(t, "", "./tool lint"), "claude"); code != hook.ExitAllow {
		t.Errorf("exit %d stderr %q", code, errOut)
	}
}
