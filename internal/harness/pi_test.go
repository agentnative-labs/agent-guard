package harness_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	piMarker        = "// agent-guard pi extension. Managed by agent-guard install; do not edit.\n"
	piBinaryPrefix  = "const AGENT_GUARD_BINARY = "
	checkExtension  = "extension file"
	checkExtContent = "extension content"
	checkBinary     = "binary"
	checkLoaded     = "extension loaded"
)

func (h *host) piAgentDir() string {
	return filepath.Join(h.root, "pi-agent")
}

func (h *host) piExtensionDir() string {
	return filepath.Join(h.piAgentDir(), "extensions", "agent-guard")
}

func (h *host) piFile() string {
	return filepath.Join(h.piExtensionDir(), "index.ts")
}

func (h *host) readPi(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(h.piFile())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func piHarness(t *testing.T) harness.Harness {
	t.Helper()
	hs, err := harness.Select([]string{hook.HarnessPi})
	if err != nil || len(hs) != 1 {
		t.Fatalf("select: %v", err)
	}
	return hs[0]
}

func (h *host) piSource(t *testing.T) string {
	t.Helper()
	src, err := piHarness(t).Snippet(h.env)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func (h *host) planPi(t *testing.T, install bool) (harness.Plan, error) {
	t.Helper()
	if install {
		return piHarness(t).PlanInstall(h.env)
	}
	return piHarness(t).PlanUninstall(h.env)
}

func (h *host) runPi(t *testing.T, install bool) harness.Plan {
	t.Helper()
	p, err := h.planPi(t, install)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := p.Apply(h.env.Now())
	if err != nil || backup != "" {
		t.Fatalf("apply: backup %q err %v", backup, err)
	}
	return p
}

// bakedBinary decodes the binary string literal from an extension source.
func bakedBinary(t *testing.T, src string) string {
	t.Helper()
	for line := range strings.Lines(src) {
		if rest, ok := strings.CutPrefix(line, piBinaryPrefix); ok {
			var s string
			if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimSpace(rest), ";")), &s); err != nil {
				t.Fatalf("not a string literal: %q: %v", line, err)
			}
			return s
		}
	}
	t.Fatalf("no binary line in %s", src)
	return ""
}

func TestPiDetect(t *testing.T) {
	h := newHost(t)
	c := piHarness(t)
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if det := c.Detect(h.env); det.Found || det.SettingsPath != h.piFile() {
		t.Errorf("nothing present: %+v", det)
	}
	if err := os.MkdirAll(h.piAgentDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if det := c.Detect(h.env); !det.Found || !strings.Contains(det.Signal, "agent directory") {
		t.Errorf("agent directory: %+v", det)
	}
	h.env.LookPath = func(name string) (string, error) { return "/x/" + name, nil }
	if det := c.Detect(h.env); !det.Found || !strings.Contains(det.Signal, "PATH") {
		t.Errorf("on PATH: %+v", det)
	}

	t.Setenv("PI_CODING_AGENT_DIR", "")
	want := filepath.Join(h.root, "home", ".pi", "agent", "extensions", "agent-guard", "index.ts")
	if det := c.Detect(h.env); det.SettingsPath != want {
		t.Errorf("default %q want %q", det.SettingsPath, want)
	}
}

func TestPiSource(t *testing.T) {
	h := newHost(t)
	src := h.piSource(t)
	if !strings.HasPrefix(src, piMarker) || bakedBinary(t, src) != guardName || strings.Contains(src, "__") {
		t.Errorf("source:\n%s", src)
	}
	if !strings.Contains(src, mustJSON(t, hook.FailurePrefix)) {
		t.Error("the failure prefix must be baked in")
	}
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if got := bakedBinary(t, h.piSource(t)); got != h.exe {
		t.Errorf("absolute path expected: %q", got)
	}
}

func TestPiSourceEscapesPath(t *testing.T) {
	h := newHost(t)
	h.exe = filepath.Join(h.root, `it's "q" \ x`, guardName)
	h.writeFile(t, h.exe, "#!/bin/sh\n", 0o755)
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if got := bakedBinary(t, h.piSource(t)); got != h.exe {
		t.Errorf("got %q want %q", got, h.exe)
	}
}

func TestPiInstallCreates(t *testing.T) {
	h := newHost(t)
	p := h.runPi(t, true)
	if p.Change != harness.ChangeAdd || !p.Created || !p.SkipsBackup || p.Item != "extension" || !strings.Contains(p.Note, "/reload") {
		t.Errorf("plan %+v", p)
	}
	if h.readPi(t) != h.piSource(t) {
		t.Error("content differs from the rendered source")
	}
	for path, mode := range map[string]os.FileMode{h.piFile(): 0o644, h.piExtensionDir(): 0o755} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s mode %v %v", path, info, err)
		}
	}
	if p, err := h.planPi(t, true); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("second install must be a no-op: %+v %v", p, err)
	}
}

func TestPiInstallUpdatesOutdated(t *testing.T) {
	h := newHost(t)
	h.writeFile(t, h.piFile(), piMarker+"export default function old() {}\n", 0o600)
	p := h.runPi(t, true)
	if p.Change != harness.ChangeUpdate || p.Created {
		t.Errorf("plan %+v", p)
	}
	if h.readPi(t) != h.piSource(t) {
		t.Error("not updated")
	}
	entries, _ := os.ReadDir(h.piExtensionDir())
	if len(entries) != 1 {
		t.Errorf("no backup or temp file may be left: %v", entries)
	}
}

func TestPiInstallRefusesForeignFile(t *testing.T) {
	h := newHost(t)
	const foreign = "// my own extension\nexport default function x() {}\n"
	h.writeFile(t, h.piFile(), foreign, 0o644)
	if _, err := h.planPi(t, true); err == nil || !strings.Contains(err.Error(), h.piFile()) {
		t.Errorf("want an error naming the file: %v", err)
	}
	if p, err := h.planPi(t, false); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("uninstall must leave it: %+v %v", p, err)
	}
	if h.readPi(t) != foreign {
		t.Error("foreign file changed")
	}
}

func TestPiUninstall(t *testing.T) {
	h := newHost(t)
	if p, err := h.planPi(t, false); err != nil || p.Change != harness.ChangeNone {
		t.Errorf("nothing installed: %+v %v", p, err)
	}
	h.runPi(t, true)
	p := h.runPi(t, false)
	if p.Change != harness.ChangeRemove || !p.DeletesFile || len(p.Removed) != 1 {
		t.Errorf("plan %+v", p)
	}
	if _, err := os.Stat(h.piExtensionDir()); !os.IsNotExist(err) {
		t.Errorf("the empty directory must go: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(h.piExtensionDir())); err != nil {
		t.Errorf("the extensions directory must stay: %v", err)
	}

	h.runPi(t, true)
	other := filepath.Join(h.piExtensionDir(), "notes.md")
	h.writeFile(t, other, "x", 0o644)
	h.runPi(t, false)
	if _, err := os.Stat(h.piFile()); !os.IsNotExist(err) {
		t.Error("the extension must be removed")
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("other files must stay: %v", err)
	}
}

func TestPiApplyDetectsChangedFile(t *testing.T) {
	h := newHost(t)
	h.runPi(t, true)
	p, err := h.planPi(t, false)
	if err != nil {
		t.Fatal(err)
	}
	h.writeFile(t, h.piFile(), piMarker+"changed\n", 0o644)
	if _, err := p.Apply(h.env.Now()); !errors.Is(err, harness.ErrChanged) {
		t.Errorf("err %v", err)
	}
	if !strings.HasSuffix(h.readPi(t), "changed\n") {
		t.Error("file must be left as found")
	}
}

func diagnosePi(t *testing.T, h *host) map[string]harness.Check {
	t.Helper()
	out := map[string]harness.Check{}
	for _, c := range piHarness(t).Diagnose(h.env) {
		out[c.Name] = c
	}
	return out
}

func TestPiDoctor(t *testing.T) {
	h := newHost(t)
	checks := diagnosePi(t, h)
	wantStatus(t, checks, checkExtension, harness.StatusFail)
	wantStatus(t, checks, checkLoaded, harness.StatusWarn)
	if _, ok := checks[checkSample]; ok {
		t.Error("no sample without an extension")
	}

	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	h.runPi(t, true)
	var gotCommand string
	var payload map[string]any
	h.env.RunHook = func(command string, stdin []byte, dir string) harness.HookResult {
		gotCommand = command
		if err := json.Unmarshal(stdin, &payload); err != nil {
			t.Error(err)
		}
		if payload["cwd"] != dir {
			t.Errorf("cwd %v want %s", payload["cwd"], dir)
		}
		return harness.HookResult{}
	}
	checks = diagnosePi(t, h)
	for _, name := range []string{checkExtension, checkExtContent, checkBinary, checkPolicy, checkSample} {
		wantStatus(t, checks, name, harness.StatusOK)
	}
	if gotCommand != h.exe+" hook pi" || payload["command"] != "true" || len(payload) != 2 {
		t.Errorf("command %q payload %v", gotCommand, payload)
	}

	h.env.RunHook = func(string, []byte, string) harness.HookResult { return harness.HookResult{TimedOut: true} }
	wantStatus(t, diagnosePi(t, h), checkSample, harness.StatusFail)
	h.env.RunHook = func(string, []byte, string) harness.HookResult {
		return harness.HookResult{ExitCode: hook.ExitBlock, Stderr: hook.BlockedPrefix + " for agent none (role readonly)\n"}
	}
	wantStatus(t, diagnosePi(t, h), checkSample, harness.StatusOK)
	h.env.RunHook = func(string, []byte, string) harness.HookResult {
		return harness.HookResult{ExitCode: hook.ExitBlock, Stderr: hook.FailurePrefix + ": boom\n"}
	}
	wantStatus(t, diagnosePi(t, h), checkSample, harness.StatusFail)

	h.writeFile(t, h.piFile(), strings.Replace(h.readPi(t), "spawnSync(", "spawnSync (", 1), 0o644)
	checks = diagnosePi(t, h)
	wantStatus(t, checks, checkExtContent, harness.StatusWarn)
	if !strings.Contains(checks[checkExtContent].Detail, "agent-guard install") {
		t.Errorf("detail %q", checks[checkExtContent].Detail)
	}

	if err := os.Remove(h.exe); err != nil {
		t.Fatal(err)
	}
	checks = diagnosePi(t, h)
	wantStatus(t, checks, checkBinary, harness.StatusFail)
	if _, ok := checks[checkSample]; ok {
		t.Error("no sample without a binary")
	}

	h.writeFile(t, h.piFile(), "// mine\n", 0o644)
	wantStatus(t, diagnosePi(t, h), checkExtension, harness.StatusFail)
}

const (
	nodeProbe = "const x: string = process.execPath;\nconsole.log(x);\n"
	// nodeRunner loads the extension with a fake pi object and prints the handler result.
	nodeRunner = `import extension from "./index.ts";
let handler;
extension({ on: (name, fn) => { if (name === "tool_call") handler = fn; } });
const ctx = { cwd: process.argv[2], sessionManager: { getEntries: () => JSON.parse(process.env.TEST_ENTRIES ?? "[]") } };
const toolName = process.env.TEST_TOOL === "none" ? undefined : (process.env.TEST_TOOL ?? "bash");
const result = await handler({ toolName, input: { command: "rm -rf x" } }, ctx);
process.stdout.write(JSON.stringify(result === undefined ? "undefined" : result));
`
	// nodeStub records its arguments and stdin, then exits with STUB_EXIT.
	nodeStub = "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$STUB_DIR/args\"\ncat > \"$STUB_DIR/stdin\"\nprintf '\\nblocked by stub\\n' >&2\nexit \"$STUB_EXIT\"\n"
)

// nodeWithTypes returns the node executable itself when it runs TypeScript directly, or skips.
// A version manager shim on PATH does not run under the test's minimal environment.
func nodeWithTypes(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	probe := filepath.Join(t.TempDir(), "probe.ts")
	if err := os.WriteFile(probe, []byte(nodeProbe), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, probe).Output()
	execPath := strings.TrimSpace(string(out))
	if err != nil || !filepath.IsAbs(execPath) {
		t.Skipf("node cannot run TypeScript: %v", err)
	}
	return execPath
}

func TestPiExtensionWithNode(t *testing.T) {
	node := nodeWithTypes(t)
	h := newHost(t)
	stubDir := filepath.Join(h.root, `stub's "dir" \ x`)
	h.exe = filepath.Join(stubDir, guardName)
	h.writeFile(t, h.exe, nodeStub, 0o755)
	h.env.LookPath = func(string) (string, error) { return "", exec.ErrNotFound }

	extDir := filepath.Join(h.root, "ext")
	h.writeFile(t, filepath.Join(extDir, "index.ts"), h.piSource(t), 0o644)
	h.writeFile(t, filepath.Join(extDir, "package.json"), `{"type":"module"}`, 0o644)
	h.writeFile(t, filepath.Join(extDir, "runner.mjs"), nodeRunner, 0o644)
	cwd := filepath.Join(h.root, "work")

	run := func(t *testing.T, env ...string) (result any, args string, payload map[string]any) {
		t.Helper()
		_ = os.Remove(filepath.Join(stubDir, "stdin"))
		cmd := exec.Command(node, filepath.Join(extDir, "runner.mjs"), cwd)
		cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + filepath.Join(h.root, "home"), "STUB_DIR=" + stubDir}, env...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("node: %v\n%s", err, stderr.String())
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("output %q: %v", stdout.String(), err)
		}
		if data, err := os.ReadFile(filepath.Join(stubDir, "stdin")); err == nil {
			if err := json.Unmarshal(data, &payload); err != nil {
				t.Fatalf("payload %q: %v", data, err)
			}
			raw, _ := os.ReadFile(filepath.Join(stubDir, "args"))
			args = strings.TrimSpace(string(raw))
		}
		return result, args, payload
	}

	t.Run("allow", func(t *testing.T) {
		result, args, payload := run(t, "STUB_EXIT=0")
		if result != "undefined" || args != "hook pi" {
			t.Errorf("result %v args %q", result, args)
		}
		if payload["command"] != "rm -rf x" || payload["cwd"] != cwd {
			t.Errorf("payload %v", payload)
		}
		if _, ok := payload["agent"]; ok {
			t.Errorf("no agent expected: %v", payload)
		}
	})
	t.Run("block", func(t *testing.T) {
		result, _, _ := run(t, "STUB_EXIT=2")
		want := map[string]any{"block": true, "reason": "blocked by stub"}
		if fmt.Sprint(result) != fmt.Sprint(want) {
			t.Errorf("result %v", result)
		}
	})
	t.Run("other status fails closed", func(t *testing.T) {
		result, _, _ := run(t, "STUB_EXIT=7")
		assertGuardFailure(t, result, "exit status 7")
	})
	t.Run("agent from environment", func(t *testing.T) {
		entries := `[{"type":"custom","customType":"active_agent","data":{"name":"from-session"}}]`
		_, _, payload := run(t, "STUB_EXIT=0", "PI_OPEN_AGENTS_NAME=from-env", "TEST_ENTRIES="+entries)
		if payload["agent"] != "from-env" {
			t.Errorf("payload %v", payload)
		}
	})
	t.Run("agent from session", func(t *testing.T) {
		entries := `[{"type":"custom","customType":"active_agent","data":{"name":"old"}},{"type":"message"},{"type":"custom","customType":"active_agent","data":{"name":"from-session"}}]`
		_, _, payload := run(t, "STUB_EXIT=0", "PI_OPEN_AGENTS_NAME=", "TEST_ENTRIES="+entries)
		if payload["agent"] != "from-session" {
			t.Errorf("payload %v", payload)
		}
	})
	t.Run("cleared agent in session", func(t *testing.T) {
		entries := `[{"type":"custom","customType":"active_agent","data":{"name":"old"}},{"type":"custom","customType":"active_agent","data":{"name":null}}]`
		_, _, payload := run(t, "STUB_EXIT=0", "TEST_ENTRIES="+entries)
		if _, ok := payload["agent"]; ok {
			t.Errorf("payload %v", payload)
		}
	})
	t.Run("broken session is no agent", func(t *testing.T) {
		_, _, payload := run(t, "STUB_EXIT=0", "TEST_ENTRIES=[null]")
		if _, ok := payload["agent"]; ok || payload == nil {
			t.Errorf("payload %v", payload)
		}
	})
	t.Run("upper-case tool names are checked", func(t *testing.T) {
		for _, tool := range []string{"Bash", "Shell"} {
			result, _, payload := run(t, "STUB_EXIT=2", "TEST_TOOL="+tool)
			if result == "undefined" || payload == nil {
				t.Errorf("%s: result %v payload %v", tool, result, payload)
			}
		}
	})
	t.Run("other tools are not checked", func(t *testing.T) {
		result, _, payload := run(t, "STUB_EXIT=2", "TEST_TOOL=read")
		if result != "undefined" || payload != nil {
			t.Errorf("result %v payload %v", result, payload)
		}
	})
	t.Run("exception in the handler fails closed", func(t *testing.T) {
		result, _, payload := run(t, "STUB_EXIT=0", "TEST_TOOL=none")
		assertGuardFailure(t, result, "")
		if payload != nil {
			t.Errorf("the binary must not run: %v", payload)
		}
	})
	t.Run("missing binary fails closed", func(t *testing.T) {
		if err := os.Rename(h.exe, h.exe+".gone"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Rename(h.exe+".gone", h.exe) })
		result, _, _ := run(t, "STUB_EXIT=0")
		assertGuardFailure(t, result, "ENOENT")
	})
}

func assertGuardFailure(t *testing.T, result any, detail string) {
	t.Helper()
	m, _ := result.(map[string]any)
	reason, _ := m["reason"].(string)
	if m["block"] != true || !strings.HasPrefix(reason, hook.FailurePrefix+": agent-guard could not run") || !strings.Contains(reason, detail) ||
		!strings.Contains(reason, "Do not retry") || !strings.Contains(reason, "reinstall agent-guard") {
		t.Errorf("result %v", result)
	}
}
