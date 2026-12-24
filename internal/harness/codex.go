package harness

import (
	"os"
	"path/filepath"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	codexBinary    = "codex"
	codexHomeEnv   = "CODEX_HOME"
	codexDirName   = ".codex"
	codexHooksFile = "hooks.json"
	codexDisplay   = "Codex"

	signalCodexPath = "codex on PATH"
	signalCodexHome = "Codex home directory exists"

	codexTrustNote = "Codex runs a hook only after it is reviewed and trusted with /hooks in Codex, and again after the hook changes"

	checkFailOpen = "hook failure"
	checkTrust    = "hook trust"
)

var codex = newCodex("")

// newCodex wires Codex with agent as the role identity in the hook command, since Codex payloads carry none.
func newCodex(agent string) Harness {
	f := hookFile{
		harness:     hook.HarnessCodex,
		display:     codexDisplay,
		path:        codexHooksPath,
		event:       keyPreToolUse,
		matcher:     matcherBash,
		fields:      []field{{keyTimeout, hookTimeoutSeconds}},
		agent:       agent,
		agentOK:     true,
		installNote: codexTrustNote,
	}
	return Harness{
		Name:          hook.HarnessCodex,
		Detect:        detectCodex,
		Snippet:       f.snippet,
		PlanInstall:   func(env Env) (Plan, error) { return f.plan(env, true) },
		PlanUninstall: func(env Env) (Plan, error) { return f.plan(env, false) },
		Diagnose:      func(env Env) []Check { return diagnoseCodex(env, f) },
		WithAgent:     newCodex,
	}
}

func codexHome() (string, error) {
	if dir := os.Getenv(codexHomeEnv); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, codexDirName), nil
}

func codexHooksPath() (string, error) {
	dir, err := codexHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, codexHooksFile), nil
}

func detectCodex(env Env) Detection {
	det := Detection{Signal: signalNone}
	path, err := codexHooksPath()
	if err != nil {
		return det
	}
	det.SettingsPath = path
	switch {
	case lookPathOK(env, codexBinary):
		det.Found, det.Signal = true, signalCodexPath
	case isDir(filepath.Dir(path)):
		det.Found, det.Signal = true, signalCodexHome
	}
	return det
}

func diagnoseCodex(env Env, f hookFile) []Check {
	var checks checkList
	entry := f.diagnoseFile(env, checks.add)
	if entry != nil {
		diagnoseCommand(env, *entry, checks.add)
	}
	diagnosePolicy(env, checks.add)
	if entry != nil {
		diagnoseSample(env, entry.Command, hook.CodexSamplePayload, judgeExitCode, checks.add)
	}
	checks.add(checkFailOpen, StatusWarn, "Codex lets the command run when the hook fails or times out; it has no fail-closed setting")
	checks.add(checkTrust, StatusWarn, "the hook must be reviewed and trusted with /hooks in Codex; agent-guard cannot verify that")
	return checks
}
