package harness

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	piBinary          = "pi"
	piAgentDirEnv     = "PI_CODING_AGENT_DIR"
	piDirName         = ".pi"
	piAgentDirName    = "agent"
	piExtensionsDir   = "extensions"
	piExtensionDir    = "agent-guard"
	piExtensionFile   = "index.ts"
	piExtensionMarker = "// agent-guard pi extension. Managed by agent-guard install; do not edit."

	piBinaryLinePrefix = "const AGENT_GUARD_BINARY = "
	piBinaryLineSuffix = ";"
	piBinaryHolder     = "__AGENT_GUARD_BINARY__"
	piFailureHolder    = "__FAILURE_PREFIX__"
	lineBreak          = "\n"

	itemExtension = "extension"
	piReloadNote  = "run /reload in pi or restart it"

	signalPiPath     = "pi on PATH"
	signalPiAgentDir = "pi agent directory exists"

	checkExtension        = "extension file"
	checkExtensionContent = "extension content"
	checkBinary           = "binary"
	checkLoaded           = "extension loaded"
)

//go:embed pi_extension.ts.tmpl
var piExtensionTemplate string

var pi = Harness{
	Name:          hook.HarnessPi,
	Detect:        detectPi,
	Snippet:       renderPiExtension,
	PlanInstall:   func(env Env) (Plan, error) { return planPi(env, true) },
	PlanUninstall: func(env Env) (Plan, error) { return planPi(env, false) },
	Diagnose:      diagnosePi,
}

func piAgentDir() (string, error) {
	if dir := os.Getenv(piAgentDirEnv); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, piDirName, piAgentDirName), nil
}

// piExtensionPath is where pi auto-discovers the extension: <agentDir>/extensions/*/index.ts.
func piExtensionPath() (string, error) {
	dir, err := piAgentDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, piExtensionsDir, piExtensionDir, piExtensionFile), nil
}

func detectPi(env Env) Detection {
	det := Detection{Signal: signalNone}
	dir, err := piAgentDir()
	if err != nil {
		return det
	}
	if det.SettingsPath, err = piExtensionPath(); err != nil {
		return det
	}
	switch {
	case lookPathOK(env, piBinary):
		det.Found, det.Signal = true, signalPiPath
	case isDir(dir):
		det.Found, det.Signal = true, signalPiAgentDir
	}
	return det
}

// renderPiExtension is the extension source with the binary location and the failure prefix baked in as string literals.
func renderPiExtension(env Env) (string, error) {
	location, _, err := programLocation(env)
	if err != nil {
		return "", err
	}
	var pairs []string
	for _, p := range [][2]string{{piBinaryHolder, location}, {piFailureHolder, hook.FailurePrefix}} {
		if strings.Count(piExtensionTemplate, p[0]) != 1 {
			return "", fmt.Errorf("pi extension template: %s must occur exactly once", p[0])
		}
		// A JSON string is a valid TypeScript string literal.
		literal, err := json.Marshal(p[1])
		if err != nil {
			return "", err
		}
		pairs = append(pairs, p[0], string(literal))
	}
	return piExtensionMarker + lineBreak + strings.NewReplacer(pairs...).Replace(piExtensionTemplate), nil
}

func hasPiMarker(data []byte) bool {
	return bytes.HasPrefix(data, []byte(piExtensionMarker+lineBreak))
}

// piBakedBinary reads the binary location back from an extension file.
func piBakedBinary(data []byte) (string, error) {
	for line := range strings.Lines(string(data)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), piBinaryLinePrefix)
		if !ok {
			continue
		}
		var location string
		if err := json.Unmarshal([]byte(strings.TrimSuffix(rest, piBinaryLineSuffix)), &location); err != nil {
			return "", fmt.Errorf("the binary location is not a string literal: %w", err)
		}
		return location, nil
	}
	return "", errors.New("the binary location is missing")
}

func planPi(env Env, install bool) (Plan, error) {
	plan := Plan{Harness: hook.HarnessPi, Item: itemExtension, SkipsBackup: true, Note: piReloadNote}
	path, err := piExtensionPath()
	if err != nil {
		return plan, err
	}
	file, err := readSettings(path)
	if err != nil {
		return plan, err
	}
	plan.Path, plan.Target, plan.Created, plan.mode, plan.original = path, file.Target, !file.Exists, file.Mode, file.Data
	if file.Exists && !hasPiMarker(file.Data) {
		if install {
			return plan, fmt.Errorf("%s exists and was not written by agent-guard; nothing was written", path)
		}
		return plan, nil
	}
	if !install {
		if file.Exists {
			plan.Change, plan.Removed, plan.DeletesFile = ChangeRemove, []string{path}, true
		}
		return plan, nil
	}
	content, err := renderPiExtension(env)
	if err != nil {
		return plan, err
	}
	switch {
	case !file.Exists:
		plan.Change, plan.New = ChangeAdd, path
	case string(file.Data) != content:
		plan.Change, plan.Old, plan.New = ChangeUpdate, path, path
	default:
		return plan, nil
	}
	plan.content = []byte(content)
	return plan, nil
}

func diagnosePi(env Env) []Check {
	var checks checkList
	data := diagnosePiFile(env, checks.add)
	var binary string
	if data != nil {
		binary = diagnosePiBinary(env, data, checks.add)
	}
	diagnosePolicy(env, checks.add)
	if binary != "" {
		command := strings.Join([]string{shellQuote(binary), hookSubcommand, hook.HarnessPi}, wordSeparator)
		diagnoseSample(env, command, hook.PiSamplePayload, judgeExitCode, checks.add)
	}
	checks.add(checkLoaded, StatusWarn, "agent-guard cannot verify from outside that pi loaded the extension; %s after installing", piReloadNote)
	return checks
}

// diagnosePiFile checks the extension file and returns its content, or nil when it is missing or not ours.
func diagnosePiFile(env Env, add addCheck) []byte {
	path, err := piExtensionPath()
	if err != nil {
		add(checkExtension, StatusFail, "%v", err)
		return nil
	}
	file, err := readSettings(path)
	switch {
	case err != nil:
		add(checkExtension, StatusFail, "%v", err)
		return nil
	case !file.Exists:
		add(checkExtension, StatusFail, "%s does not exist; %s", path, installHint)
		return nil
	case !hasPiMarker(file.Data):
		add(checkExtension, StatusFail, "%s was not written by agent-guard", path)
		return nil
	}
	add(checkExtension, StatusOK, "%s", path)

	want, err := renderPiExtension(env)
	switch {
	case err != nil:
		add(checkExtensionContent, StatusWarn, "%v", err)
	case string(file.Data) != want:
		add(checkExtensionContent, StatusWarn, "the extension is outdated; %s", installHint)
	default:
		add(checkExtensionContent, StatusOK, "matches this agent-guard version")
	}
	return file.Data
}

// diagnosePiBinary checks the binary baked into the extension and returns it when it resolves.
func diagnosePiBinary(env Env, data []byte, add addCheck) string {
	binary, err := piBakedBinary(data)
	if err != nil {
		add(checkBinary, StatusFail, "%v; %s", err, installHint)
		return ""
	}
	resolved, err := resolveProgram(env, binary)
	if err != nil {
		add(checkBinary, StatusFail, "%v", err)
		return ""
	}
	add(checkBinary, StatusOK, "%s", resolved)
	return binary
}
