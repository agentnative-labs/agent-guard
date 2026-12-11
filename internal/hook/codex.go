package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/shell"
)

const (
	jsonNull    = "null"
	jsonBoolean = "boolean"
	jsonNumber  = "number"
	jsonString  = "string"
	jsonArray   = "array"
	jsonObject  = "object"

	// argvScriptLen is the length of `[SHELL, FLAG, SCRIPT]`.
	argvScriptLen = 3

	commandPath     = keyToolInput + "." + keyCommand
	arrayOfFmt      = jsonArray + " containing %s"
	unrecognizedFmt = "unrecognized Codex payload shape: %s is %s; agent-guard may need an update for this Codex version"
)

// keyWorkdir is the working directory a Codex shell call may carry next to its command.
const keyWorkdir = "workdir"

// Older Codex versions passed the command as argv, usually a shell running a script. Only these exact
// shell names unwrap: any other path could be an arbitrary executable that merely looks like a shell.
var (
	// zsh is the transport wrapper Codex picks from the user's login shell; the script is still parsed as
	// shell by the engine, which denies anything it cannot analyse for restricted roles.
	argvShells     = []string{"bash", "sh", "zsh", "/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/zsh"}
	argvShellFlags = []string{"-c", "-lc"}
)

// CodexSamplePayload is a PreToolUse payload for a Bash command, as Codex sends it, with no agent identity.
func CodexSamplePayload(cwd, command string) ([]byte, error) {
	return ClaudeSamplePayload(cwd, command)
}

func parseCodex(data []byte) (request, bool, error) {
	top, err := decodeObject(data)
	if err != nil {
		return request{}, false, err
	}
	fields, err := stringFields(top, keyToolName, keyCwd)
	if err != nil {
		return request{}, false, err
	}
	if fields[0] != bashTool {
		return request{}, false, nil
	}
	command, workdir, err := codexCommand(top[keyToolInput])
	if err != nil {
		return request{}, false, err
	}
	if strings.TrimSpace(command) == "" {
		return request{}, false, nil
	}
	cwd, err := codexCwd(fields[1], workdir)
	if err != nil {
		return request{}, false, err
	}
	// agent_type is not documented for PreToolUse, so anything but a non-empty string falls back to --agent.
	agent, _ := stringField(top, keyAgentType)
	return request{agent: agent, cwd: cwd, command: command}, true, nil
}

// codexCwd is the directory the command runs in: tool_input.workdir when set, relative to the top-level cwd.
func codexCwd(cwd, workdir string) (string, error) {
	if workdir == "" {
		return cwd, nil
	}
	if filepath.IsAbs(workdir) {
		return workdir, nil
	}
	return filepath.Abs(filepath.Join(cwd, workdir))
}

// codexCommand reads tool_input.command and tool_input.workdir; the command shape is undocumented, so
// anything unexpected fails instead of allowing. A workdir that is not a string is ignored.
func codexCommand(rawInput json.RawMessage) (string, string, error) {
	if isAbsent(rawInput) {
		return "", "", nil
	}
	var input map[string]json.RawMessage
	if err := json.Unmarshal(rawInput, &input); err != nil {
		return "", "", unrecognized(keyToolInput, rawInput)
	}
	workdir, _ := stringField(input, keyWorkdir)
	raw := input[keyCommand]
	if isAbsent(raw) {
		return "", "", nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", "", errors.New(invalidPayload + err.Error())
	}
	switch v := value.(type) {
	case string:
		return v, workdir, nil
	case []any:
		argv := make([]string, len(v))
		for i, word := range v {
			s, ok := word.(string)
			if !ok {
				return "", "", fmt.Errorf(unrecognizedFmt, commandPath, fmt.Sprintf(arrayOfFmt, jsonType(word)))
			}
			argv[i] = s
		}
		command, err := argvCommand(argv)
		return command, workdir, err
	default:
		return "", "", fmt.Errorf(unrecognizedFmt, commandPath, jsonType(value))
	}
}

func argvCommand(argv []string) (string, error) {
	if len(argv) == argvScriptLen && slices.Contains(argvShells, argv[0]) && slices.Contains(argvShellFlags, argv[1]) {
		return argv[2], nil
	}
	command, err := shell.Join(argv...)
	if err != nil {
		return "", errors.New(invalidPayload + err.Error())
	}
	return command, nil
}

func isAbsent(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte(jsonNull))
}

func unrecognized(key string, raw json.RawMessage) error {
	var value any
	_ = json.Unmarshal(raw, &value)
	return fmt.Errorf(unrecognizedFmt, key, jsonType(value))
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return jsonNull
	case bool:
		return jsonBoolean
	case float64:
		return jsonNumber
	case string:
		return jsonString
	case []any:
		return jsonArray
	default:
		return jsonObject
	}
}
