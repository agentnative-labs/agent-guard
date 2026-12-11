package hook

import (
	"encoding/json"
	"strings"
)

// Claude Code and Codex share the PreToolUse payload keys.
const (
	bashTool = "Bash"

	keyToolName  = "tool_name"
	keyToolInput = "tool_input"
	keyCwd       = "cwd"
	keyAgentType = "agent_type"
	keyCommand   = "command"
)

// ClaudeSamplePayload is a PreToolUse payload for a Bash command, as Claude Code sends it, with no agent identity.
func ClaudeSamplePayload(cwd, command string) ([]byte, error) {
	return json.Marshal(map[string]any{
		keyToolName:  bashTool,
		keyToolInput: map[string]string{keyCommand: command},
		keyCwd:       cwd,
	})
}

// stringField reads one exact key; a missing or null value is "". Maps are used instead of structs because encoding/json matches struct fields case-insensitively.
func stringField(obj map[string]json.RawMessage, key string) (string, error) {
	raw, ok := obj[key]
	if !ok {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func parseClaude(data []byte) (request, bool, error) {
	top, err := decodeObject(data)
	if err != nil {
		return request{}, false, err
	}
	fields, err := stringFields(top, keyToolName, keyCwd, keyAgentType)
	if err != nil {
		return request{}, false, err
	}
	toolName, cwd, agentType := fields[0], fields[1], fields[2]
	if toolName != bashTool {
		return request{}, false, nil
	}
	var input map[string]json.RawMessage
	if err := json.Unmarshal(top[keyToolInput], &input); err != nil {
		return request{}, false, nil
	}
	command, err := stringField(input, keyCommand)
	if err != nil || strings.TrimSpace(command) == "" {
		return request{}, false, nil
	}
	return request{agent: agentType, cwd: cwd, command: command}, true, nil
}
