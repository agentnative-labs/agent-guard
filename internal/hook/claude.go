package hook

import (
	"bytes"
	"encoding/json"
	"io"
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

// Claude Code's PreToolUse decision output; the hook only ever writes a deny.
const (
	keyHookSpecificOutput = "hookSpecificOutput"
	keyHookEventName      = "hookEventName"
	keyPermissionDecision = "permissionDecision"
	keyDecisionReason     = "permissionDecisionReason"
	eventPreToolUse       = "PreToolUse"
	decisionDeny          = "deny"
)

// reportClaude writes a JSON deny with exit 0, so Claude Code shows the model only the reason and not the hook
// command line; if stdout cannot be written, exit code 2 with stderr still blocks.
func reportClaude(stdout, stderr io.Writer, text string) int {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Commands are full of `>`, `<` and `&`; escaping them would make the reason hard to read.
	enc.SetEscapeHTML(false)
	err := enc.Encode(map[string]map[string]string{keyHookSpecificOutput: {
		keyHookEventName:      eventPreToolUse,
		keyPermissionDecision: decisionDeny,
		keyDecisionReason:     text,
	}})
	if err == nil {
		_, err = stdout.Write(buf.Bytes())
	}
	if err != nil {
		return reportExitCode(stdout, stderr, text)
	}
	return ExitAllow
}

// ClaudeDenyReason returns the reason of a deny decision as the hook writes it on stdout; ok is false for anything else.
func ClaudeDenyReason(stdout string) (reason string, ok bool) {
	top, err := decodeObject([]byte(stdout))
	if err != nil {
		return "", false
	}
	var output map[string]json.RawMessage
	if err := json.Unmarshal(top[keyHookSpecificOutput], &output); err != nil {
		return "", false
	}
	fields, err := stringFields(output, keyHookEventName, keyPermissionDecision, keyDecisionReason)
	if err != nil || fields[0] != eventPreToolUse || fields[1] != decisionDeny {
		return "", false
	}
	return fields[2], true
}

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
