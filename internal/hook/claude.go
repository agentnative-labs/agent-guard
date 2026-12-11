package hook

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
)

const (
	claudeBashTool = "Bash"

	claudeKeyToolName  = "tool_name"
	claudeKeyToolInput = "tool_input"
	claudeKeyCwd       = "cwd"
	claudeKeyAgentType = "agent_type"
	claudeKeyCommand   = "command"
)

// ClaudeSamplePayload is a PreToolUse payload for a Bash command, as Claude Code sends it, with no agent identity.
func ClaudeSamplePayload(cwd, command string) ([]byte, error) {
	return json.Marshal(map[string]any{
		claudeKeyToolName:  claudeBashTool,
		claudeKeyToolInput: map[string]string{claudeKeyCommand: command},
		claudeKeyCwd:       cwd,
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

// runClaude never prints an allow decision, so the user's own permission prompts still apply.
func runClaude(stdin io.Reader, _, stderr io.Writer) int {
	data, err := io.ReadAll(stdin)
	if err != nil {
		failClosed(stderr, err.Error())
		return ExitBlock
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		failClosed(stderr, "invalid hook payload: "+err.Error())
		return ExitBlock
	}
	var fields [3]string
	for i, key := range []string{claudeKeyToolName, claudeKeyCwd, claudeKeyAgentType} {
		if fields[i], err = stringField(top, key); err != nil {
			failClosed(stderr, "invalid hook payload: "+key+": "+err.Error())
			return ExitBlock
		}
	}
	toolName, cwd, agentType := fields[0], fields[1], fields[2]
	if toolName != claudeBashTool {
		return ExitAllow
	}
	var input map[string]json.RawMessage
	if err := json.Unmarshal(top[claudeKeyToolInput], &input); err != nil {
		return ExitAllow
	}
	command, err := stringField(input, claudeKeyCommand)
	if err != nil || strings.TrimSpace(command) == "" {
		return ExitAllow
	}

	d, resolved, err := decide(request{agent: agentType, cwd: cwd, command: command})
	if err != nil {
		failClosed(stderr, err.Error())
		return ExitBlock
	}
	if d.Verdict == engine.VerdictAllowed {
		return ExitAllow
	}
	printf(stderr, "%s", blockReason(d, resolved.Repo))
	return ExitBlock
}
