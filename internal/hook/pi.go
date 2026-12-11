package hook

import (
	"encoding/json"
	"errors"
	"strings"
)

// The pi extension writes one object with these exact keys; only command is required.
const (
	piKeyCommand = "command"
	piKeyCwd     = "cwd"
	piKeyAgent   = "agent"
)

// PiSamplePayload is the object the pi extension sends for a shell command, with no agent identity.
func PiSamplePayload(cwd, command string) ([]byte, error) {
	return json.Marshal(map[string]string{piKeyCommand: command, piKeyCwd: cwd})
}

// emptyCommand is the generic contract's failure for a blank command, which usually means the shim could not extract it.
const emptyCommand = invalidPayload + "command was empty, the shim probably failed to extract it"

// parsePi allows a blank command: the pi extension only calls the binary for a string command.
func parsePi(data []byte) (request, bool, error) {
	return parseNeutral(data, false)
}

// parseGeneric rejects a blank command, so a shim that extracts nothing cannot allow everything.
func parseGeneric(data []byte) (request, bool, error) {
	return parseNeutral(data, true)
}

func parseNeutral(data []byte, rejectBlank bool) (request, bool, error) {
	top, err := decodeObject(data)
	if err != nil {
		return request{}, false, err
	}
	if isAbsent(top[piKeyCommand]) {
		return request{}, false, errors.New(invalidPayload + piKeyCommand + " is required")
	}
	fields, err := stringFields(top, piKeyCommand, piKeyCwd, piKeyAgent)
	if err != nil {
		return request{}, false, err
	}
	command, cwd, agent := fields[0], fields[1], fields[2]
	if strings.TrimSpace(command) == "" {
		if rejectBlank {
			return request{}, false, errors.New(emptyCommand)
		}
		return request{}, false, nil
	}
	return request{agent: agent, cwd: cwd, command: command}, true, nil
}
