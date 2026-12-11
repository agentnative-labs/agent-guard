package hook

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// AgentEnv names the environment variable that supplies the agent identity when neither the payload nor the flag does.
const AgentEnv = "AGENT_GUARD_ACTIVE_AGENT"

// A leading '-' would read as a flag and a leading '.' as a hidden or relative name.
var agentNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidateAgentName rejects a role identity that is not a plain shell word.
func ValidateAgentName(name string) error {
	if !agentNamePattern.MatchString(name) {
		return fmt.Errorf("invalid agent name %q: start with a letter or digit, then use letters, digits, '_', '.' and '-'", name)
	}
	return nil
}

// envAgent reads the identity from the hook process environment; a blank value is no identity.
func envAgent() (string, error) {
	name := strings.TrimSpace(os.Getenv(AgentEnv))
	if name == "" {
		return "", nil
	}
	if err := ValidateAgentName(name); err != nil {
		return "", fmt.Errorf("%s: %w", AgentEnv, err)
	}
	return name, nil
}
