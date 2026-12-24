package hook_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	// someone is not mapped, so rm is allowed for it; explorer is readonly, so rm is denied.
	unmappedAgent = "someone"
	mappedAgent   = "explorer"
)

// isolate keeps the hook away from the real home and config.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	setup(t, mappedPolicy)
}

func TestAgentEnvResolutionOrder(t *testing.T) {
	payloads := []struct {
		harness string
		without string
		with    string
	}{
		{hook.HarnessClaude, `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`, `{"tool_name":"Bash","agent_type":"someone","tool_input":{"command":"rm x"}}`},
		{hook.HarnessCodex, `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`, `{"tool_name":"Bash","agent_type":"someone","tool_input":{"command":"rm x"}}`},
		{hook.HarnessGeneric, `{"command":"rm x"}`, `{"command":"rm x","agent":"someone"}`},
		{hook.HarnessPi, `{"command":"rm x"}`, `{"command":"rm x","agent":"someone"}`},
	}
	for _, p := range payloads {
		t.Run(p.harness, func(t *testing.T) {
			isolate(t)
			t.Setenv(hook.AgentEnv, mappedAgent)
			if code, _, errOut := runHook(p.with, p.harness, agentFlag, mappedAgent); code != hook.ExitAllow || errOut != "" {
				t.Errorf("payload must win over flag and environment: exit %d stderr %q", code, errOut)
			}
			if code, _, errOut := runHook(p.without, p.harness, agentFlag, unmappedAgent); code != hook.ExitAllow || errOut != "" {
				t.Errorf("flag must win over environment: exit %d stderr %q", code, errOut)
			}
			code, out, errOut := runHook(p.without, p.harness)
			if p.harness == hook.HarnessClaude {
				if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent "+mappedAgent) {
					t.Errorf("environment must apply: %q", reason)
				}
			} else if code != hook.ExitBlock || !strings.Contains(errOut, "for agent "+mappedAgent) {
				t.Errorf("environment must apply: exit %d stderr %q", code, errOut)
			}

			t.Setenv(hook.AgentEnv, " \t ")
			if code, out, errOut := runHook(p.without, p.harness); code != hook.ExitAllow || out != "" || errOut != "" {
				t.Errorf("blank environment must be ignored: exit %d stdout %q stderr %q", code, out, errOut)
			}

			t.Setenv(hook.AgentEnv, "  "+mappedAgent+"\n")
			code, out, errOut = runHook(p.without, p.harness)
			if p.harness == hook.HarnessClaude {
				if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent "+mappedAgent) {
					t.Errorf("environment must be trimmed: %q", reason)
				}
			} else if code != hook.ExitBlock || !strings.Contains(errOut, "for agent "+mappedAgent) {
				t.Errorf("environment must be trimmed: exit %d stderr %q", code, errOut)
			}
		})
	}
}

func TestClaudeInvalidAgentEnvBlocks(t *testing.T) {
	for _, value := range []string{"-x", "a b", "a;b", ".x", "$(id)"} {
		isolate(t)
		t.Setenv(hook.AgentEnv, value)
		payload := `{"tool_name":"Bash","tool_input":{"command":"ls"}}`
		code, out, errOut := runHook(payload, hook.HarnessClaude)
		reason := claudeDeny(t, code, out, errOut)
		if !strings.HasPrefix(reason, guardFailure+hook.AgentEnv+": invalid agent name") {
			t.Errorf("%q: %q", value, reason)
		}
	}
}

func TestInvalidAgentEnvBlocksOtherHarnesses(t *testing.T) {
	isolate(t)
	t.Setenv(hook.AgentEnv, "-x")
	for harness, payload := range map[string]string{
		hook.HarnessCodex:   `{"tool_name":"Bash","tool_input":{"command":"ls"}}`,
		hook.HarnessGeneric: `{"command":"ls"}`,
		hook.HarnessPi:      `{"command":"ls"}`,
	} {
		code, out, errOut := runHook(payload, harness)
		if code != hook.ExitBlock || out != "" || !strings.HasPrefix(errOut, guardFailure+hook.AgentEnv+": ") {
			t.Errorf("%s: exit %d stdout %q stderr %q", harness, code, out, errOut)
		}
	}
}

func TestInvalidAgentEnvIgnoredWhenIdentityKnown(t *testing.T) {
	isolate(t)
	t.Setenv(hook.AgentEnv, "-x")
	payload := `{"tool_name":"Bash","agent_type":"someone","tool_input":{"command":"ls"}}`
	if code, _, errOut := runHook(payload, hook.HarnessClaude); code != hook.ExitAllow || errOut != "" {
		t.Errorf("payload identity makes the environment irrelevant: exit %d stderr %q", code, errOut)
	}
}

func TestInvalidAgentEnvIgnoredWhenFlagGiven(t *testing.T) {
	isolate(t)
	t.Setenv(hook.AgentEnv, "-x")
	for harness, payload := range map[string]string{
		hook.HarnessClaude:  `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`,
		hook.HarnessCodex:   `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`,
		hook.HarnessGeneric: `{"command":"rm x"}`,
		hook.HarnessPi:      `{"command":"rm x"}`,
	} {
		code, out, errOut := runHook(payload, harness, agentFlag, unmappedAgent)
		if code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("%s: flag makes the environment irrelevant: exit %d stdout %q stderr %q", harness, code, out, errOut)
		}
		code, out, errOut = runHook(payload, harness, agentFlag, mappedAgent)
		if harness == hook.HarnessClaude {
			if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent "+mappedAgent) {
				t.Errorf("%s: flag must decide: %q", harness, reason)
			}
		} else if code != hook.ExitBlock || !strings.Contains(errOut, "for agent "+mappedAgent) {
			t.Errorf("%s: flag must decide: exit %d stderr %q", harness, code, errOut)
		}
	}
}

func TestSetupClearsAgentEnv(t *testing.T) {
	t.Setenv(hook.AgentEnv, mappedAgent)
	t.Run("valid", func(t *testing.T) {
		isolate(t)
		payload := `{"tool_name":"Bash","tool_input":{"command":"rm x"}}`
		if code, out, errOut := runHook(payload, hook.HarnessClaude); code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("host variable leaked: exit %d stdout %q stderr %q", code, out, errOut)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		t.Setenv(hook.AgentEnv, "-x")
		setup(t, mappedPolicy)
		payload := `{"tool_name":"Bash","tool_input":{"command":"ls"}}`
		if code, out, errOut := runHook(payload, hook.HarnessClaude); code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("host variable leaked: exit %d stdout %q stderr %q", code, out, errOut)
		}
	})
}

func TestCommandPrefixDoesNotSetIdentity(t *testing.T) {
	isolate(t)
	for _, command := range []string{"AGENT_GUARD_ACTIVE_AGENT=implementer rm x", "AGENT_GUARD_ACTIVE_AGENT=implementer ls"} {
		payload := `{"tool_name":"Bash","tool_input":{"command":"` + command + `"}}`
		code, out, errOut := runHook(payload, hook.HarnessClaude, agentFlag, mappedAgent)
		if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent "+mappedAgent+" (role readonly)") {
			t.Errorf("%q: the prefix must not change the identity: %q", command, reason)
		}
	}
}

func TestCommandPrefixDoesNotSetIdentityWithoutFlag(t *testing.T) {
	t.Run("variable unset", func(t *testing.T) {
		isolate(t)
		payload := `{"tool_name":"Bash","tool_input":{"command":"AGENT_GUARD_ACTIVE_AGENT=implementer git push"}}`
		code, out, errOut := runHook(payload, hook.HarnessClaude)
		if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent none (role unrestricted)") {
			t.Errorf("the prefix must not set the identity: %q", reason)
		}
		payload = `{"tool_name":"Bash","tool_input":{"command":"AGENT_GUARD_ACTIVE_AGENT=implementer ls"}}`
		if code, out, errOut := runHook(payload, hook.HarnessClaude); code != hook.ExitAllow || out != "" || errOut != "" {
			t.Errorf("default role must allow: exit %d stdout %q stderr %q", code, out, errOut)
		}
	})
	t.Run("variable names a readonly agent", func(t *testing.T) {
		isolate(t)
		t.Setenv(hook.AgentEnv, mappedAgent)
		payload := `{"tool_name":"Bash","tool_input":{"command":"AGENT_GUARD_ACTIVE_AGENT=implementer rm x"}}`
		code, out, errOut := runHook(payload, hook.HarnessClaude)
		if reason := claudeDeny(t, code, out, errOut); !strings.Contains(reason, "for agent "+mappedAgent+" (role readonly)") {
			t.Errorf("the prefix must not override the environment identity: %q", reason)
		}
	})
}
