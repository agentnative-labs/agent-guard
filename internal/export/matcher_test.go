package export_test

import (
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/export"
)

const (
	anyRun       = '*'
	anyChar      = '?'
	trailingWild = " *"
)

// modelAllows models the OpenCode V2 matcher for shell rules: whole-value glob, a trailing " *" also
// matches the bare command, the last matching rule wins, and no match means ask, which is not allowed.
func modelAllows(rules []export.Rule, command string) bool {
	effect := ""
	for _, r := range rules {
		if r.Action == export.ActionShell && modelMatches(r.Resource, command) {
			effect = r.Effect
		}
	}
	return effect == export.EffectAllow
}

func modelMatches(pattern, value string) bool {
	if glob([]rune(pattern), []rune(value)) {
		return true
	}
	if bare, ok := strings.CutSuffix(pattern, trailingWild); ok {
		return glob([]rune(bare), []rune(value))
	}
	return false
}

func glob(pattern, value []rune) bool {
	if len(pattern) == 0 {
		return len(value) == 0
	}
	switch pattern[0] {
	case anyRun:
		for i := 0; i <= len(value); i++ {
			if glob(pattern[1:], value[i:]) {
				return true
			}
		}
		return false
	case anyChar:
		return len(value) > 0 && glob(pattern[1:], value[1:])
	default:
		return len(value) > 0 && value[0] == pattern[0] && glob(pattern[1:], value[1:])
	}
}
