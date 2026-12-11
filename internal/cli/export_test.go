package cli

import (
	"io"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/harness"
)

// SetHarnessEnv replaces the harness host for the duration of the test.
func SetHarnessEnv(t *testing.T, env harness.Env) {
	t.Helper()
	orig := newHarnessEnv
	newHarnessEnv = func() harness.Env { return env }
	t.Cleanup(func() { newHarnessEnv = orig })
}

// SetColor forces the color decision of every writer for the duration of the test.
func SetColor(t *testing.T, enabled bool) {
	t.Helper()
	orig := colorEnabled
	colorEnabled = func(io.Writer) bool { return enabled }
	t.Cleanup(func() { colorEnabled = orig })
}

// SetStdinIsTerminal replaces the terminal check for the duration of the test.
func SetStdinIsTerminal(t *testing.T, isTerminal bool) {
	t.Helper()
	orig := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return isTerminal }
	t.Cleanup(func() { stdinIsTerminal = orig })
}
