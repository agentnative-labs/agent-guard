package cli

import (
	"io"
	"testing"
)

// SetStdinIsTerminal replaces the terminal check for the duration of the test.
func SetStdinIsTerminal(t *testing.T, isTerminal bool) {
	t.Helper()
	orig := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return isTerminal }
	t.Cleanup(func() { stdinIsTerminal = orig })
}
