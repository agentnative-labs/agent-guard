package cli

import (
	"io"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/harness"
	"github.com/semiherdogan/agent-guard/internal/ui"
)

// SetHarnessEnv replaces the harness host for the duration of the test.
func SetHarnessEnv(t *testing.T, env harness.Env) {
	t.Helper()
	orig := newHarnessEnv
	newHarnessEnv = func() harness.Env { return env }
	t.Cleanup(func() { newHarnessEnv = orig })
}

<<<<<<< HEAD
// CommentsAreSafeToDim exposes the trust listing's comment dimming decision.
func CommentsAreSafeToDim(escaped string) bool { return commentsAreSafeToDim(escaped) }

||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
=======
// CommentsAreSafeToDim exposes the trust listing's comment dimming decision.
func CommentsAreSafeToDim(raw []byte, escaped string) bool { return commentsAreSafeToDim(raw, escaped) }

// EscapeControl exposes the escaping the trust listing applies to the file.
func EscapeControl(s string) string { return escapeControl(s) }

>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
// SetColor forces the color decision of every writer for the duration of the test.
func SetColor(t *testing.T, enabled bool) {
	t.Helper()
	orig := colorEnabled
	colorEnabled = func(io.Writer) bool { return enabled }
	t.Cleanup(func() { colorEnabled = orig })
}

// HandlerNames lists every name the dispatch table accepts.
func HandlerNames() []string {
	names := make([]string, 0, len(handlers))
	for name := range handlers {
		names = append(names, name)
	}
	return names
}

// IsVersionFlag reports whether name is the version flag alias rather than a command.
func IsVersionFlag(name string) bool { return name == flagVersion }

// UsageCommands lists the command names of the usage table.
func UsageCommands() []string {
	names := make([]string, 0, len(usageTable))
	for _, e := range usageTable {
		names = append(names, e.name)
	}
	return names
}

// HasHandler reports whether the dispatch table accepts name.
func HasHandler(name string) bool {
	_, ok := handlers[name]
	return ok
}

// UsageRow is one entry of a usage table built by a test.
type UsageRow struct {
	Name     string
	Synopsis string
	Desc     []string
}

// RenderUsage renders rows without color through the usage renderer.
func RenderUsage(rows []UsageRow) string {
	table := make([]usageEntry, 0, len(rows))
	for _, r := range rows {
		table = append(table, usageEntry{name: r.Name, synopsis: r.Synopsis, desc: r.Desc})
	}
	return renderUsage(ui.New(io.Discard, false), table)
}

// EditorRunner is the signature of the editor runner tests inject.
type EditorRunner = editorRunner

// SetEditorRunner replaces the editor runner for the duration of the test.
func SetEditorRunner(t *testing.T, r EditorRunner) {
	t.Helper()
	orig := runEditor
	runEditor = r
	t.Cleanup(func() { runEditor = orig })
}

// SetStdinIsTerminal replaces the terminal check for the duration of the test.
func SetStdinIsTerminal(t *testing.T, isTerminal bool) {
	t.Helper()
	orig := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return isTerminal }
	t.Cleanup(func() { stdinIsTerminal = orig })
}
