package cli

import (
	"flag"
	"io"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
	"github.com/agentnative-labs/agent-guard/internal/ui"
)

// SetHarnessEnv replaces the harness host for the duration of the test.
func SetHarnessEnv(t *testing.T, env harness.Env) {
	t.Helper()
	orig := newHarnessEnv
	newHarnessEnv = func() harness.Env { return env }
	t.Cleanup(func() { newHarnessEnv = orig })
}

// CommentsAreSafeToDim exposes the trust listing's comment dimming decision.
func CommentsAreSafeToDim(raw []byte, escaped string) bool { return commentsAreSafeToDim(raw, escaped) }

// EscapeControl exposes the escaping the trust listing applies to the file.
func EscapeControl(s string) string { return escapeControl(s) }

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

// IsHelpFlag reports whether name is a help flag alias rather than a command.
func IsHelpFlag(name string) bool { return name == flagHelp || name == flagHelpShort }

// IsHiddenCommand reports whether name is a command that is not in the usage table.
func IsHiddenCommand(name string) bool { return name == cmdComplete }

// CompletionCommands lists the command names of the completion table.
func CompletionCommands() []string { return specNames(completionSpecs) }

// CompletionFlags maps each command of the completion table to its sorted flag names.
func CompletionFlags() map[string][]string {
	out := make(map[string][]string, len(completionSpecs))
	for _, s := range completionSpecs {
		out[s.name] = flagNames(s)
	}
	return out
}

// CompletionFlagTakesValue maps each command of the completion table to its flags, true when the table gives the flag a value kind.
func CompletionFlagTakesValue() map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(completionSpecs))
	for _, s := range completionSpecs {
		flags := make(map[string]bool, len(s.flags))
		for _, f := range s.flags {
			flags[f.name] = f.value != kindNone
		}
		out[s.name] = flags
	}
	return out
}

// RealFlagSets builds the flag sets the commands parse with; commands without flags still get their set.
func RealFlagSets() map[string]*flag.FlagSet {
	var f harnessFlags
	sets := map[string]*flag.FlagSet{}
	for name := range harnessCommandOptions {
		sets[name], _ = newHarnessFlagSet(name, io.Discard, &f)
	}
	sets[cmdHook], _ = hook.NewFlagSet(io.Discard)
	sets[cmdCheck], _, _ = newCheckFlagSet(io.Discard)
	sets[cmdExport], _ = newExportFlagSet(io.Discard)
	sets[cmdPath], _ = newPathFlagSet(io.Discard)
	for _, name := range []string{cmdTest, cmdEdit, cmdInit, cmdTrust, cmdUntrust} {
		sets[name] = newBareFlagSet(name, io.Discard)
	}
	return sets
}

// SetCandidateLines replaces the completion candidate source for the duration of the test.
func SetCandidateLines(t *testing.T, f func() string) {
	t.Helper()
	orig := candidateLines
	candidateLines = f
	t.Cleanup(func() { candidateLines = orig })
}

// CompletionScript renders the script of shell from the real table.
func CompletionScript(shell string) (string, bool) { return completionScript(shell) }

// HostileScript renders a script from a one command table whose texts are chosen by the test.
func HostileScript(shell, command, flagName, flagHelp string, values []string) (string, bool) {
	specs := []cmdSpec{{name: command, flags: []flagSpec{{flagName, flagHelp, kindShell}}, arg: kindShell}}
	return renderScript(shell, specs, map[valueKind][]string{kindShell: values})
}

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
