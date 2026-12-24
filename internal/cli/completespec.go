package cli

import (
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

// valueKind says what a flag or a positional argument takes, which decides how the shell completes it.
// kindAgent is the argument of the hidden __complete command; dir and file are answered by the script itself.
type valueKind string

const (
	kindNone          valueKind = ""
	kindAgent         valueKind = "agents"
	kindDir           valueKind = "dir"
	kindFile          valueKind = "file"
	kindShell         valueKind = "shells"
	kindHarness       valueKind = "harnesses"
	kindHookHarness   valueKind = "hook-harnesses"
	kindExportHarness valueKind = "export-harnesses"

	shellZsh  = "zsh"
	shellBash = "bash"

	doubleDash = "--"
	// descTrim removes the clause separator that ends a wrapped usage line.
	descTrim = ";"
)

var shellNames = []string{shellZsh, shellBash}

type flagSpec struct {
	name, help string
	value      valueKind
}

// cmdSpec describes one command for completion; arg is the kind of its first positional argument.
type cmdSpec struct {
	name  string
	flags []flagSpec
	arg   valueKind
}

// completionSpecs is the single source of both scripts; a test compares it with the real flag sets and the usage table.
var completionSpecs = []cmdSpec{
	{name: cmdDetect, flags: []flagSpec{
		{flagHarness, "harness to check", kindHarness},
	}},
	{name: cmdInstall, flags: []flagSpec{
		{flagHarness, "harness to set up", kindHarness},
		{flagAgent, "role identity for harnesses without one", kindAgent},
		{flagYes, "apply without asking", kindNone},
		{flagPrint, "print the snippet instead of writing it", kindNone},
	}},
	{name: cmdUninstall, flags: []flagSpec{
		{flagHarness, "harness to remove the hook from", kindHarness},
		{flagYes, "apply without asking", kindNone},
	}},
	{name: cmdDoctor, flags: []flagSpec{
		{flagHarness, "harness to check", kindHarness},
	}},
	{name: cmdCheck, flags: []flagSpec{
		{flagAgent, "agent name", kindAgent},
		{flagCwd, "working directory", kindDir},
	}},
	{name: cmdTest, arg: kindFile},
	{name: cmdHook, flags: []flagSpec{
		{hook.AgentFlag, "agent identity when the payload has none", kindAgent},
	}, arg: kindHookHarness},
	{name: cmdExport, flags: []flagSpec{
		{flagCwd, "working directory", kindDir},
	}, arg: kindExportHarness},
	{name: cmdPath, flags: []flagSpec{
		{flagDir, "print the directory instead of the file", kindNone},
	}},
	{name: cmdEdit},
	{name: cmdVersion},
	{name: cmdHelp},
	{name: cmdCompletion, arg: kindShell},
	{name: cmdInit, arg: kindDir},
	{name: cmdTrust, arg: kindDir},
	{name: cmdUntrust, arg: kindDir},
}

// staticKinds are the value lists baked into the scripts; the registries own the names.
func staticKinds() map[valueKind][]string {
	return map[valueKind][]string{
		kindShell:         shellNames,
		kindHarness:       harness.Names(),
		kindHookHarness:   hook.Harnesses(),
		kindExportHarness: exportHarnesses,
	}
}

// commandHelp is the first description line of the usage row, so the text is written once.
func commandHelp(name string) string {
	for _, e := range usageTable {
		if e.name == name && len(e.desc) > 0 {
			return strings.TrimSuffix(e.desc[0], descTrim)
		}
	}
	return ""
}

// flagWord is the form the usage text shows.
func flagWord(name string) string { return doubleDash + name }

func specNames(specs []cmdSpec) []string {
	names := make([]string, 0, len(specs))
	for _, s := range specs {
		names = append(names, s.name)
	}
	return names
}

func flagNames(s cmdSpec) []string {
	names := make([]string, 0, len(s.flags))
	for _, f := range s.flags {
		names = append(names, f.name)
	}
	slices.Sort(names)
	return names
}
