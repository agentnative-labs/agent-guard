package cli

import (
	"flag"
	"io"
)

// The flag sets live in constructors so the completion table can be checked against them.

const (
	flagCwd     = "cwd"
	flagCwdHelp = "working directory (default: the process directory)"
)

// newBareFlagSet is the flag set of the commands without flags.
func newBareFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// harnessOptions says which optional flags a harness command registers next to --harness.
// print and agent come together: only install writes a snippet.
type harnessOptions struct{ yes, print bool }

// harnessCommandOptions is the one list of the harness commands; the handlers and the completion test both read it.
var harnessCommandOptions = map[string]harnessOptions{
	cmdDetect:    {},
	cmdInstall:   {yes: true, print: true},
	cmdUninstall: {yes: true},
	cmdDoctor:    {},
}

// newHarnessFlagSet registers --harness and the options harnessCommandOptions lists for name.
func newHarnessFlagSet(name string, stderr io.Writer, f *harnessFlags) (*flag.FlagSet, *string) {
	opts := harnessCommandOptions[name]
	fs := newBareFlagSet(name, stderr)
	names := fs.String(flagHarness, "", "comma separated harness names (default: all detected)")
	if opts.yes {
		fs.BoolVar(&f.yes, flagYes, false, "apply without asking")
	}
	if opts.print {
		fs.BoolVar(&f.print, flagPrint, false, "print the snippet instead of writing it")
		fs.StringVar(&f.agent, flagAgent, "", "role identity for harnesses without agent identity (codex)")
	}
	return fs, names
}

func newCheckFlagSet(stderr io.Writer) (fs *flag.FlagSet, agent, cwd *string) {
	fs = newBareFlagSet(cmdCheck, stderr)
	return fs, fs.String(flagAgent, "", "agent name; empty uses the default role"), fs.String(flagCwd, "", flagCwdHelp)
}

func newExportFlagSet(stderr io.Writer) (*flag.FlagSet, *string) {
	fs := newBareFlagSet(cmdExport, stderr)
	return fs, fs.String(flagCwd, "", flagCwdHelp)
}

func newPathFlagSet(stderr io.Writer) (*flag.FlagSet, *bool) {
	fs := newBareFlagSet(cmdPath, stderr)
	return fs, fs.Bool(flagDir, false, "print the configuration directory instead of the policy file")
}
