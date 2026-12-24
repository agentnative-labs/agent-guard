// Package cli dispatches the agent-guard subcommands.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/ui"
)

// Exit codes: check uses OK for allowed and Failed for denied; test uses them for all passed and any failed; trust, install and uninstall use Failed when the user declines; doctor uses it when a check fails.
const (
	ExitOK     = 0
	ExitFailed = 1
	ExitError  = 2
)

const (
	programName = "agent-guard"

	starterNoticePrefix = programName + ": created starter policy at "
	missingNoticePrefix = programName + ": note: no global policy file exists at "
	missingNoticeSuffix = "; the built-in policy was used"
	errorLabelEnd       = ":"

	cmdCheck   = "check"
	cmdTest    = "test"
	cmdHook    = "hook"
	cmdInit    = "init"
	cmdTrust   = "trust"
	cmdUntrust = "untrust"

	cmdPath = "path"
	cmdEdit = "edit"

	cmdExport   = "export"
	cmdVersion  = "version"
	flagVersion = "--version"

	cmdHelp       = "help"
	flagHelp      = "--help"
	flagHelpShort = "-h"

	cmdCompletion = "completion"
	// cmdComplete is hidden: it is not in the usage table and completion never offers it.
	cmdComplete = "__complete"

	cmdDetect    = "detect"
	cmdInstall   = "install"
	cmdUninstall = "uninstall"
	cmdDoctor    = "doctor"
)

type handler func(args []string, stdin io.Reader, stdout, stderr io.Writer) int

var handlers = map[string]handler{
	cmdCheck:   runCheck,
	cmdTest:    runTest,
	cmdHook:    runHook,
	cmdInit:    runInit,
	cmdTrust:   runTrust,
	cmdUntrust: runUntrust,

	cmdPath: runPath,
	cmdEdit: runEdit,

	cmdExport:   runExport,
	cmdVersion:  runVersion,
	flagVersion: runVersion,

	cmdHelp:       runHelp,
	flagHelp:      runHelp,
	flagHelpShort: runHelp,

	cmdCompletion: runCompletion,
	cmdComplete:   runComplete,

	cmdDetect:    runDetect,
	cmdInstall:   runInstall,
	cmdUninstall: runUninstall,
	cmdDoctor:    runDoctor,
}

// Run executes the subcommand named by args[0] and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printf(stderr, "%s", usage(stderr))
		return ExitError
	}
	h, ok := handlers[args[0]]
	if !ok {
		printf(stderr, "unknown command %q\n\n%s", args[0], usage(stderr))
		return ExitError
	}
	return h(args[1:], stdin, stdout, stderr)
}

// colorEnabled is a variable so tests can force the color decision.
var colorEnabled = func(w io.Writer) bool { return ui.ColorEnabled(w, ui.DefaultEnv()) }

// newPrinter decides the color of one writer; a command calls it once per stream it styles.
func newPrinter(w io.Writer) *ui.Printer {
	return ui.New(w, colorEnabled(w))
}

// verdictStyled styles the leading verdict word of line when it is there and leaves the rest as is.
func verdictStyled(p *ui.Printer, v engine.Verdict, line string) string {
	rest, ok := strings.CutPrefix(line, v.String())
	if !ok {
		return line
	}
	if v == engine.VerdictAllowed {
		return p.Success(v.String()) + rest
	}
	return p.Failure(v.String()) + rest
}

func noticeStarterCreated(w io.Writer, path string, created bool) {
	if created {
		p := newPrinter(w)
		p.Printf("%s%s\n", p.Muted(starterNoticePrefix), p.Emph(path))
	}
}

func noticeGlobalMissing(w io.Writer, path string, missing bool) {
	if missing {
		p := newPrinter(w)
		p.Printf("%s%s%s\n", p.Muted(missingNoticePrefix), p.Emph(path), p.Muted(missingNoticeSuffix))
	}
}

// errorf writes an error message to w, styling the leading label up to the first colon as a failure; the text is never changed.
func errorf(w io.Writer, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	label, rest, ok := strings.Cut(msg, errorLabelEnd)
	if !ok || label == "" || strings.Contains(label, "\n") {
		printf(w, "%s", msg)
		return
	}
	p := newPrinter(w)
	printf(w, "%s%s", p.Failure(label+errorLabelEnd), rest)
}

func printf(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}
