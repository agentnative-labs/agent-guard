package cli

import (
	"io"
	"strings"
	"unicode/utf8"

	"github.com/agentnative-labs/agent-guard/internal/ui"
)

const (
	usageIndent = "  "
	// usageLeftWidth is the width of the command column; a synopsis that leaves less than usageMinGap spaces moves its description to the next line.
	usageLeftWidth = 44
	usageMinGap    = 2

	usageLabel    = "usage:"
	usageSummary  = " " + programName + " COMMAND [ARGS]"
	commandsLabel = "commands:"
)

type usageEntry struct {
	name     string
	synopsis string
	desc     []string
}

var usageTable = []usageEntry{
	{cmdDetect, "[--harness h,...]", []string{"list supported harnesses found on this machine"}},
	{cmdInstall, "[--harness h,...] [--agent NAME] [--yes] [--print]", []string{
		"add the guard hook to each detected harness, or print the snippet;",
		"a harness named with --harness is set up even when not detected;",
		"--agent sets the role for harnesses without agent identity (codex)",
	}},
	{cmdUninstall, "[--harness h,...] [--yes]", []string{
		"remove the guard hook from each detected harness;",
		"a harness named with --harness is processed even when not detected",
	}},
	{cmdDoctor, "[--harness h,...]", []string{
		"check that each hook is wired and a sample decision works;",
		"a harness named with --harness is checked even when not detected",
	}},
	{cmdCheck, "--agent NAME [--cwd DIR] -- COMMAND", []string{"decide and explain a shell command"}},
	{cmdTest, "[FILE]", []string{"run a YAML table of policy test cases"}},
	{cmdHook, "HARNESS [--agent NAME]", []string{
		"harness entry point, reads the hook payload on stdin;",
		"--agent is the identity when the payload carries none, then $AGENT_GUARD_ACTIVE_AGENT;",
		"HARNESS is claude, codex, pi, or generic (the neutral JSON contract",
		"for a hand-written shim: command, cwd, agent)",
	}},
	{cmdExport, "HARNESS [--cwd DIR]", []string{
		"write native per-agent permission rules as JSON to stdout",
		"(supported: opencode); lossy, what patterns cannot express is denied",
	}},
	{cmdPath, "[--dir]", []string{"print the global policy file path (or its directory with --dir)"}},
	{cmdEdit, "", []string{"open the global policy in $VISUAL or $EDITOR, then validate it"}},
	{cmdVersion, "", []string{"print the version (also " + flagVersion + ")"}},
	{cmdHelp, "", []string{"print this help (also " + flagHelp + ", " + flagHelpShort + ")"}},
	{cmdCompletion, "SHELL", []string{"print a shell completion script (zsh or bash)"}},
	{cmdInit, "[DIR]", []string{"write a starter .agent-guard.yaml at the project root (default .)"}},
	{cmdTrust, "[DIR]", []string{"review and approve the project's .agent-guard.yaml (default .)"}},
	{cmdUntrust, "[DIR]", []string{"remove the approvals of the project's .agent-guard.yaml (default .)"}},
}

// usage renders the usage text, styled when the color decision for w says so.
func usage(w io.Writer) string {
	return renderUsage(newPrinter(w), usageTable)
}

func renderUsage(p *ui.Printer, table []usageEntry) string {
	var b strings.Builder
	b.WriteString(p.Heading(usageLabel) + usageSummary + "\n\n")
	b.WriteString(p.Heading(commandsLabel) + "\n")
	for _, e := range table {
		left := e.name
		styled := p.Emph(e.name)
		if e.synopsis != "" {
			left += " " + e.synopsis
			styled += " " + p.Muted(e.synopsis)
		}
		b.WriteString(usageIndent + styled)
		descIndent := strings.Repeat(" ", len(usageIndent)+usageLeftWidth)
		pad := usageLeftWidth - utf8.RuneCountInString(left)
		rest := e.desc
		if len(rest) > 0 && pad >= usageMinGap {
			b.WriteString(strings.Repeat(" ", pad) + rest[0])
			rest = rest[1:]
		}
		b.WriteString("\n")
		for _, line := range rest {
			b.WriteString(descIndent + line + "\n")
		}
	}
	return b.String()
}
