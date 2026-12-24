package rules

import (
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	nodeOptCheck      = "--check"
	nodeOptCheckShort = "-c"
	shellOptSyntax    = "-n"

	checkArgCount = 2

	reasonNodeShape   = "in this role node may only be used as `node --check FILE` to check syntax, one file per call; running scripts needs a writer agent"
	reasonShellShape  = "in this role bash and sh may only be used as `bash -n FILE` to check syntax, or as `bash -c 'COMMAND'` whose inner commands are checked individually"
	reasonFileOperand = "needs one literal file operand without an unquoted glob, not starting with `-` or `+`; "

	// bash and dash read `+X` as an option too, and `+n` turns no-exec back off.
	shellOptOff = "+"
)

// checkOnlyNode allows exactly `node --check FILE`; every other option can load or run code.
func checkOnlyNode(args []shell.Word, _ Context) (bool, string) {
	return exactCheck(args, []string{nodeOptCheck, nodeOptCheckShort}, "node --check "+reasonFileOperand+reasonNodeShape, reasonNodeShape)
}

// syntaxOnlyShell allows exactly `bash -n FILE`, which parses a script without running it.
func syntaxOnlyShell(args []shell.Word, _ Context) (bool, string) {
	return exactCheck(args, []string{shellOptSyntax}, "bash -n "+reasonFileOperand+reasonShellShape, reasonShellShape)
}

func exactCheck(args []shell.Word, flags []string, fileReason, shapeReason string) (bool, string) {
	if len(args) != checkArgCount {
		return false, shapeReason
	}
	if !allLiteral(args) {
		return false, fileReason
	}
	if !slices.Contains(flags, args[0].Text) {
		return false, shapeReason
	}
	file := args[1]
	if file.UnquotedGlob || file.Text == "" || strings.HasPrefix(file.Text, optionPrefix) || strings.HasPrefix(file.Text, shellOptOff) {
		return false, fileReason
	}
	return true, ""
}
