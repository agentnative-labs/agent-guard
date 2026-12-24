package rules

import (
	"regexp"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	sedQuiet = "-n"
	// Line-range prints only (`10,20p`, `$p`, `1p;5,9p`): any other sed script can write files (`w`) or run commands (`e`).
	sedLineAddress = `(?:\d+|\$)`
	sedPrintRange  = sedLineAddress + `(?:,` + sedLineAddress + `)?p`

	awkLogicalOr = "||"
)

var (
	sedPrintScript = regexp.MustCompile(`^` + sedPrintRange + `(?:;` + sedPrintRange + `)*$`)

	awkValueOptions = []string{"-F", "-v"}
	// `>` is only rejected after print/printf, so comparisons such as `$1>5` in patterns stay allowed.
	awkPrintRedirect = regexp.MustCompile(`\bprintf?\b[^;{}]*>`)
	awkPipe          = regexp.MustCompile(`\|`)
	awkForbidden     = []*regexp.Regexp{regexp.MustCompile(`\bsystem\s*\(`), regexp.MustCompile(`@`)}
)

const (
	reasonSedForm = "sed is only allowed as `sed -n SCRIPT [files]` with a line-range print script such as `1,20p` or `$p`; other scripts and `-i` can write files or run commands"
	reasonAwkForm = "awk is only allowed with -F/-v options and an inline program that has no pipes, output redirection, system() or @ directives"
	reasonFileArg = "file operands must be literal, must not start with `-`, and must not contain an unquoted glob (it could expand to a flag)"
)

// fileOperandsSafe checks operands that GNU option permutation or a glob could turn into flags.
func fileOperandsSafe(files []shell.Word) bool {
	for _, f := range files {
		if strings.HasPrefix(f.Text, optionPrefix) || f.UnquotedGlob {
			return false
		}
	}
	return true
}

func sedPrintOnly(args []shell.Word, _ Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	if len(args) < 2 || args[0].Text != sedQuiet || !sedPrintScript.MatchString(args[1].Text) {
		return false, reasonSedForm
	}
	if !fileOperandsSafe(args[2:]) {
		return false, reasonFileArg
	}
	return true, ""
}

func awkProgramAllowed(program string) bool {
	if awkPipe.MatchString(strings.ReplaceAll(program, awkLogicalOr, "")) {
		return false
	}
	if awkPrintRedirect.MatchString(program) {
		return false
	}
	for _, p := range awkForbidden {
		if p.MatchString(program) {
			return false
		}
	}
	return true
}

func awkNoExecNoRedirect(args []shell.Word, _ Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	i := 0
	for i < len(args) && strings.HasPrefix(args[i].Text, optionPrefix) {
		arg := args[i].Text
		switch {
		case isAwkValueOption(arg):
			i += 2
		case hasAwkValueOptionPrefix(arg):
			i++
		default:
			return false, reasonAwkForm
		}
	}
	if i >= len(args) || !awkProgramAllowed(args[i].Text) {
		return false, reasonAwkForm
	}
	if !fileOperandsSafe(args[i+1:]) {
		return false, reasonFileArg
	}
	return true, ""
}

func isAwkValueOption(arg string) bool {
	for _, o := range awkValueOptions {
		if arg == o {
			return true
		}
	}
	return false
}

func hasAwkValueOptionPrefix(arg string) bool {
	for _, o := range awkValueOptions {
		if strings.HasPrefix(arg, o) {
			return true
		}
	}
	return false
}
