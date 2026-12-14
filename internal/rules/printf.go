package rules

import (
	"strings"

	"github.com/semiherdogan/agent-guard/internal/shell"
)

const (
	reasonPrintfFormat  = "the first printf argument contains a shell expansion or an unquoted glob, which could expand to an option such as -v; write it as a quoted literal"
	reasonPrintfOptions = "printf may not take options here because -v assigns a shell variable; if the format starts with a dash, write `printf -- FORMAT ...`"
)

// printfNoAssign denies printf options: `-v NAME` assigns a shell variable that later commands in the line would see, and
// option parsing differs between shells, so no option is allowed. Only the first word can be an option.
func printfNoAssign(args []shell.Word, _ Context) (bool, string) {
	if len(args) == 0 {
		return true, ""
	}
	first := args[0]
	if !first.Literal || first.UnquotedGlob {
		return false, reasonPrintfFormat
	}
	if first.Text == endOfOptions {
		return true, ""
	}
	if strings.HasPrefix(first.Text, optionPrefix) {
		return false, reasonPrintfOptions
	}
	return true, ""
}
