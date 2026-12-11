package rules

import (
	"strings"

	"github.com/semiherdogan/agent-guard/internal/shell"
)

const (
	xargsFlagOptions  = "0rt"
	xargsValueOptions = "nPLIds"
	shortOptionLen    = 2
)

// Short value options known only to the lenient skip; strict mode rejects them.
const xargsLenientValueOptions = "aE"

// Long options that take the next word as their value when written without `=`. GNU xargs accepts --eof,
// --replace and --max-lines values only after `=`, so those are skipped as single words.
var xargsLongValueOptions = []string{
	"--arg-file", "--delimiter", "--max-args", "--max-chars", "--max-procs", "--process-slot-var",
}

// Commands whose operands are only checked on the command line; xargs would append unchecked ones from stdin.
var xargsOperandCheckedCommands = map[string]bool{"sed": true, "awk": true, "curl": true, "node": true, "bash": true, "sh": true}

// XargsInner returns the command that xargs runs. Strict mode accepts only the allowed options and reports
// ok=false otherwise; lenient mode skips any option so deny lists can still see the inner command.
func XargsInner(args []shell.Word, strict bool) (inner []shell.Word, ok bool) {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i].Text, optionPrefix) {
		arg := args[i].Text
		letter := ""
		if len(arg) > len(optionPrefix) {
			letter = arg[len(optionPrefix) : len(optionPrefix)+1]
		}
		switch {
		case len(arg) == shortOptionLen && strings.Contains(xargsFlagOptions, letter):
			i++
		case letter != "" && strings.Contains(xargsValueOptions, letter),
			!strict && letter != "" && strings.Contains(xargsLenientValueOptions, letter):
			if len(arg) == shortOptionLen {
				i += 2
			} else {
				i++
			}
		case strict:
			return nil, false
		case !strings.Contains(arg, optionValueSep) && anyLongMatch(arg, xargsLongValueOptions):
			i += 2
		default:
			i++
		}
	}
	if i > len(args) {
		i = len(args)
	}
	return args[i:], true
}

func xargsInnerChecked(args []shell.Word, ctx Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	inner, ok := XargsInner(args, true)
	if !ok {
		return false, "xargs is only allowed with the options -0 -r -t and -n -P -L -I -d -s VALUE"
	}
	if len(inner) == 0 {
		return true, ""
	}
	if xargsOperandCheckedCommands[inner[0].Text] {
		return false, "xargs cannot run " + inner[0].Text + " because it appends operands from stdin that cannot be checked"
	}
	if allowed, reason := ctx.DecideInner(inner); !allowed {
		return false, "the command run by xargs is denied: " + reason
	}
	return true, ""
}
