package rules

import (
	"fmt"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

// clusterHas matches a short flag inside an option cluster such as `-ni`.
func clusterHas(arg, letter string) bool {
	return strings.HasPrefix(arg, optionPrefix) && !strings.HasPrefix(arg, longOptionPrefix) && strings.Contains(arg, letter)
}

// matchesLongFlag mirrors getopt_long: the part before `=` may be any prefix (at least 4 chars) of the flag.
func matchesLongFlag(arg, flag string) bool {
	if !strings.HasPrefix(arg, longOptionPrefix) || arg == endOfOptions {
		return false
	}
	name, _, _ := strings.Cut(arg, optionValueSep)
	return len(name) >= minLongPrefixChars && strings.HasPrefix(flag, name)
}

func hasDeniedFlag(args, flags []string) bool {
	for _, arg := range args {
		for _, flag := range flags {
			if strings.HasPrefix(flag, longOptionPrefix) {
				if matchesLongFlag(arg, flag) {
					return true
				}
			} else if clusterHas(arg, flag[len(optionPrefix):]) {
				return true
			}
		}
	}
	return false
}

// dropOptionValues removes values of options that take a separate next argument; arguments after `--` are kept.
func dropOptionValues(args []string, shortValueOptions string, longValueOptions []string) []string {
	var kept []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == endOfOptions {
			kept = append(kept, args[i:]...)
			break
		}
		kept = append(kept, arg)
		switch {
		case strings.HasPrefix(arg, longOptionPrefix):
			if !strings.Contains(arg, optionValueSep) && anyLongMatch(arg, longValueOptions) {
				i++
			}
		case strings.HasPrefix(arg, optionPrefix) && arg != stdinArg:
			letters := []rune(arg[len(optionPrefix):])
			valueAt := -1
			for j, l := range letters {
				if strings.ContainsRune(shortValueOptions, l) {
					valueAt = j
					break
				}
			}
			if valueAt == len(letters)-1 {
				i++
			}
		}
	}
	return kept
}

func anyLongMatch(arg string, flags []string) bool {
	for _, f := range flags {
		if matchesLongFlag(arg, f) {
			return true
		}
	}
	return false
}

func positionals(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, optionPrefix) {
			out = append(out, a)
		}
	}
	return out
}

// deniedFlagsRule builds a rule that rejects the given flags for one command.
func deniedFlagsRule(command string, flags ...string) Func {
	return func(args []shell.Word, _ Context) (bool, string) {
		if !allLiteral(args) {
			return false, reasonNonLiteral
		}
		if hasDeniedFlag(texts(args), flags) {
			return false, fmt.Sprintf("%s with %s can write files or run commands", command, strings.Join(flags, ", "))
		}
		return true, ""
	}
}
