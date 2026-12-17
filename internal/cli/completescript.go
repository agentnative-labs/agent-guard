package cli

import (
	"fmt"
	"strings"
)

// shellQuote single-quotes s for both shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// describeItem is one entry of a zsh _describe array: the name escapes backslash and colon, the description follows the first plain colon.
func describeItem(name, desc string) string {
	name = strings.NewReplacer(`\`, `\\`, ":", `\:`).Replace(name)
	if desc == "" {
		return name
	}
	return name + ":" + desc
}

func quoteAll(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = shellQuote(w)
	}
	return out
}

func flagKindCases(specs []cmdSpec) string {
	var b strings.Builder
	for _, s := range specs {
		for _, f := range s.flags {
			if f.value != kindNone {
				fmt.Fprintf(&b, "    %s) _agent_guard_kind=%s ;;\n", shellQuote(s.name+" "+f.name), f.value)
			}
		}
	}
	return b.String()
}

func argKindCases(specs []cmdSpec) string {
	var b strings.Builder
	for _, s := range specs {
		if s.arg != kindNone {
			fmt.Fprintf(&b, "    %s) _agent_guard_kind=%s ;;\n", shellQuote(s.name), s.arg)
		}
	}
	return b.String()
}

func bashFlagWords(specs []cmdSpec) string {
	var b strings.Builder
	for _, s := range specs {
		var words []string
		for _, f := range s.flags {
			words = append(words, flagWord(f.name))
		}
		fmt.Fprintf(&b, "    %s) _agent_guard_flagwords=(%s) ;;\n", shellQuote(s.name), strings.Join(quoteAll(words), " "))
	}
	return b.String()
}

func zshFlagItems(specs []cmdSpec) string {
	var b strings.Builder
	for _, s := range specs {
		var items []string
		for _, f := range s.flags {
			items = append(items, shellQuote(describeItem(flagWord(f.name), f.help)))
		}
		fmt.Fprintf(&b, "    %s) items=(%s) ;;\n", shellQuote(s.name), strings.Join(items, " "))
	}
	return b.String()
}

// kindCases lists the static value kinds in a fixed order so the output is stable.
func kindCases(static map[valueKind][]string, line func(kind valueKind, values []string) string) string {
	var b strings.Builder
	for _, k := range []valueKind{kindShell, kindHarness, kindHookHarness, kindExportHarness} {
		if values, ok := static[k]; ok {
			b.WriteString(line(k, values))
		}
	}
	return b.String()
}

func bashStaticCases(static map[valueKind][]string) string {
	return kindCases(static, func(k valueKind, values []string) string {
		return fmt.Sprintf("    %s) _agent_guard_add \"$2\" %s ;;\n", k, strings.Join(quoteAll(values), " "))
	})
}

func zshStaticCases(static map[valueKind][]string) string {
	return kindCases(static, func(k valueKind, values []string) string {
		items := make([]string, len(values))
		for i, v := range values {
			items[i] = shellQuote(describeItem(v, ""))
		}
		return fmt.Sprintf("    %s) items=(%s); _describe -t %s %s items ;;\n", k, strings.Join(items, " "), k, k)
	})
}

func bashCommandWords(specs []cmdSpec) string {
	return strings.Join(quoteAll(specNames(specs)), " ")
}

func zshCommandItems(specs []cmdSpec) string {
	items := make([]string, len(specs))
	for i, s := range specs {
		items[i] = shellQuote(describeItem(s.name, commandHelp(s.name)))
	}
	return strings.Join(items, " ")
}

// renderScript fills the script of shell from the table; ok is false for an unknown shell.
func renderScript(shell string, specs []cmdSpec, static map[valueKind][]string) (script string, ok bool) {
	pairs := []string{
		"@@FLAG_KINDS@@", flagKindCases(specs),
		"@@ARG_KINDS@@", argKindCases(specs),
		"@@KIND_DIR@@", string(kindDir),
		"@@KIND_FILE@@", string(kindFile),
		"@@KIND_AGENT@@", string(kindAgent),
		"@@COMPLETE@@", cmdComplete,
		"@@PROGRAM@@", programName,
	}
	var tmpl string
	switch shell {
	case shellBash:
		tmpl = bashScript
		pairs = append(pairs, "@@COMMANDS@@", bashCommandWords(specs), "@@FLAG_WORDS@@", bashFlagWords(specs), "@@STATIC_KINDS@@", bashStaticCases(static))
	case shellZsh:
		tmpl = zshScript
		pairs = append(pairs, "@@COMMANDS@@", zshCommandItems(specs), "@@FLAG_ITEMS@@", zshFlagItems(specs), "@@STATIC_KINDS@@", zshStaticCases(static))
	default:
		return "", false
	}
	return strings.NewReplacer(pairs...).Replace(tmpl), true
}

func completionScript(shell string) (string, bool) {
	return renderScript(shell, completionSpecs, staticKinds())
}
