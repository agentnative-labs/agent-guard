package shell

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Expansion operators that only test or trim the value; the assigning ones are recorded as assignments.
var plainExpansionOps = map[syntax.ParExpOperator]bool{
	syntax.DefaultUnset: true, syntax.DefaultUnsetOrNull: true,
	syntax.AlternateUnset: true, syntax.AlternateUnsetOrNull: true,
	syntax.ErrorUnset: true, syntax.ErrorUnsetOrNull: true,
	syntax.RemSmallSuffix: true, syntax.RemLargeSuffix: true,
	syntax.RemSmallPrefix: true, syntax.RemLargePrefix: true,
}

const noNamesOperator syntax.ParNamesOperator = 0

// allowedParamExp accepts $NAME, ${NAME}, ${#NAME}, the plain operators and ${NAME/a/b}. It checks every field of
// syntax.ParamExp in the pinned mvdan.cc/sh version, so it must be revisited when the parser is upgraded.
func allowedParamExp(p *syntax.ParamExp) bool {
	if p.Param == nil || p.Flags != nil || p.Excl || p.Width || p.IsSet ||
		p.Split != syntax.OptUnset || p.GlobSubst != syntax.OptUnset || p.RcExpand != syntax.OptUnset ||
		p.NestedParam != nil || p.Index != nil || len(p.Subscripts) > 0 || len(p.Modifiers) > 0 ||
		p.Slice != nil || p.Names != noNamesOperator {
		return false
	}
	switch {
	case p.Length:
		return p.Repl == nil && p.Exp == nil
	case p.Repl != nil:
		return p.Exp == nil
	case p.Exp != nil:
		return plainExpansionOps[p.Exp.Op] || assigningOps[p.Exp.Op]
	default:
		return true
	}
}

const (
	subscriptOpen = "["
	lengthParam   = "#"
	dollar        = '$'
	// zshFlagChars are the brace-less zsh flags allowed before a name, as in `$+NAME`, `$=NAME`, `$~NAME`, `$^NAME`.
	zshFlagChars = "+=~^"
)

var nameThenSubscript = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\[`)

// zshSubscript reports the brace-less zsh forms that evaluate a subscript as arithmetic: `$NAME[...]`, `$#NAME[...]`
// and `$+NAME[...]` (or another flag from zshFlagChars), which the bash parser reads as a short expansion or plain
// text followed by `[`.
func zshSubscript(parts []syntax.WordPart) bool {
	var lits strings.Builder
	for i, part := range parts {
		if lit, ok := part.(*syntax.Lit); ok {
			lits.WriteString(lit.Value)
			continue
		}
		if flaggedSubscript(lits.String()) {
			return true
		}
		lits.Reset()
		switch p := part.(type) {
		case *syntax.DblQuoted:
			if zshSubscript(p.Parts) {
				return true
			}
		case *syntax.ParamExp:
			if next, ok := nextLit(parts, i); ok && p.Short && subscriptFollows(p, next) {
				return true
			}
		}
	}
	return flaggedSubscript(lits.String())
}

func nextLit(parts []syntax.WordPart, i int) (string, bool) {
	if i+1 >= len(parts) {
		return "", false
	}
	lit, ok := parts[i+1].(*syntax.Lit)
	if !ok {
		return "", false
	}
	return lit.Value, true
}

func subscriptFollows(p *syntax.ParamExp, next string) bool {
	if strings.HasPrefix(next, subscriptOpen) {
		return true
	}
	return p.Param != nil && p.Param.Value == lengthParam && nameThenSubscript.MatchString(next)
}

// flaggedSubscript finds an unescaped `$` followed by one or more zshFlagChars and `NAME[` in literal text; the
// parser splits `$` and `+NAME[` into adjacent parts.
func flaggedSubscript(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == backslash {
			i++
			continue
		}
		if s[i] != dollar {
			continue
		}
		rest := s[i+1:]
		flags := strings.TrimLeft(rest, zshFlagChars)
		if len(flags) < len(rest) && nameThenSubscript.MatchString(flags) {
			return true
		}
	}
	return false
}

// quotedDelimiter reports a heredoc delimiter with quotes or a backslash, the only forms that stop the shell from
// expanding the body.
func quotedDelimiter(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.Lit:
			if strings.ContainsRune(p.Value, backslash) {
				return true
			}
		}
	}
	return false
}
