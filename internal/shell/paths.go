package shell

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// The parser drops NUL bytes, so no literal text can contain these markers.
const (
	// HomeMarker stands for an expansion of HOME in a path text.
	HomeMarker = "\x00home\x00"
	// OpaqueMarker stands for any other expansion; it never matches a path segment.
	OpaqueMarker = "\x00?\x00"
	// ExtGlobMarker stands for an extended glob group such as @(...); it matches any text, a leading dot included.
	ExtGlobMarker = "\x00*\x00"
)

// MaxBraceResults bounds the path texts brace expansion and default-value variants may produce for one word.
const MaxBraceResults = 64

const (
	homeVar      = "HOME"
	tilde        = "~"
	currentDir   = "./"
	optionPrefix = "-"
	endOfOptions = "--"
	previousDir  = "-"
)

// Commands whose first operand becomes the base of later relative paths.
var dirChangeCommands = map[string]bool{"cd": true, "pushd": true}

// Builtins that run the following words as a command, so `builtin cd` still changes the directory.
var commandPrefixes = map[string]bool{"builtin": true, "command": true}

// Parameter expansions that may expand to their word instead of the variable.
var defaultValueOps = map[syntax.ParExpOperator]bool{
	syntax.DefaultUnset: true, syntax.DefaultUnsetOrNull: true,
	syntax.AssignUnset: true, syntax.AssignUnsetOrNull: true,
	syntax.AlternateUnset: true, syntax.AlternateUnsetOrNull: true,
}

// PathWord is one word of the input as the shell would see it as a path.
type PathWord struct {
	// Texts are the word with quoting removed, HOME expansions as HomeMarker, extended glob groups as ExtGlobMarker and other expansions as OpaqueMarker,
	// one per brace expansion result and default-value variant.
	Texts []string
	// UnquotedGlob is also set for a word with an extended glob.
	UnquotedGlob bool
	// Truncated means brace expansion exceeded MaxBraceResults and Texts holds the unexpanded text only.
	Truncated bool
	Source    string
}

func (w *walker) pathWord(word *syntax.Word) {
	pw := PathWord{Source: w.slice(word.Pos(), word.End())}
	probe := syntax.Word{Parts: word.Parts}
	if syntax.SplitBraces(&probe) {
		for expanded, err := range expand.BracesSeq(nil, &probe) {
			if err != nil || len(pw.Texts) == MaxBraceResults {
				pw.Texts, pw.UnquotedGlob, pw.Truncated = nil, false, true
				break
			}
			texts, glob := pathTexts(expanded.Parts)
			pw.Texts = append(pw.Texts, texts[:min(len(texts), MaxBraceResults-len(pw.Texts))]...)
			pw.UnquotedGlob = pw.UnquotedGlob || glob
		}
	}
	if len(pw.Texts) == 0 {
		pw.Texts, pw.UnquotedGlob = pathTexts(word.Parts)
	}
	w.out.PathWords = append(w.out.PathWords, pw)
}

// pathTexts removes quoting as the shell would, with one text per default-value variant. A tilde that is quoted or escaped at the start of the word
// names a directory called `~`, so it is made explicitly relative.
func pathTexts(parts []syntax.WordPart) ([]string, bool) {
	texts := []string{""}
	glob := false
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			value, hasGlob := unescapeUnquoted(p.Value)
			texts = appendVariants(texts, value)
			glob = glob || hasGlob
		case *syntax.SglQuoted:
			texts = appendVariants(texts, singleQuoted(p))
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if lit, ok := inner.(*syntax.Lit); ok {
					texts = appendVariants(texts, unescapeDouble(lit.Value))
					continue
				}
				variants, _ := expansionTexts(inner)
				texts = appendVariants(texts, variants...)
			}
		case *syntax.ExtGlob:
			texts = appendVariants(texts, ExtGlobMarker)
			glob = true
		default:
			variants, hasGlob := expansionTexts(part)
			texts = appendVariants(texts, variants...)
			glob = glob || hasGlob
		}
	}
	if len(parts) > 0 && quotedTilde(parts[0]) {
		for i, text := range texts {
			if strings.HasPrefix(text, tilde) {
				texts[i] = currentDir + text
			}
		}
	}
	return texts, glob
}

// appendVariants appends each variant to each text, keeping at most MaxBraceResults texts with the first variant ahead.
func appendVariants(texts []string, variants ...string) []string {
	if len(variants) == 1 {
		for i := range texts {
			texts[i] += variants[0]
		}
		return texts
	}
	out := make([]string, 0, min(len(texts)*len(variants), MaxBraceResults))
	for _, variant := range variants {
		for _, text := range texts {
			if len(out) == MaxBraceResults {
				return out
			}
			out = append(out, text+variant)
		}
	}
	return out
}

// quotedTilde reports a first part whose leading tilde, if any, is quoted or escaped; a default-value word handles its own tilde.
func quotedTilde(first syntax.WordPart) bool {
	switch p := first.(type) {
	case *syntax.Lit:
		return !strings.HasPrefix(p.Value, tilde)
	case *syntax.ParamExp:
		return false
	default:
		return true
	}
}

func singleQuoted(q *syntax.SglQuoted) string {
	if !q.Dollar {
		return q.Value
	}
	value, err := expand.Literal(nil, &syntax.Word{Parts: []syntax.WordPart{q}})
	if err != nil {
		return OpaqueMarker
	}
	return value
}

// expansionTexts maps every operator form of HOME, such as ${HOME:-x}, to HomeMarker; its length and indirection are not the home directory.
// Another parameter with a default or alternative word yields OpaqueMarker followed by the texts of that word.
func expansionTexts(part syntax.WordPart) ([]string, bool) {
	p, ok := part.(*syntax.ParamExp)
	if !ok || p.Length || p.Excl || p.Width {
		return []string{OpaqueMarker}, false
	}
	if p.Param != nil && p.Param.Value == homeVar {
		return []string{HomeMarker}, false
	}
	if p.Exp == nil || !defaultValueOps[p.Exp.Op] {
		return []string{OpaqueMarker}, false
	}
	var parts []syntax.WordPart
	if p.Exp.Word != nil {
		parts = p.Exp.Word.Parts
	}
	texts, glob := pathTexts(parts)
	return append([]string{OpaqueMarker}, texts...), glob
}

// dirChangeIndex returns the index of a cd or pushd word, after any leading builtin and command words.
func dirChangeIndex(words []Word) (int, bool) {
	for i, word := range words {
		if !word.Literal {
			return 0, false
		}
		if dirChangeCommands[word.Text] {
			return i, true
		}
		if !commandPrefixes[word.Text] {
			return 0, false
		}
	}
	return 0, false
}

// dirChange returns the path text of a cd or pushd target; HomeMarker stands for home, `-` and targets that are not literal.
func dirChange(args []*syntax.Word, words []Word) string {
	for i, word := range words {
		switch {
		case word.Literal && word.Text == endOfOptions:
			if i+1 < len(words) {
				return dirTarget(args[i+1], words[i+1])
			}
			return HomeMarker
		case word.Literal && word.Text != previousDir && strings.HasPrefix(word.Text, optionPrefix):
		default:
			return dirTarget(args[i], word)
		}
	}
	return HomeMarker
}

func dirTarget(arg *syntax.Word, word Word) string {
	if !word.Literal || word.Text == previousDir {
		return HomeMarker
	}
	// A literal word has no expansion, so it has exactly one text.
	texts, _ := pathTexts(arg.Parts)
	return texts[0]
}
