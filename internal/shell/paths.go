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

const (
	// MaxBraceResults bounds the path texts brace expansion may produce for one word.
	MaxBraceResults = 4096
	// MaxVariantResults bounds the path texts that default-word and replacement expansion variants may produce for one brace result.
	MaxVariantResults = 64
	// MaxWordParts bounds the parts joined into one path text, so a word of many quoted pieces is not built piece by piece.
	MaxWordParts = 256
	// MaxPathTextLen bounds the byte length of one path text.
	MaxPathTextLen = 32 << 10
)

const (
	homeVar      = "HOME"
	tilde        = "~"
	currentDir   = "./"
	optionPrefix = "-"
	endOfOptions = "--"
	previousDir  = "-"
	// substituteOperands is the operand count of `cd OLD NEW`, which zsh reads as a substitution in the current directory.
	substituteOperands = 2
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
	// one per brace expansion result and expansion variant.
	Texts []string
	// UnquotedGlob is also set for a word with an extended glob.
	UnquotedGlob bool
	// Truncated means a limit was hit, so Texts do not cover every form of the word and it was not fully analysed.
	Truncated bool
	Source    string
	// DirEvents counts the directory events before the word, so it is resolved against the directories in effect at its position.
	DirEvents int
}

type DirEventKind int

const (
	// DirChange changes to Targets; with Substitute it also replaces From with To in the current directory, as `cd OLD NEW` does in zsh.
	DirChange DirEventKind = iota
	// DirScopeStart and DirScopeEnd enclose a subshell, a substitution or a pipeline stage, whose directory changes do not outlast it.
	DirScopeStart
	DirScopeEnd
)

type DirEvent struct {
	Kind DirEventKind
	// Targets are path texts; HomeMarker stands for home, `-` and targets that are not literal.
	Targets    []string
	Substitute bool
	From, To   string
}

func (w *walker) pathWord(word *syntax.Word) {
	pw := PathWord{Source: w.slice(word.Pos(), word.End()), DirEvents: len(w.out.DirEvents)}
	probe := syntax.Word{Parts: word.Parts}
	if syntax.SplitBraces(&probe) {
		for expanded, err := range expand.BracesSeq(nil, &probe) {
			if err != nil || len(pw.Texts) == MaxBraceResults {
				pw.Texts, pw.UnquotedGlob, pw.Truncated = nil, false, true
				break
			}
			texts, glob, truncated := pathTexts(expanded.Parts)
			room := MaxBraceResults - len(pw.Texts)
			pw.Texts = append(pw.Texts, texts[:min(len(texts), room)]...)
			pw.UnquotedGlob = pw.UnquotedGlob || glob
			pw.Truncated = pw.Truncated || truncated || len(texts) > room
		}
	}
	if len(pw.Texts) == 0 {
		texts, glob, truncated := pathTexts(word.Parts)
		pw.Texts, pw.UnquotedGlob, pw.Truncated = texts, glob, pw.Truncated || truncated
	}
	w.out.PathWords = append(w.out.PathWords, pw)
}

// textBuilder joins the parts of one word and marks it truncated when a limit is hit; past the part or length limit it stops joining.
type textBuilder struct {
	parts     int
	truncated bool
	stopped   bool
}

// pathTexts removes quoting as the shell would, with one text per expansion variant, and reports whether a limit was hit.
func pathTexts(parts []syntax.WordPart) ([]string, bool, bool) {
	var b textBuilder
	texts, glob := b.pathTexts(parts)
	return texts, glob, b.truncated
}

// pathTexts builds the texts of parts. A tilde that is quoted or escaped at the start of the word names a directory called `~`, so it is made explicitly relative.
func (b *textBuilder) pathTexts(parts []syntax.WordPart) ([]string, bool) {
	texts := []string{""}
	glob := false
	for _, part := range parts {
		if b.stopped {
			break
		}
		switch p := part.(type) {
		case *syntax.Lit:
			value, hasGlob := unescapeUnquoted(p.Value)
			texts = b.appendVariants(texts, value)
			glob = glob || hasGlob
		case *syntax.SglQuoted:
			texts = b.appendVariants(texts, singleQuoted(p))
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				if b.stopped {
					break
				}
				if lit, ok := inner.(*syntax.Lit); ok {
					texts = b.appendVariants(texts, unescapeDouble(lit.Value))
					continue
				}
				variants, _ := b.expansionTexts(inner)
				texts = b.appendVariants(texts, variants...)
			}
		case *syntax.ExtGlob:
			texts = b.appendVariants(texts, ExtGlobMarker)
			glob = true
		default:
			variants, hasGlob := b.expansionTexts(part)
			texts = b.appendVariants(texts, variants...)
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

// appendVariants appends each variant to each text, keeping at most MaxVariantResults texts with the first variant ahead.
func (b *textBuilder) appendVariants(texts []string, variants ...string) []string {
	if b.stopped {
		return texts
	}
	b.parts++
	if b.parts > MaxWordParts || tooLong(texts, variants) {
		b.stopped, b.truncated = true, true
		return texts
	}
	if len(variants) == 1 {
		for i := range texts {
			texts[i] += variants[0]
		}
		return texts
	}
	if len(texts)*len(variants) > MaxVariantResults {
		b.truncated = true
	}
	out := make([]string, 0, min(len(texts)*len(variants), MaxVariantResults))
	for _, variant := range variants {
		for _, text := range texts {
			if len(out) == MaxVariantResults {
				return out
			}
			out = append(out, text+variant)
		}
	}
	return out
}

func tooLong(texts, variants []string) bool {
	longest := 0
	for _, variant := range variants {
		longest = max(longest, len(variant))
	}
	for _, text := range texts {
		if len(text)+longest > MaxPathTextLen {
			return true
		}
	}
	return false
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
// Another parameter with a default, alternative or replacement word yields OpaqueMarker followed by the texts of that word.
func (b *textBuilder) expansionTexts(part syntax.WordPart) ([]string, bool) {
	p, ok := part.(*syntax.ParamExp)
	if !ok || p.Length || p.Excl || p.Width {
		return []string{OpaqueMarker}, false
	}
	if p.Param != nil && p.Param.Value == homeVar {
		return []string{HomeMarker}, false
	}
	var word *syntax.Word
	switch {
	case p.Repl != nil:
		word = p.Repl.With
	case p.Exp != nil && defaultValueOps[p.Exp.Op]:
		word = p.Exp.Word
	default:
		return []string{OpaqueMarker}, false
	}
	var parts []syntax.WordPart
	if word != nil {
		parts = word.Parts
	}
	texts, glob := b.pathTexts(parts)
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

// dirChange returns the change a cd or pushd makes. Its first operand is the target; a second one makes it a substitution, which may land anywhere
// when an operand is not literal, so home is added as a target then.
func dirChange(args []*syntax.Word, words []Word) DirEvent {
	ev := DirEvent{Kind: DirChange, Targets: []string{HomeMarker}}
	first := operandIndex(words)
	if first == len(words) {
		return ev
	}
	ev.Targets[0] = dirTarget(args[first], words[first])
	if len(words)-first != substituteOperands {
		return ev
	}
	from, to := words[first], words[first+1]
	if !from.Literal || !to.Literal {
		ev.Targets = append(ev.Targets, HomeMarker)
		return ev
	}
	ev.Substitute, ev.From, ev.To = true, from.Text, to.Text
	return ev
}

// operandIndex returns the index of the first operand after options and `--`, or len(words) when there is none.
func operandIndex(words []Word) int {
	for i, word := range words {
		switch {
		case word.Literal && word.Text == endOfOptions:
			return i + 1
		case word.Literal && word.Text != previousDir && strings.HasPrefix(word.Text, optionPrefix):
		default:
			return i
		}
	}
	return len(words)
}

func dirTarget(arg *syntax.Word, word Word) string {
	if !word.Literal || word.Text == previousDir {
		return HomeMarker
	}
	// A literal word has no expansion, so it has exactly one text.
	texts, _, _ := pathTexts(arg.Parts)
	return texts[0]
}
