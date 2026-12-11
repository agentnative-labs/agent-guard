package harness

import (
	"strings"
	"unicode"
)

const (
	singleQuote = '\''
	doubleQuote = '"'
	backslash   = '\\'

	// shellMeta are unquoted characters that make a command more than plain words.
	shellMeta = ";&|<>()$`*?["
	// lineBreaks end a command in sh, so unquoted ones make the text more than one command.
	lineBreaks = "\n\r"
	// doubleEscapes are the characters a backslash escapes inside double quotes.
	doubleEscapes = "\"\\$`\n"
	// shellSafe are the non-alphanumeric characters that need no quoting.
	shellSafe = "/._-"

	quoteEscape = `'\''`
)

type quoteMode int

const (
	modePlain quoteMode = iota
	modeSingle
	modeDouble
)

// SplitWords is splitWords for callers outside the package.
func SplitWords(s string) ([]string, bool) { return splitWords(s) }

// splitWords splits a command into words the way sh does for quoting and escapes. Anything else that sh would interpret (expansions, operators, globs) or an unterminated quote reports false.
func splitWords(s string) ([]string, bool) {
	var (
		words  []string
		cur    strings.Builder
		inWord bool
		mode   = modePlain
	)
	rs := []rune(s)
	flush := func() {
		if inWord {
			words = append(words, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch mode {
		case modeSingle:
			if c == singleQuote {
				mode = modePlain
			} else {
				cur.WriteRune(c)
			}
		case modeDouble:
			switch {
			case c == doubleQuote:
				mode = modePlain
			case c == '$' || c == '`':
				return nil, false
			case c == backslash && i+1 < len(rs) && strings.ContainsRune(doubleEscapes, rs[i+1]):
				i++
				cur.WriteRune(rs[i])
			default:
				cur.WriteRune(c)
			}
		default:
			switch {
			case c == singleQuote:
				mode, inWord = modeSingle, true
			case c == doubleQuote:
				mode, inWord = modeDouble, true
			case c == backslash:
				if i+1 >= len(rs) {
					return nil, false
				}
				i++
				cur.WriteRune(rs[i])
				inWord = true
			case strings.ContainsRune(lineBreaks, c):
				return nil, false
			case unicode.IsSpace(c):
				flush()
			case strings.ContainsRune(shellMeta, c):
				return nil, false
			default:
				cur.WriteRune(c)
				inWord = true
			}
		}
	}
	if mode != modePlain {
		return nil, false
	}
	flush()
	return words, true
}

func needsQuote(r rune) bool {
	plain := r <= unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(shellSafe, r))
	return !plain
}

// shellQuote leaves plain paths alone and single-quotes everything else.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, needsQuote) {
		return s
	}
	return singleQuoted(s)
}

// singleQuoted wraps s in single quotes whatever it contains.
func singleQuoted(s string) string {
	return string(singleQuote) + strings.ReplaceAll(s, string(singleQuote), quoteEscape) + string(singleQuote)
}
