package rules

import (
	"regexp"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	reasonPrintfFormat         = "the first printf argument contains a shell expansion or an unquoted glob, which could expand to an option such as -v; write it as a quoted literal"
	reasonPrintfOptions        = "printf may not take options here because -v assigns a shell variable; if the format starts with a dash, write `printf -- FORMAT ...`"
	reasonPrintfFormatAfterEnd = "the printf format contains a shell expansion or an unquoted glob, which could expand to a numeric conversion; write it as a quoted literal"
	reasonPrintfAssign         = "the printf format contains the %n conversion, which assigns a variable in some shells; remove it"
	reasonPrintfNumeric        = "printf evaluates the arguments of numeric conversions as arithmetic in some shells; pass literal numbers, or use %s"
)

// printfNoAssign denies printf options: `-v NAME` assigns a shell variable that later commands in the line would see, and
// option parsing differs between shells, so no option is allowed. Only the first word can be an option.
// zsh evaluates the arguments of numeric conversions as arithmetic and assigns with %n, so those formats are checked too.
func printfNoAssign(args []shell.Word, _ Context) (bool, string) {
	if len(args) == 0 {
		return true, ""
	}
	first := args[0]
	if !first.Literal || first.UnquotedGlob {
		return false, reasonPrintfFormat
	}
	if strings.HasPrefix(first.Text, optionPrefix) && first.Text != endOfOptions {
		return false, reasonPrintfOptions
	}
	if first.Text == endOfOptions {
		args = args[1:]
		if len(args) == 0 {
			return true, ""
		}
		if !args[0].Literal || args[0].UnquotedGlob {
			return false, reasonPrintfFormatAfterEnd
		}
	}
	switch scanPrintfFormat(args[0].Text) {
	case formatAssigning:
		return false, reasonPrintfAssign
	case formatNumeric:
		for _, a := range args[1:] {
			if !a.Literal || !plainNumber.MatchString(a.Text) {
				return false, reasonPrintfNumeric
			}
		}
	}
	return true, ""
}

type formatKind int

const (
	// formatStringOnly uses only %s, %b, %q, %c and %%, whose arguments are printed as text.
	formatStringOnly formatKind = iota
	formatNumeric
	formatAssigning
)

const (
	formatEscape        = '\\'
	conversionStart     = '%'
	positionEnd         = '$'
	precisionStart      = '.'
	argumentWidth       = '*'
	timeFormatStart     = '('
	assigningConversion = 'n'
	printfFlags         = "-+ #0'"
	stringConversions   = "sbqc"
	lengthModifiers     = "hlLjzt"
	decimalDigits       = "0123456789"
	// A backslash followed by one of these can produce a `%` when the format is expanded.
	numericEscapeStarts = decimalDigits + "xuU"
)

var plainNumber = regexp.MustCompile(`^[-+]?(0[xX][0-9a-fA-F]+|[0-9]+(\.[0-9]*)?|\.[0-9]+)$`)

func scanPrintfFormat(format string) formatKind {
	kind := formatStringOnly
	for i := 0; i < len(format); i++ {
		switch format[i] {
		case formatEscape:
			if i+1 < len(format) && strings.IndexByte(numericEscapeStarts, format[i+1]) >= 0 {
				kind = formatNumeric
			}
		case conversionStart:
			conversion, star, end := conversionSpec(format, i+1)
			switch {
			case conversion == assigningConversion:
				return formatAssigning
			case conversion == conversionStart && end == i+1:
			case star || conversion == 0 || strings.IndexByte(stringConversions, conversion) < 0:
				kind = formatNumeric
			}
			i = end
		}
	}
	return kind
}

// conversionSpec reads the specification after a `%` at start and returns its conversion character (0 when the
// format ends first), whether a width or precision is taken from an argument, and the index of the conversion.
func conversionSpec(format string, start int) (byte, bool, int) {
	i := skipAny(format, start, decimalDigits)
	if i > start && i < len(format) && format[i] == positionEnd {
		i++
	} else {
		i = start
	}
	i = skipAny(format, i, printfFlags)
	star := false
	i, star = skipWidth(format, i, star)
	if i < len(format) && format[i] == precisionStart {
		i, star = skipWidth(format, i+1, star)
	}
	if i < len(format) && (strings.IndexByte(stringConversions, format[i]) >= 0 || format[i] == timeFormatStart) {
		return format[i], star, i
	}
	i = skipAny(format, i, lengthModifiers)
	if i >= len(format) {
		return 0, star, len(format)
	}
	return format[i], star, i
}

// skipWidth also skips zsh's `*N$`, which takes the width or precision from argument N.
func skipWidth(format string, i int, star bool) (int, bool) {
	if i < len(format) && format[i] == argumentWidth {
		i++
		if j := skipAny(format, i, decimalDigits); j > i && j < len(format) && format[j] == positionEnd {
			return j + 1, true
		}
		return i, true
	}
	return skipAny(format, i, decimalDigits), star
}

func skipAny(format string, i int, set string) int {
	for i < len(format) && strings.IndexByte(set, format[i]) >= 0 {
		i++
	}
	return i
}
