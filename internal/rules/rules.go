// Package rules holds the named argument-aware checks for commands that are safe only in some forms.
package rules

import "github.com/agentnative-labs/agent-guard/internal/shell"

const (
	PrintOnly          = "print-only"
	NoExecNoRedirect   = "no-exec-no-redirect"
	InnerCommandCheck  = "inner-command-checked"
	ReadOnly           = "read-only"
	StdinOnly          = "stdin-only"
	NoOutputFile       = "no-output-file"
	NoInplace          = "no-inplace"
	NoExec             = "no-exec"
	NoPreprocessor     = "no-preprocessor"
	NoCompile          = "no-compile"
	FetchOnly          = "fetch-only"
	CheckOnly          = "check-only"
	SyntaxOnly         = "syntax-only"
	NoAssign           = "no-assign"
	reasonNonLiteral   = "the arguments contain a shell expansion that cannot be checked statically; write them as literals"
	optionPrefix       = "-"
	longOptionPrefix   = "--"
	stdinArg           = "-"
	endOfOptions       = "--"
	optionValueSep     = "="
	minLongPrefixChars = 4
)

// A rule does not see the command name, so `[` has its own rule name to require the closing `]`.
const (
	FileAndStringTests        = "file-and-string-tests"
	FileAndStringTestsBracket = "file-and-string-tests-bracket"
)

// Context carries engine callbacks so rules can delegate without importing the engine.
type Context struct {
	// DecideInner decides a command line with the role under evaluation, as a command that will receive further
	// operands the engine cannot see.
	DecideInner func(argv []shell.Word) (allowed bool, reason string)
}

// Func receives the arguments after the command name.
type Func func(args []shell.Word, ctx Context) (ok bool, reason string)

var registry = map[string]Func{
	PrintOnly:         sedPrintOnly,
	NoExecNoRedirect:  awkNoExecNoRedirect,
	InnerCommandCheck: xargsInnerChecked,
	ReadOnly:          gitReadOnly,
	StdinOnly:         uniqStdinOnly,
	NoOutputFile:      deniedFlagsRule("sort", "-o", "--output", "--compress-program"),
	NoInplace:         deniedFlagsRule("yq", "-i", "--inplace", "-s", "--split-exp"),
	NoExec:            deniedFlagsRule("fd", "-x", "-X", "--exec", "--exec-batch"),
	NoPreprocessor:    deniedFlagsRule("rg", "--pre"),
	NoCompile:         deniedFlagsRule("file", "-C", "--compile"),
	FetchOnly:         curlFetchOnly,
	CheckOnly:         checkOnlyNode,
	SyntaxOnly:        syntaxOnlyShell,
	NoAssign:          printfNoAssign,

	FileAndStringTests:        fileAndStringTests,
	FileAndStringTestsBracket: fileAndStringTestsBracket,
}

func Lookup(name string) (Func, bool) {
	fn, ok := registry[name]
	return fn, ok
}

func Registered(name string) bool {
	_, ok := registry[name]
	return ok
}

func allLiteral(args []shell.Word) bool {
	for _, a := range args {
		if !a.Literal {
			return false
		}
	}
	return true
}

func texts(args []shell.Word) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = a.Text
	}
	return out
}
