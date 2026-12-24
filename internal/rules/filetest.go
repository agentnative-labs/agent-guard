package rules

import (
	"regexp"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	testNegation = "!"
	bracketClose = "]"

	reasonTestForms     = "only file tests (test -f FILE), string tests (test -n TEXT, test A = B) and comparisons of literal integers are allowed, with literal arguments; -v, -t, -o, -a and expansions are not available in this role"
	reasonTestGlob      = "an unquoted glob could expand to an operator or to several arguments; quote the argument"
	reasonBracketClosed = "`[` must end with a separate `]` argument"
)

// Unary operators that only inspect a file or a string; -v, -R, -o and -t are left out because they evaluate or query shell state.
var unaryTestOps = map[string]bool{
	"-e": true, "-f": true, "-d": true, "-r": true, "-w": true, "-x": true, "-s": true, "-L": true, "-h": true,
	"-p": true, "-S": true, "-b": true, "-c": true, "-g": true, "-u": true, "-k": true, "-O": true, "-G": true,
	"-N": true, "-n": true, "-z": true,
}

var binaryTestOps = map[string]bool{"=": true, "==": true, "!=": true, "-nt": true, "-ot": true, "-ef": true}

// Bash and zsh evaluate the operands of these as arithmetic, so only literal integers are accepted.
var integerTestOps = map[string]bool{"-eq": true, "-ne": true, "-lt": true, "-le": true, "-gt": true, "-ge": true}

var literalInteger = regexp.MustCompile(`^-?[0-9]+$`)

const (
	noOperands = iota
	stringTestOperands
	unaryTestOperands
	binaryTestOperands
)

func fileAndStringTests(args []shell.Word, _ Context) (bool, string) {
	for _, a := range args {
		if !a.Literal {
			return false, reasonNonLiteral
		}
		if a.UnquotedGlob {
			return false, reasonTestGlob
		}
	}
	argv := texts(args)
	if acceptedTest(argv) || (len(argv) > 0 && argv[0] == testNegation && acceptedTest(argv[1:])) {
		return true, ""
	}
	return false, reasonTestForms
}

// fileAndStringTestsBracket is the `[` form: the closing `]` is required and is not an operand.
func fileAndStringTestsBracket(args []shell.Word, ctx Context) (bool, string) {
	last := len(args) - 1
	if last < 0 || !args[last].Literal || args[last].Text != bracketClose {
		return false, reasonBracketClosed
	}
	return fileAndStringTests(args[:last], ctx)
}

func acceptedTest(argv []string) bool {
	switch len(argv) {
	case noOperands, stringTestOperands:
		return true
	case unaryTestOperands:
		return unaryTestOps[argv[0]]
	case binaryTestOperands:
		left, op, right := argv[0], argv[1], argv[2]
		return binaryTestOps[op] || (integerTestOps[op] && literalInteger.MatchString(left) && literalInteger.MatchString(right))
	default:
		return false
	}
}
