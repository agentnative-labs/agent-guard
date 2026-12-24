package engine

import (
	"fmt"

	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	guidance      = "For reads, use an allowlisted read command; for file changes, delegate to a writer agent."
	guidanceFloor = "This is blocked for every role; do not retry it, ask the user to run it."
	// Wording targets the model: a protected path must not be reached by a different command either.
	guidanceProtected = "Do not retry it and do not look for another way to read this path; ask the user."
	hintSingleQuot    = "put literal backticks and `$` inside single quotes"
)

// Reasons with generic advice return the cause and the advice separately.
func reasonNotAllowed(name string) (string, string) {
	return fmt.Sprintf("%q is not in this role's allowlist", name), guidance
}

func reasonDenyEntry(e policy.Entry) (string, string) {
	return fmt.Sprintf("matches the deny entry %q (%s)", e.Text, e.Layer), guidance
}

func reasonDenyAlways(e policy.Entry) (string, string) {
	return fmt.Sprintf("matches the deny_always entry %q (%s)", e.Text, e.Layer), guidanceFloor
}

// The xargs rule prefixes the next two reasons with "the command run by xargs is denied: ".
func reasonDenyExtension(e policy.Entry) (string, string) {
	return fmt.Sprintf("operands added from stdin could turn it into the denied form %q (%s)", e.Text, e.Layer), guidance
}

func reasonRuleUnseenOperands(name string) (string, string) {
	return fmt.Sprintf("%q is only allowed in the forms its rule checks, and operands added from stdin cannot be checked", name), guidance
}

func reasonProtectedPath(p policy.ProtectedPath) (string, string) {
	return fmt.Sprintf("the command touches a protected path (%s protected_paths %s)", p.Layer, p.Text), guidanceProtected
}

func reasonTooManyDirChanges() string {
	return fmt.Sprintf("the command changes directory too often (more than %d possible working directories) to analyse relative paths for protected paths; split it into smaller commands", maxBases)
}

func reasonTooComplexWord() string {
	return "the word is too complex to analyse for protected paths (too many brace expansion results, expansion variants, path candidates, parts or characters); write it literally"
}

func reasonNestedTooDeep() string {
	return "the command nests shells (`bash -c`) too deeply to analyse for protected paths; flatten the command"
}

func reasonRule(command, reason string) (string, string) {
	return fmt.Sprintf("%s was blocked: %s", command, reason), guidance
}

func reasonUnknownRule(name string) string {
	return fmt.Sprintf("the role refers to rule %q, which is not registered", name)
}

func reasonDynamicName(text string) (string, string) {
	return fmt.Sprintf("the command name %q is built by a shell expansion and cannot be checked; write the command name literally", text), guidance
}

func reasonEnvPrefix(name string) (string, string) {
	return fmt.Sprintf("the environment prefix sets %s; environment prefixes can change what a command executes, so drop the prefix", name), guidance
}

func reasonAssignment(kind shell.AssignmentKind, name string) (string, string) {
	variable := "a shell variable"
	if name != "" {
		variable = fmt.Sprintf("the shell variable %q", name)
	}
	switch kind {
	case shell.AssignLoop:
		const loopAdvice = "; a loop variable must be an ordinary lowercase name such as f or file, because uppercase names and names the shell gives meaning to can change how later commands run"
		if name == "" {
			return fmt.Sprintf("the loop sets %s whose name cannot be checked%s", variable, loopAdvice), guidance
		}
		return fmt.Sprintf("the loop sets %s%s", variable, loopAdvice), guidance
	case shell.AssignNamedFd:
		return fmt.Sprintf("the redirect takes its file descriptor from, or stores it in, %s; use a numeric file descriptor such as 3 instead", variable), guidance
	case shell.AssignCoproc:
		return fmt.Sprintf("coproc sets %s; run the command directly instead", variable), guidance
	case shell.AssignParamExp:
		return fmt.Sprintf("the expansion assigns a default to %s; use ${NAME:-value} or ${NAME-value} to get a default without assigning", variable), guidance
	case shell.AssignStandalone:
		return fmt.Sprintf("the assignment sets %s, which later commands in the same line would see; write the value literally where it is used", variable), guidance
	default:
		return fmt.Sprintf("the command sets %s, which later commands in the same line would see; write values literally instead of using a shell variable", variable), guidance
	}
}

func reasonParse(err error) string {
	return fmt.Sprintf("the command could not be parsed (%s), so it cannot be checked; fix the shell syntax and quote literal backticks and `$` with single quotes", err)
}

func reasonFinding(kind shell.FindingKind) (string, string) {
	switch kind {
	case shell.KindSubstitution:
		return "command or process substitution (a backtick, `$(`, `<(` or `>(` outside single quotes) runs a command; " + hintSingleQuot, guidance
	case shell.KindRedirect:
		return "output redirection to a file (only >/dev/null, >&N and input redirection are allowed)", guidance
	case shell.KindFunction:
		return "a function definition runs arbitrary commands later and cannot be checked; call allowlisted commands directly", guidance
	case shell.KindPayloadDepth:
		return "shell payloads (`bash -c`) are nested too deeply to check; flatten the command", guidance
	case shell.KindPayloadParse:
		return "a shell payload (`bash -c`) could not be parsed, so it cannot be checked; fix its shell syntax", guidance
	case shell.KindExtGlob:
		return "an extended glob such as `*(...)` or `@(...)` can hide a command substitution and cannot be checked; quote the pattern or use a plain glob", guidance
	case shell.KindArithmetic:
		return "arithmetic and test constructs (`(( ))`, `$(( ))`, `let`, `[[ ]]`) can run commands through array subscripts in variable values; for file and string checks use `test` or `[ ]` with literal arguments, and write computed values literally", guidance
	case shell.KindExpansion:
		return "this form of parameter expansion can evaluate arithmetic, assign a variable or run code in some shells; only $NAME, ${NAME}, ${#NAME}, defaults (${NAME:-value}, ${NAME:+value}), prefix or suffix removal (${NAME#pattern}, ${NAME%pattern}) and replacement (${NAME/a/b}) are available in this role; write the value literally instead", guidance
	case shell.KindArrayAssign:
		return "an array or subscripted assignment evaluates its subscript as arithmetic; write the value literally where it is used", guidance
	default:
		return "this construct cannot be analysed", guidance
	}
}
