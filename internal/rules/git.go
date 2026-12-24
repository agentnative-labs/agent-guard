package rules

import (
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	gitNoPager     = "--no-pager"
	gitDirOption   = "-C"
	gitBranch      = "branch"
	gitReflog      = "reflog"
	gitReflogShow  = "show"
	gitRemote      = "remote"
	gitStash       = "stash"
	gitOutputFlag  = "--output"
	minGitDirWords = 1
)

var (
	gitSubcommands = map[string]bool{
		"status": true, "diff": true, "log": true, "show": true, "rev-parse": true, "ls-files": true,
		"blame": true, "merge-base": true, gitReflog: true, gitRemote: true, gitBranch: true,
		gitStash: true,
	}
	gitRemoteNoArgFlags    = map[string]bool{"-v": true, "--verbose": true}
	gitRemoteSubcommands   = map[string]bool{"show": true, "get-url": true}
	gitStashSubcommands    = map[string]bool{"list": true, "show": true}
	gitBranchValueOptions  = []string{"--sort", "--format", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
	gitBranchListFlags     = []string{"--list", "-l", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
	gitBranchDeniedFlags   = []string{"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy", "--set-upstream-to", "-u", "-f", "--force", "-t", "--track", "--no-track", "--unset-upstream", "--edit-description"}
	gitOutputDeniedFlags   = []string{gitOutputFlag}
	noShortValueOptionList = ""
)

// skipGitGlobalOptions drops options that cannot run commands; `-c` is deliberately not skipped.
func skipGitGlobalOptions(words []string) []string {
	rest := words
	for len(rest) > 0 {
		switch {
		case rest[0] == gitNoPager:
			rest = rest[1:]
		case rest[0] == gitDirOption && len(rest) > minGitDirWords:
			rest = rest[2:]
		default:
			return rest
		}
	}
	return rest
}

func gitBranchAllowed(args []string) bool {
	rest := dropOptionValues(args, noShortValueOptionList, gitBranchValueOptions)
	if hasDeniedFlag(rest, gitBranchDeniedFlags) {
		return false
	}
	return len(positionals(rest)) == 0 || hasDeniedFlag(rest, gitBranchListFlags)
}

func gitReflogAllowed(args []string) bool {
	return len(args) == 0 || args[0] == gitReflogShow || len(positionals(args)) == 0
}

func gitRemoteAllowed(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if gitRemoteNoArgFlags[args[0]] {
		return len(args) == 1
	}
	return gitRemoteSubcommands[args[0]]
}

// gitStashAllowed requires a read subcommand first; bare `git stash` means `git stash push`.
func gitStashAllowed(args []string) bool {
	return len(args) > 0 && gitStashSubcommands[args[0]]
}

func gitReadOnly(args []shell.Word, _ Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	rest := skipGitGlobalOptions(texts(args))
	if len(rest) == 0 || !gitSubcommands[rest[0]] {
		return false, "only these git forms are allowed: status, diff, log, show, rev-parse, ls-files, blame, merge-base, reflog, remote, branch and stash (read forms), optionally after --no-pager and -C DIR"
	}
	sub, subArgs := rest[0], rest[1:]
	if hasDeniedFlag(subArgs, gitOutputDeniedFlags) {
		return false, "git --output writes a file"
	}
	switch sub {
	case gitBranch:
		if !gitBranchAllowed(subArgs) {
			return false, "git branch is only allowed for listing (no arguments, or --list/--contains/--merged style flags); it can create, move or delete branches otherwise"
		}
	case gitReflog:
		if !gitReflogAllowed(subArgs) {
			return false, "git reflog is only allowed for reading (`git reflog`, `git reflog show`); expire, delete and drop change history"
		}
	case gitRemote:
		if !gitRemoteAllowed(subArgs) {
			return false, "git remote is only allowed as `-v`, `show NAME` or `get-url NAME`; other forms change remotes"
		}
	case gitStash:
		if !gitStashAllowed(subArgs) {
			return false, "git stash is only allowed as `git stash list` or `git stash show`; other forms change the stash or the working tree"
		}
	}
	return true, ""
}

// uniqStdinOnly accepts only stdin usage: any positional (including a bare `-`) names an input or output file.
func uniqStdinOnly(args []shell.Word, _ Context) (bool, string) {
	if !allLiteral(args) {
		return false, reasonNonLiteral
	}
	rest := dropOptionValues(texts(args), "fsw", []string{"--skip-fields", "--skip-chars", "--check-chars"})
	beforeEnd, afterEnd := rest, []string(nil)
	for i, a := range rest {
		if a == endOfOptions {
			beforeEnd, afterEnd = rest[:i], rest[i+1:]
			break
		}
	}
	count := len(afterEnd)
	for _, a := range beforeEnd {
		if a == stdinArg || !strings.HasPrefix(a, optionPrefix) {
			count++
		}
	}
	if count > 0 {
		return false, "uniq may only read stdin; a file operand names an input or output file"
	}
	return true, ""
}
