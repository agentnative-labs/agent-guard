package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

func runCheck(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdCheck, flag.ContinueOnError)
	fs.SetOutput(stderr)
	agent := fs.String("agent", "", "agent name; empty uses the default role")
	cwd := fs.String("cwd", "", "working directory (default: the process directory)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() == 0 {
		printf(stderr, "check: missing COMMAND after --\n\n%s", usage)
		return ExitError
	}
	command := strings.Join(fs.Args(), " ")

	dir := *cwd
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			printf(stderr, "check: %v\n", err)
			return ExitError
		}
		dir = wd
	}

	resolved, err := policy.Resolve(dir)
	if err != nil {
		printf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, resolved.Path, resolved.Created)

	d := engine.Decide(resolved.Policy, *agent, dir, command)
	printDecision(stdout, d, resolved)
	if d.Verdict == engine.VerdictAllowed {
		return ExitOK
	}
	return ExitFailed
}

func printDecision(w io.Writer, d engine.Decision, r policy.Resolved) {
	printf(w, "%s (agent %s, role %s)\n", d.Verdict, d.AgentName(), d.Role)
	printf(w, "project: %s\n", r.Project.Key)
	printf(w, "repo file: %s\n", describeRepoFile(r.Repo))
	for _, x := range d.Explanations {
		printf(w, "%s\n", x.Line(d.Role))
	}
}

func describeRepoFile(r policy.RepoFile) string {
	switch r.Status {
	case policy.RepoTrusted:
		return fmt.Sprintf("%s, %s", r.Status, r.Path)
	case policy.RepoUntrusted:
		return fmt.Sprintf("%s, %s is ignored; run agent-guard trust to apply it", r.Status, r.Path)
	case policy.RepoUnusable:
		return fmt.Sprintf("%s, %s %s, so it is ignored", r.Status, r.Path, r.Reason)
	default:
		return r.Status.String()
	}
}
