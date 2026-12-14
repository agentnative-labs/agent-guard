package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/policy"
	"github.com/semiherdogan/agent-guard/internal/ui"
)

const (
	projectLabel  = "project:"
	repoFileLabel = "repo file:"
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
		errorf(stderr, "check: missing COMMAND after --\n\n%s", usage(stderr))
		return ExitError
	}
	command := strings.Join(fs.Args(), " ")

	dir := *cwd
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			errorf(stderr, "check: %v\n", err)
			return ExitError
		}
		dir = wd
	}

	// A dry run must not write, so a missing global policy is not created here.
	resolved, err := policy.ResolveExisting(dir)
	if err != nil {
		errorf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeGlobalMissing(stderr, resolved.Path, resolved.Missing)

	d := engine.Decide(resolved.Policy, *agent, dir, command)
	printDecision(newPrinter(stdout), d, resolved)
	if d.Verdict == engine.VerdictAllowed {
		return ExitOK
	}
	return ExitFailed
}

func printDecision(p *ui.Printer, d engine.Decision, r policy.Resolved) {
	p.Printf("%s\n", verdictStyled(p, d.Verdict, fmt.Sprintf("%s (agent %s, role %s)", d.Verdict, d.AgentName(), d.Role)))
	p.Printf("%s %s\n", p.Muted(projectLabel), escapeControl(r.Project.Key))
	p.Printf("%s %s\n", p.Muted(repoFileLabel), describeRepoFile(p, r.Repo))
	for _, x := range d.Explanations {
		p.Printf("%s\n", verdictStyled(p, x.Verdict, x.Line(d.Role)))
	}
}

func repoStatusStyle(p *ui.Printer, s policy.RepoStatus) ui.Style {
	switch s {
	case policy.RepoTrusted:
		return p.Success
	case policy.RepoUntrusted:
		return p.Warning
	case policy.RepoUnusable:
		return p.Failure
	default:
		return p.Muted
	}
}

func describeRepoFile(p *ui.Printer, r policy.RepoFile) string {
	path := escapeControl(r.Path)
	status := repoStatusStyle(p, r.Status)(r.Status.String())
	switch r.Status {
	case policy.RepoTrusted:
		return fmt.Sprintf("%s, %s", status, path)
	case policy.RepoUntrusted:
		return fmt.Sprintf("%s, %s is ignored; run agent-guard trust to apply it", status, path)
	case policy.RepoUnusable:
		return fmt.Sprintf("%s, %s %s, so it is ignored", status, path, escapeControl(r.Reason))
	default:
		return status
	}
}
