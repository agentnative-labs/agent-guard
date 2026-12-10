package cli

import (
	"flag"
	"io"
	"os"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

const noAgentLabel = "none"

func runCheck(args []string, stdout, stderr io.Writer) int {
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

	p, err := policy.Load()
	if err != nil {
		printf(stderr, "policy error: %v\n", err)
		return ExitError
	}

	d := engine.Decide(p, *agent, dir, command)
	printDecision(stdout, d)
	if d.Verdict == engine.VerdictAllowed {
		return ExitOK
	}
	return ExitFailed
}

func printDecision(w io.Writer, d engine.Decision) {
	agent := d.Agent
	if agent == "" {
		agent = noAgentLabel
	}
	printf(w, "%s (agent %s, role %s)\n", d.Verdict, agent, d.Role)
	for _, x := range d.Explanations {
		printf(w, "%s\n", x.Line(d.Role))
	}
}
