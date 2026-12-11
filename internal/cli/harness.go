package cli

import (
	"flag"
	"fmt"
	"io"
	"slices"

	"github.com/semiherdogan/agent-guard/internal/harness"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

const (
	flagHarness = "harness"
	flagYes     = "yes"
	flagPrint   = "print"
	flagAgent   = "agent"

	applyPrompt = "Apply these changes? [y/N] "

	removeLabelUninstallFmt = "remove %s"
	removeLabelInstallFmt   = "remove misplaced or duplicate %s"
	noAgentLabel            = "none (the default role applies)"
)

// newHarnessEnv is a variable so tests can replace the host.
var newHarnessEnv = harness.DefaultEnv

type harnessFlags struct {
	names []string
	yes   bool
	print bool
	agent string
}

// parseHarnessFlags reads the flags a harness command accepts; yes is only registered when asked for, print and agent together for install.
func parseHarnessFlags(name string, args []string, stderr io.Writer, withYes, withPrint bool) (harnessFlags, []harness.Harness, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	names := fs.String(flagHarness, "", "comma separated harness names (default: all detected)")
	var f harnessFlags
	if withYes {
		fs.BoolVar(&f.yes, flagYes, false, "apply without asking")
	}
	if withPrint {
		fs.BoolVar(&f.print, flagPrint, false, "print the snippet instead of writing it")
		fs.StringVar(&f.agent, flagAgent, "", "role identity for harnesses without agent identity (codex)")
	}
	if err := fs.Parse(args); err != nil {
		return f, nil, false
	}
	if fs.NArg() != 0 {
		printf(stderr, "%s: unexpected argument %q\n\n%s", name, fs.Arg(0), usage)
		return f, nil, false
	}
	f.names = harness.ParseNames(*names)
	selected, err := harness.Select(f.names)
	if err != nil {
		printf(stderr, "%s: %v\n", name, err)
		return f, nil, false
	}
	return f, selected, true
}

// withAgent bakes the --agent value into the harnesses that need it and notes the ones that ignore it.
func withAgent(selected []harness.Harness, agent string, stderr io.Writer) ([]harness.Harness, bool) {
	if agent == "" {
		return selected, true
	}
	if err := harness.ValidateAgentName(agent); err != nil {
		printf(stderr, "%s: %v\n", cmdInstall, err)
		return nil, false
	}
	out := make([]harness.Harness, len(selected))
	for i, h := range selected {
		if h.WithAgent == nil {
			printf(stderr, "%s: %s: --%s ignored, %s has its own agent identity\n", cmdInstall, h.Name, flagAgent, h.Name)
			out[i] = h
			continue
		}
		out[i] = h.WithAgent(agent)
	}
	return out, true
}

// detected keeps the selected harnesses that are present and says so for the others.
func detected(selected []harness.Harness, env harness.Env, stdout io.Writer) []harness.Harness {
	var found []harness.Harness
	for _, h := range selected {
		if h.Detect(env).Found {
			found = append(found, h)
		} else {
			printf(stdout, "%s: not found, skipped\n", h.Name)
		}
	}
	return found
}

func runDetect(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	_, selected, ok := parseHarnessFlags(cmdDetect, args, stderr, false, false)
	if !ok {
		return ExitError
	}
	env := newHarnessEnv()
	for _, h := range selected {
		det := h.Detect(env)
		state := "not found"
		if det.Found {
			state = "found"
		}
		printf(stdout, "%s: %s (%s), settings %s\n", h.Name, state, det.Signal, det.SettingsPath)
	}
	return ExitOK
}

func runInstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f, selected, ok := parseHarnessFlags(cmdInstall, args, stderr, true, true)
	if !ok {
		return ExitError
	}
	if selected, ok = withAgent(selected, f.agent, stderr); !ok {
		return ExitError
	}
	env := newHarnessEnv()
	if f.print {
		for _, h := range selected {
			snippet, err := h.Snippet(env)
			if err != nil {
				printf(stderr, "%s: %s: %v\n", cmdInstall, h.Name, err)
				return ExitError
			}
			printf(stdout, "%s", snippet)
		}
		return ExitOK
	}
	// Load first: a hook installed against an invalid policy would block every Bash call.
	loaded, err := policy.Load()
	if err != nil {
		printf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, loaded.Path, loaded.Created)
	return applyChanges(cmdInstall, selected, env, f, stdin, stdout, stderr, planInstall, "already installed")
}

func runUninstall(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	f, selected, ok := parseHarnessFlags(cmdUninstall, args, stderr, true, false)
	if !ok {
		return ExitError
	}
	return applyChanges(cmdUninstall, selected, newHarnessEnv(), f, stdin, stdout, stderr, planUninstall, "not installed")
}

type planner func(harness.Harness, harness.Env) (harness.Plan, error)

func planInstall(h harness.Harness, env harness.Env) (harness.Plan, error) {
	return h.PlanInstall(env)
}

func planUninstall(h harness.Harness, env harness.Env) (harness.Plan, error) {
	return h.PlanUninstall(env)
}

// applyChanges plans every detected harness, shows the plans, confirms once and writes.
func applyChanges(cmd string, selected []harness.Harness, env harness.Env, f harnessFlags, stdin io.Reader, stdout, stderr io.Writer, plan planner, noChange string) int {
	found := detected(selected, env, stdout)
	if len(found) == 0 {
		printf(stdout, "no supported harness detected, nothing to do\n")
		return ExitOK
	}
	var plans []harness.Plan
	failed := false
	for _, h := range found {
		p, err := plan(h, env)
		if err != nil {
			printf(stderr, "%s: %s: %v\n", cmd, h.Name, err)
			failed = true
			continue
		}
		plans = append(plans, p)
	}
	if failed {
		return ExitError
	}

	for _, p := range plans {
		describePlan(stdout, p, noChange)
	}
	changes := slices.DeleteFunc(slices.Clone(plans), func(p harness.Plan) bool { return p.Change == harness.ChangeNone })
	if len(changes) == 0 {
		printf(stdout, "nothing to change\n")
		return ExitOK
	}

	if !f.yes {
		if !stdinIsTerminal(stdin) {
			printf(stderr, "%s: stdin is not a terminal; pass --%s to apply, or use install --%s to print the snippet\n", cmd, flagYes, flagPrint)
			return ExitError
		}
		if code := askYes(cmd, stdin, stdout, stderr, applyPrompt, "not applied"); code != ExitOK {
			return code
		}
	}

	for _, p := range changes {
		backup, err := p.Apply(env.Now())
		if err != nil {
			printf(stderr, "%s: %s: %v\n", cmd, p.Harness, err)
			return ExitError
		}
		switch {
		case p.DeletesFile:
			printf(stdout, "removed %s\n", p.Path)
		case p.SkipsBackup:
			printf(stdout, "wrote %s\n", p.Path)
		case backup == "":
			printf(stdout, "wrote %s\nbackup: none (new file)\n", p.Path)
		default:
			printf(stdout, "wrote %s\nbackup: %s\n", p.Path, backup)
		}
		if p.Note != "" {
			printf(stdout, "%s: note: %s\n", p.Harness, p.Note)
		}
	}
	return ExitOK
}

func describePlan(w io.Writer, p harness.Plan, noChange string) {
	if p.Target != p.Path {
		printf(w, "%s: %s (symbolic link to %s)\n", p.Harness, p.Path, p.Target)
	} else {
		printf(w, "%s: %s\n", p.Harness, p.Path)
	}
	if p.UsesAgent {
		agent := p.Agent
		if agent == "" {
			agent = noAgentLabel
		}
		printf(w, "  agent: %s\n", agent)
	}
	switch p.Change {
	case harness.ChangeNone:
		printf(w, "  %s\n", noChange)
		return
	case harness.ChangeAdd:
		printf(w, "  add %s: %s\n", p.Item, p.New)
	case harness.ChangeUpdate:
		switch {
		case p.Old != p.New:
			printf(w, "  update %s:\n    old: %s\n    new: %s\n", p.Item, p.Old, p.New)
		case len(p.Removed) == 0:
			printf(w, "  update %s: %s\n", p.Item, p.New)
		}
	case harness.ChangeRemove:
	}
	removeLabel := fmt.Sprintf(removeLabelUninstallFmt, p.Item)
	if p.Change != harness.ChangeRemove {
		removeLabel = fmt.Sprintf(removeLabelInstallFmt, p.Item)
	}
	for _, r := range p.Removed {
		printf(w, "  %s: %s\n", removeLabel, r)
	}
	if p.Created {
		printf(w, "  the file does not exist and will be created\n")
	}
}

func runDoctor(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	_, selected, ok := parseHarnessFlags(cmdDoctor, args, stderr, false, false)
	if !ok {
		return ExitError
	}
	env := newHarnessEnv()
	found := detected(selected, env, stdout)
	if len(found) == 0 {
		printf(stdout, "no supported harness detected\n")
		return ExitOK
	}
	counts := map[harness.Status]int{}
	for _, h := range found {
		for _, c := range h.Diagnose(env) {
			counts[c.Status]++
			printf(stdout, "%-4s %s: %s: %s\n", c.Status, h.Name, c.Name, c.Detail)
		}
	}
	printf(stdout, "%d ok, %d warn, %d fail\n", counts[harness.StatusOK], counts[harness.StatusWarn], counts[harness.StatusFail])
	if counts[harness.StatusFail] > 0 {
		return ExitFailed
	}
	return ExitOK
}
