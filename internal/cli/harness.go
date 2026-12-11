package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/harness"
	"github.com/semiherdogan/agent-guard/internal/hook"
	"github.com/semiherdogan/agent-guard/internal/policy"
	"github.com/semiherdogan/agent-guard/internal/ui"
)

const (
	flagHarness = "harness"
	flagYes     = "yes"
	flagPrint   = "print"
	flagAgent   = "agent"

	applyPrompt = "Apply these changes? [y/N] "

	statusFound    = "found"
	statusNotFound = "not found"

	statusWidth = len(harness.StatusWarn)

	signAdd         = "+"
	signRemove      = "-"
	planIndent      = "  "
	blockIndent     = "    "
	jsonObjectStart = '{'

	removeLabelUninstallFmt = "remove %s"
	removeLabelInstallFmt   = "remove misplaced or duplicate %s"
	agentLabel              = "agent:"
	noAgentLabel            = "none (the default role applies)"
	notDetectedNoteFmt      = "note: %s was not detected on this machine; it is being set up at %s because it was named explicitly"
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
		errorf(stderr, "%s: unexpected argument %q\n\n%s", name, fs.Arg(0), usage(stderr))
		return f, nil, false
	}
	f.names = harness.ParseNames(*names)
	selected, err := harness.Select(f.names)
	if err != nil {
		errorf(stderr, "%s: %v\n", name, err)
		return f, nil, false
	}
	return f, selected, true
}

// withAgent bakes the --agent value into the harnesses that need it and notes the ones that ignore it.
func withAgent(selected []harness.Harness, agent string, stderr io.Writer) ([]harness.Harness, bool) {
	if agent == "" {
		return selected, true
	}
	if err := hook.ValidateAgentName(agent); err != nil {
		errorf(stderr, "%s: %v\n", cmdInstall, err)
		return nil, false
	}
	warn := newPrinter(stderr)
	out := make([]harness.Harness, len(selected))
	for i, h := range selected {
		if h.WithAgent == nil {
<<<<<<< HEAD
			errorf(stderr, "%s: %s: --%s ignored, %s has its own agent identity\n", cmdInstall, h.Name, flagAgent, h.Name)
||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
			printf(stderr, "%s: %s: --%s ignored, %s has its own agent identity\n", cmdInstall, h.Name, flagAgent, h.Name)
=======
			warn.Printf("%s\n", warn.Warning(fmt.Sprintf("%s: %s: --%s ignored, %s has its own agent identity", cmdInstall, h.Name, flagAgent, h.Name)))
>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
			out[i] = h
			continue
		}
		out[i] = h.WithAgent(agent)
	}
	return out, true
}

// detected keeps the selected harnesses that are present and says so for the others.
// A harness named explicitly is always kept; undetected reports which of those were not found.
func detected(selected []harness.Harness, explicit bool, env harness.Env, out *ui.Printer) (found []harness.Harness, undetected map[string]bool) {
	undetected = map[string]bool{}
	for _, h := range selected {
		switch {
		case h.Detect(env).Found:
			found = append(found, h)
		case explicit:
			found = append(found, h)
			undetected[h.Name] = true
		default:
			out.Printf("%s\n", out.Muted(fmt.Sprintf("%s: not found, skipped", h.Name)))
		}
	}
	return found, undetected
}

func runDetect(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	_, selected, ok := parseHarnessFlags(cmdDetect, args, stderr, false, false)
	if !ok {
		return ExitError
	}
	env := newHarnessEnv()
	out := newPrinter(stdout)
	table := out.Table("")
	for _, h := range selected {
		det := h.Detect(env)
		status := ui.Cell{Text: statusNotFound, Style: out.Muted}
		if det.Found {
			status = ui.Cell{Text: statusFound, Style: out.Success}
		}
		table.Row(ui.Cell{Text: h.Name, Style: out.Emph}, status, ui.Cell{Text: det.Signal}, ui.Cell{Text: escapeControl(det.SettingsPath)})
	}
	table.Flush()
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
				errorf(stderr, "%s: %s: %v\n", cmdInstall, h.Name, err)
				return ExitError
			}
			printf(stdout, "%s", snippet)
		}
		return ExitOK
	}
	// Load first: a hook installed against an invalid policy would block every Bash call.
	loaded, err := policy.Load()
	if err != nil {
		errorf(stderr, "policy error: %v\n", err)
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
	out := newPrinter(stdout)
	found, undetected := detected(selected, len(f.names) > 0, env, out)
	if len(found) == 0 {
		out.Printf("%s\n", out.Muted("no supported harness detected, nothing to do"))
		return ExitOK
	}
	var plans []harness.Plan
	failed := false
	for _, h := range found {
		p, err := plan(h, env)
		if err != nil {
			errorf(stderr, "%s: %s: %v\n", cmd, h.Name, err)
			failed = true
			continue
		}
		plans = append(plans, p)
	}
	if failed {
		return ExitError
	}

	for i, p := range plans {
		if i > 0 {
			out.Blank()
		}
		describePlan(out, p, noChange)
		if cmd == cmdInstall && undetected[p.Harness] {
			out.Printf("%s%s\n", planIndent, out.Warning(fmt.Sprintf(notDetectedNoteFmt, p.Harness, escapeControl(p.Path))))
		}
	}
	changes := slices.DeleteFunc(slices.Clone(plans), func(p harness.Plan) bool { return p.Change == harness.ChangeNone })
	if len(changes) == 0 {
		out.Blank()
		out.Printf("%s\n", out.Muted("nothing to change"))
		return ExitOK
	}

	if !f.yes {
		if !stdinIsTerminal(stdin) {
			errorf(stderr, "%s: stdin is not a terminal; pass --%s to apply, or use install --%s to print the snippet\n", cmd, flagYes, flagPrint)
			return ExitError
		}
		if code := askYes(cmd, stdin, out, stderr, applyPrompt, "not applied"); code != ExitOK {
			return code
		}
	}

	out.Blank()
	for _, p := range changes {
		backup, err := p.Apply(env.Now())
		if err != nil {
			errorf(stderr, "%s: %s: %v\n", cmd, p.Harness, err)
			return ExitError
		}
		switch {
		case p.DeletesFile:
			out.Printf("%s %s\n", out.Success("removed"), p.Path)
		case p.SkipsBackup:
			out.Printf("%s %s\n", out.Success("wrote"), p.Path)
		case backup == "":
			out.Printf("%s %s\n%s\n", out.Success("wrote"), p.Path, out.Muted("backup: none (new file)"))
		default:
			out.Printf("%s %s\n%s\n", out.Success("wrote"), p.Path, out.Muted("backup: "+backup))
		}
		if p.Note != "" {
			out.Printf("%s\n", out.Warning(fmt.Sprintf("%s: note: %s", p.Harness, p.Note)))
		}
	}
	return ExitOK
}

func describePlan(out *ui.Printer, p harness.Plan, noChange string) {
	head := out.Heading(p.Harness) + planIndent + escapeControl(p.Path)
	if p.Target != p.Path {
		head += out.Muted(fmt.Sprintf(" (symbolic link to %s)", escapeControl(p.Target)))
	}
	out.Printf("%s\n", head)
	if p.UsesAgent {
		agent := p.Agent
		if agent == "" {
			agent = noAgentLabel
		}
		out.Printf("%s%s %s\n", planIndent, out.Muted(agentLabel), escapeControl(agent))
	}
	switch p.Change {
	case harness.ChangeNone:
		out.Printf("%s%s\n", planIndent, out.Muted(noChange))
		return
	case harness.ChangeAdd:
		printEntry(out, "add "+p.Item, signAdd, p.New)
	case harness.ChangeUpdate:
		switch {
		case p.Old != p.New:
			out.Printf("%supdate %s:\n", planIndent, p.Item)
			printBlock(out, signRemove, p.Old)
			printBlock(out, signAdd, p.New)
		case len(p.Removed) == 0:
			printEntry(out, "update "+p.Item, signAdd, p.New)
		}
	case harness.ChangeRemove:
	}
	removeLabel := fmt.Sprintf(removeLabelUninstallFmt, p.Item)
	if p.Change != harness.ChangeRemove {
		removeLabel = fmt.Sprintf(removeLabelInstallFmt, p.Item)
	}
	for _, r := range p.Removed {
		printEntry(out, removeLabel, signRemove, r)
	}
	if p.Created {
		out.Printf("%s%s\n", planIndent, out.Muted("the file does not exist and will be created"))
	}
}

func signStyle(out *ui.Printer, sign string) ui.Style {
	if sign == signRemove {
		return out.Failure
	}
	return out.Success
}

// isJSONObject tells a settings entry from a plain description such as a file path.
func isJSONObject(raw string) bool {
	return strings.HasPrefix(raw, string(jsonObjectStart)) && json.Valid([]byte(raw))
}

// printEntry shows a JSON entry as a labelled block and anything else as one signed line.
func printEntry(out *ui.Printer, label, sign, raw string) {
	if !isJSONObject(raw) {
		out.Printf("%s%s\n", planIndent, signStyle(out, sign)(sign+" "+label+": "+escapeControl(raw)))
		return
	}
	out.Printf("%s%s:\n", planIndent, label)
	printBlock(out, sign, raw)
}

// printBlock writes raw one signed line at a time, as indented JSON when it is JSON.
func printBlock(out *ui.Printer, sign, raw string) {
	text := raw
	if isJSONObject(raw) {
		var b bytes.Buffer
		if err := json.Indent(&b, []byte(raw), "", jsonIndent); err == nil {
			text = b.String()
		}
	}
	style := signStyle(out, sign)
	for line := range strings.Lines(text) {
		out.Printf("%s%s\n", blockIndent, style(sign+" "+escapeControl(strings.TrimRight(line, "\r\n"))))
	}
}

func statusStyle(out *ui.Printer, s harness.Status) ui.Style {
	switch s {
	case harness.StatusFail:
		return out.Failure
	case harness.StatusWarn:
		return out.Warning
	default:
		return out.Success
	}
}

func runDoctor(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	f, selected, ok := parseHarnessFlags(cmdDoctor, args, stderr, false, false)
	if !ok {
		return ExitError
	}
	env := newHarnessEnv()
	out := newPrinter(stdout)
	found, _ := detected(selected, len(f.names) > 0, env, out)
	if len(found) == 0 {
		out.Printf("%s\n", out.Muted("no supported harness detected"))
		return ExitOK
	}
	counts := map[harness.Status]int{}
	for i, h := range found {
		if i > 0 {
			out.Blank()
		}
		out.Printf("%s\n", out.Heading(h.Name))
		table := out.Table(planIndent)
		for _, c := range h.Diagnose(env) {
			counts[c.Status]++
			table.Row(ui.Cell{Text: fmt.Sprintf("%-*s", statusWidth, c.Status), Style: statusStyle(out, c.Status)}, ui.Cell{Text: escapeControl(c.Name)}, ui.Cell{Text: escapeControl(c.Detail)})
		}
		table.Flush()
	}
	summary := fmt.Sprintf("%d ok, %d warn, %d fail", counts[harness.StatusOK], counts[harness.StatusWarn], counts[harness.StatusFail])
	worst := harness.StatusOK
	switch {
	case counts[harness.StatusFail] > 0:
		worst = harness.StatusFail
	case counts[harness.StatusWarn] > 0:
		worst = harness.StatusWarn
	}
	out.Blank()
	out.Printf("%s\n", statusStyle(out, worst)(summary))
	if counts[harness.StatusFail] > 0 {
		return ExitFailed
	}
	return ExitOK
}
