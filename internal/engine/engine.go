package engine

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/rules"
	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	gitCommand   = "git"
	xargsCommand = "xargs"
)

// Decide returns the decision for command. cwd is the base of relative paths for protected paths; empty means none.
func Decide(p *policy.Policy, agent, cwd, command string) Decision {
	roleName := p.RoleFor(agent)
	d := Decision{Agent: agent, Role: roleName, Cwd: cwd, Verdict: VerdictAllowed}
	role := p.Roles[roleName]
	if role == nil {
		d.deny(Explanation{Subject: SubjectCommand, Source: command, Reason: fmt.Sprintf("role %q is not defined", roleName)})
		return d
	}
	ev := &evaluator{policy: p, role: role}

	analysis, err := shell.Analyze(command)
	if err != nil {
		// Without a parse, only the text test and the path test on raw pieces can run; they keep a parse error from hiding a protected path.
		if !role.IgnoreProtectedPaths {
			for _, x := range unparsedDenials(p, cwd, command) {
				d.add(x)
			}
		}
		if role.Unrestricted() {
			d.add(Explanation{Subject: SubjectParse, Source: command, Verdict: VerdictAllowed, Layer: ev.wildcardLayer(), Matched: policy.Wildcard, Reason: "not analysed: " + err.Error()})
			return d
		}
		d.deny(Explanation{Subject: SubjectParse, Source: command, Reason: reasonParse(err)})
		return d
	}

	if !role.IgnoreProtectedPaths {
		for _, x := range protectedDenials(p, cwd, command, analysis) {
			d.add(x)
		}
	}
	for _, cmd := range analysis.Commands {
		d.add(ev.command(cmd))
	}
	if !role.Unrestricted() {
		for _, cmd := range analysis.ShellPrefixes {
			if name, ok := unsafeAssign(cmd.Assigns); ok {
				cause, advice := reasonEnvPrefix(name)
				d.deny(Explanation{Subject: SubjectCommand, Source: cmd.Source, Reason: cause, Advice: advice})
			}
		}
		for _, a := range analysis.Assignments {
			check := unsafeAssign
			if a.Kind == shell.AssignLoop {
				check = unsafeLoopVariable
			}
			if name, ok := check(a.Names); ok {
				cause, advice := reasonAssignment(a.Kind, name)
				d.deny(Explanation{Subject: SubjectCommand, Source: a.Source, Reason: cause, Advice: advice})
			}
		}
		for _, f := range analysis.Findings {
			cause, advice := reasonFinding(f.Kind)
			d.deny(Explanation{Subject: Subject(f.Kind), Source: f.Source, Reason: cause, Advice: advice})
		}
	}
	return d
}

func (d *Decision) add(x Explanation) {
	if x.Verdict == VerdictDenied {
		d.Verdict = VerdictDenied
	}
	d.Explanations = append(d.Explanations, x)
}

func (d *Decision) deny(x Explanation) {
	x.Verdict = VerdictDenied
	d.add(x)
}

type evaluator struct {
	policy *policy.Policy
	role   *policy.ResolvedRole
}

func (ev *evaluator) wildcardLayer() policy.Layer {
	var layer policy.Layer
	for _, e := range ev.role.Allow {
		if e.IsWildcard() && e.Layer > layer {
			layer = e.Layer
		}
	}
	return layer
}

func (ev *evaluator) command(cmd shell.Command) Explanation {
	return ev.decide(cmd, false)
}

// decide with unseenOperands decides a command that will receive further operands the engine cannot see (from xargs).
func (ev *evaluator) decide(cmd shell.Command, unseenOperands bool) Explanation {
	denied := func(cause, advice string) Explanation {
		return Explanation{Subject: SubjectCommand, Source: cmd.Source, Verdict: VerdictDenied, Reason: cause, Advice: advice}
	}

	if entry, ok := ev.denyAlways(cmd.Words); ok {
		return denied(reasonDenyAlways(entry))
	}
	if !ev.role.Unrestricted() && !cmd.Name().Literal {
		return denied(reasonDynamicName(cmd.Name().Text))
	}
	if name, ok := unsafeAssign(cmd.Assigns); ok && !ev.role.Unrestricted() {
		return denied(reasonEnvPrefix(name))
	}

	argv := cmd.Texts()
	if winner, isDeny, found := ev.match(argv); found {
		if isDeny {
			return denied(reasonDenyEntry(winner))
		}
		if unseenOperands {
			if entry, ok := ev.extendingDeny(argv, candidate{entry: winner}); ok {
				return denied(reasonDenyExtension(entry))
			}
		}
		return Explanation{Subject: SubjectCommand, Source: cmd.Source, Verdict: VerdictAllowed, Layer: winner.Layer, Matched: winner.Text}
	}

	name := cmd.Name().Text
	if ref, ok := ev.role.Rules[name]; ok {
		fn, registered := rules.Lookup(ref.Name)
		if !registered {
			return denied(reasonUnknownRule(ref.Name), "")
		}
		// A rule checks only the words it sees; the operands xargs appends would bypass it.
		if unseenOperands {
			return denied(reasonRuleUnseenOperands(name))
		}
		// The rule gets only the inner cause; the inner advice stays here so the hook can print it once.
		var innerAdvice []string
		ctx := rules.Context{DecideInner: func(argv []shell.Word) (bool, string) {
			allowed, cause, advice := ev.decideInner(argv)
			innerAdvice = advice
			return allowed, cause
		}}
		if allowed, reason := fn(cmd.Words[1:], ctx); !allowed {
			x := denied(reasonRule(name, reason))
			x.InnerAdvice = innerAdvice
			return x
		}
		return Explanation{Subject: SubjectCommand, Source: cmd.Source, Verdict: VerdictAllowed, Layer: ref.Layer, Matched: name + ": " + ref.Name}
	}
	return denied(reasonNotAllowed(name))
}

// decideInner returns the cause and the advice of the inner command's denial, outermost advice last.
func (ev *evaluator) decideInner(argv []shell.Word) (bool, string, []string) {
	texts := make([]string, len(argv))
	for i, w := range argv {
		texts[i] = w.Text
	}
	x := ev.decide(shell.Command{Words: argv, Source: strings.Join(texts, " ")}, true)
	return x.Verdict == VerdictAllowed, x.Reason, x.AdviceLines()
}

// extendingDeny returns a deny_always entry, or a deny entry outranking the winning allow, that appended operands could make match.
func (ev *evaluator) extendingDeny(argv []string, allow candidate) (policy.Entry, bool) {
	normalized := normalizeGit(argv)
	for _, e := range ev.policy.DenyAlways {
		if e.Extends(argv) || e.Extends(normalized) {
			return e, true
		}
	}
	for _, e := range ev.role.Deny {
		if (e.Extends(argv) || e.Extends(normalized)) && (candidate{entry: e, deny: true}).outranks(allow) {
			return e, true
		}
	}
	return policy.Entry{}, false
}

// candidate is an allow or deny entry that matched a command.
type candidate struct {
	entry policy.Entry
	deny  bool
}

// outranks orders candidates: higher layer, then deny over allow, then the more specific entry.
func (c candidate) outranks(o candidate) bool {
	if c.entry.Layer != o.entry.Layer {
		return c.entry.Layer > o.entry.Layer
	}
	if c.deny != o.deny {
		return c.deny
	}
	return specificity(c.entry) > specificity(o.entry)
}

func specificity(e policy.Entry) int {
	if e.IsWildcard() {
		return 0
	}
	return len(e.Tokens)
}

func (ev *evaluator) match(argv []string) (policy.Entry, bool, bool) {
	normalized := normalizeGit(argv)
	var best candidate
	found := false
	consider := func(c candidate) {
		if !found || c.outranks(best) {
			best, found = c, true
		}
	}
	for _, e := range ev.role.Allow {
		if e.Matches(argv) {
			consider(candidate{entry: e})
		}
	}
	for _, e := range ev.role.Deny {
		if e.Matches(argv) || e.Matches(normalized) {
			consider(candidate{entry: e, deny: true})
		}
	}
	return best.entry, best.deny, found
}

// denyAlways checks the floor that applies to every role, including the command run by xargs.
func (ev *evaluator) denyAlways(words []shell.Word) (policy.Entry, bool) {
	if len(words) == 0 {
		return policy.Entry{}, false
	}
	argv := make([]string, len(words))
	for i, w := range words {
		argv[i] = w.Text
	}
	normalized := normalizeGit(argv)
	for _, e := range ev.policy.DenyAlways {
		if e.Matches(argv) || e.Matches(normalized) {
			return e, true
		}
	}
	if argv[0] == xargsCommand {
		if inner, _ := rules.XargsInner(words[1:], false); len(inner) > 0 {
			return ev.denyAlways(inner)
		}
	}
	return policy.Entry{}, false
}

// Prefix variables that only affect locale, time zone and terminal output.
var safeEnvNames = []string{"LANG", "LANGUAGE", "TZ", "NO_COLOR", "TERM", "COLUMNS", "LINES"}

const safeEnvNamePrefix = "LC_"

// unsafeAssign returns the first assigned variable outside the safe set.
func unsafeAssign(names []string) (string, bool) {
	for _, name := range names {
		if !slices.Contains(safeEnvNames, name) && !strings.HasPrefix(name, safeEnvNamePrefix) {
			return name, true
		}
	}
	return "", false
}

// Lowercase names that zsh or common programs give meaning to, so a loop must not set them.
var reservedLoopNames = []string{
	"path", "cdpath", "fpath", "module_path", "histchars", "dirstack", "argv", "_",
	"options", "commands", "functions", "dis_functions", "aliases", "dis_aliases", "galiases", "dis_galiases",
	"saliases", "dis_saliases", "nameddirs", "mapfile", "manpath", "mailpath",
	"http_proxy", "https_proxy", "ftp_proxy", "all_proxy",
}

var ordinaryLoopName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// unsafeLoopVariable is unsafeAssign for loop variables, which may also take an ordinary lowercase name.
func unsafeLoopVariable(names []string) (string, bool) {
	for _, name := range names {
		if _, unsafe := unsafeAssign([]string{name}); !unsafe {
			continue
		}
		if !ordinaryLoopName.MatchString(name) || slices.Contains(reservedLoopNames, name) {
			return name, true
		}
	}
	return "", false
}

// Git global options that take the next word as their value when written without `=`.
var gitSeparateValueOptions = map[string]bool{
	"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true,
	"--super-prefix": true, "--config-env": true, "--attr-source": true,
}

const gitOptionPrefix = "-"

// normalizeGit drops git global options before the subcommand so `git -C x push` matches `git push`.
func normalizeGit(argv []string) []string {
	if len(argv) == 0 || argv[0] != gitCommand {
		return argv
	}
	i := 1
	for i < len(argv) && strings.HasPrefix(argv[i], gitOptionPrefix) {
		if gitSeparateValueOptions[argv[i]] {
			i++
		}
		i++
	}
	if i >= len(argv) {
		return []string{gitCommand}
	}
	return append([]string{gitCommand}, argv[i:]...)
}
