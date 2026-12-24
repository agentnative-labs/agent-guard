// Package export turns a resolved policy into native permission rules for harnesses that cannot tell the guard which agent is calling.
package export

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/rules"
)

const (
	HarnessOpenCode = "opencode"

	ActionShell  = "shell"
	EffectAllow  = "allow"
	EffectDeny   = "deny"
	matchAnyText = "*"
	trailingAny  = " *"
)

// Rule is one OpenCode permission rule; the last matching rule wins.
type Rule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"`
}

type AgentRules struct {
	Permissions []Rule `json:"permissions"`
}

// OpenCodeConfig is the document printed by `export opencode`.
type OpenCodeConfig struct {
	Permissions []Rule                `json:"permissions"`
	Agents      map[string]AgentRules `json:"agents"`
}

const (
	gitCommand = "git"
	rgCommand  = "rg"

	// Option abbreviations the engine rejects: the shortest prefix of --output and --pre it still matches.
	gitOutputAbbrev = "--ou"
	rgPreAbbrev     = "--pr"

	// Characters that make a word's raw text differ from the text the engine analyses (expansion, quote splicing, escapes).
	rawFormChars = `$"'\{`

	globChars = "*?"

	skipReason = "cannot be expressed as an OpenCode pattern"

	pathSep       = "/"
	homeVarShort  = "$HOME"
	homeVarBraced = "${HOME}"
)

// Characters of constructs the engine denies for restricted roles or splits into separate commands; a
// whole-string allow pattern would otherwise let the rest of the value through. `(` covers `$(`, `<(`,
// `>(`, subshells and extended globs.
const constructChars = ">`;&|\n("

// Subcommands the read-only git rule allows without looking at their arguments, apart from --output.
var gitPlainSubcommands = []string{"status", "diff", "log", "show", "rev-parse", "ls-files", "blame", "merge-base", "stash list", "stash show"}

// Whole-string forms of the subcommands with their own sub-rules; each is allowed by the engine and has no wildcard to widen it.
var gitExactForms = []string{
	"git branch", "git branch -a", "git branch -r", "git branch -v", "git branch -vv",
	"git remote", "git remote -v", "git remote --verbose",
	"git reflog", "git reflog show",
}

type ruleKey struct{ command, rule string }

// ruleExporters lists the only rule-governed commands patterns can express without allowing more than the engine does.
var ruleExporters = map[ruleKey]func() []Rule{
	{gitCommand, rules.ReadOnly}:      gitRules,
	{rgCommand, rules.NoPreprocessor}: rgRules,
}

func allow(resource string) Rule { return Rule{ActionShell, resource, EffectAllow} }
func deny(resource string) Rule  { return Rule{ActionShell, resource, EffectDeny} }

// OpenCode builds the permission rules for every agent of p, and the notes about what was skipped.
func OpenCode(p *policy.Policy) (OpenCodeConfig, []string) {
	cfg := OpenCodeConfig{Permissions: []Rule{}, Agents: map[string]AgentRules{}}
	var notes []string
	protected, homeForms := protectedPathRules(p)
	segments := protectedSegmentRules(p)
	if homeForms {
		notes = append(notes, "protected path rules include absolute forms that contain this machine's home directory; export again on another machine")
	}
	cfg.Permissions = append(cfg.Permissions, denyAlwaysRules(p)...)
	cfg.Permissions = append(cfg.Permissions, protected...)
	for _, agent := range slices.Sorted(maps.Keys(p.Agents)) {
		role := p.Roles[p.Agents[agent]]
		out, skipped := agentRules(p, role)
		if !role.IgnoreProtectedPaths {
			out = append(out, protected...)
			if !role.Unrestricted() {
				out = append(out, segments...)
			}
		}
		cfg.Agents[agent] = AgentRules{Permissions: out}
		if role.Unrestricted() {
			notes = append(notes, fmt.Sprintf("agent %s: role %s is unrestricted, exporting only the literal deny_always patterns as best effort; quoting, environment prefixes and wrapper commands can get around them, so OpenCode does not enforce the deny_always floor for this agent", agent, role.Name))
		}
		for _, s := range skipped {
			notes = append(notes, fmt.Sprintf("agent %s: skipped %s: %s", agent, s.what, s.reason))
		}
		notes = append(notes, fmt.Sprintf("agent %s: role %s, %d rules, skipped %s", agent, role.Name, len(out), skippedList(skipped)))
	}
	return cfg, notes
}

type skip struct{ what, reason string }

func skippedList(skipped []skip) string {
	if len(skipped) == 0 {
		return "none"
	}
	names := make([]string, len(skipped))
	for i, s := range skipped {
		names[i] = s.what
	}
	return strings.Join(names, ", ")
}

func agentRules(p *policy.Policy, role *policy.ResolvedRole) ([]Rule, []skip) {
	out := []Rule{}
	var skipped []skip
	if !role.Unrestricted() {
		out = append(out, deny(matchAnyText))
		for _, e := range role.Allow {
			switch {
			case strings.ContainsAny(strings.Join(e.Tokens, ""), globChars):
				skipped = append(skipped, skip{e.Text, "allow entry contains a pattern character"})
			case shadowed(e, role.Deny):
				skipped = append(skipped, skip{e.Text, "allow entry is overridden by a deny entry"})
			default:
				out = append(out, allow(entryPattern(e)))
			}
		}
		ruleRules, ruleSkips := ruleGoverned(role)
		out = append(out, ruleRules...)
		skipped = append(skipped, ruleSkips...)
		for _, e := range role.Deny {
			out = append(out, deny(entryPattern(e)))
			out = append(out, denyVariants(e)...)
		}
		out = append(out, quotingGuards(out, slices.Concat(role.Deny, p.DenyAlways))...)
		for _, c := range constructChars {
			out = append(out, deny(matchAnyText+string(c)+matchAnyText))
		}
	}
	return append(out, denyAlwaysRules(p)...), skipped
}

// quotingGuards denies raw forms of each deny entry's command: the engine compares unquoted words, so
// `cat '.env'` would otherwise match an allow and miss the textual deny.
func quotingGuards(existing []Rule, entries []policy.Entry) []Rule {
	seen := map[Rule]bool{}
	for _, r := range existing {
		seen[r] = true
	}
	var out []Rule
	for _, e := range entries {
		if e.IsWildcard() {
			continue
		}
		for _, r := range rawFormDenies(e.Tokens[0]) {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out
}

func ruleGoverned(role *policy.ResolvedRole) ([]Rule, []skip) {
	var out []Rule
	var skipped []skip
	for _, command := range slices.Sorted(maps.Keys(role.Rules)) {
		exporter, ok := ruleExporters[ruleKey{command, role.Rules[command].Name}]
		if !ok {
			skipped = append(skipped, skip{command, skipReason})
			continue
		}
		out = append(out, exporter()...)
	}
	return out, skipped
}

func gitRules() []Rule {
	var out []Rule
	for _, sub := range gitPlainSubcommands {
		out = append(out, allow(gitCommand+" "+sub+trailingAny))
	}
	for _, form := range gitExactForms {
		out = append(out, allow(form))
	}
	out = append(out, deny(gitCommand+" *"+gitOutputAbbrev+"*"))
	return append(out, rawFormDenies(gitCommand)...)
}

func rgRules() []Rule {
	out := []Rule{allow(rgCommand + trailingAny), deny(rgCommand + " *" + rgPreAbbrev + "*")}
	return append(out, rawFormDenies(rgCommand)...)
}

func rawFormDenies(command string) []Rule {
	var out []Rule
	for _, c := range rawFormChars {
		out = append(out, deny(command+" *"+string(c)+"*"))
	}
	return out
}

// shadowed reports whether a deny entry always wins over the allow entry: same or higher layer, and a prefix of it.
func shadowed(e policy.Entry, denies []policy.Entry) bool {
	for _, d := range denies {
		if d.Layer >= e.Layer && (d.IsWildcard() || slices.Equal(d.Tokens, e.Tokens[:min(len(d.Tokens), len(e.Tokens))])) {
			return true
		}
	}
	return false
}

func entryPattern(e policy.Entry) string {
	if e.IsWildcard() {
		return matchAnyText
	}
	return strings.Join(e.Tokens, " ") + trailingAny
}

// denyVariants covers what the engine sees through normalisation, which a pattern cannot: git global options before the subcommand.
func denyVariants(e policy.Entry) []Rule {
	if e.IsWildcard() || e.Tokens[0] != gitCommand || len(e.Tokens) < 2 {
		return nil
	}
	return []Rule{deny(gitGlobalOptionsPattern(e))}
}

func gitGlobalOptionsPattern(e policy.Entry) string {
	return gitCommand + " * " + strings.Join(e.Tokens[1:], " ") + trailingAny
}

// protectedPathRules denies every command text containing a spelling of a protected path; it reports whether an absolute form spells out the home directory.
func protectedPathRules(p *policy.Policy) ([]Rule, bool) {
	var out []Rule
	homeForms := false
	for _, pp := range p.ProtectedPaths {
		var forms []string
		if path.IsAbs(pp.Path) {
			forms = append(forms, pp.Path)
		}
		rel, ok := strings.CutPrefix(pp.Path, policy.TildePrefix)
		if !ok && p.Home.Dir != "" {
			rel, ok = strings.CutPrefix(pp.Path, p.Home.Dir+pathSep)
			homeForms = homeForms || ok
		}
		if ok {
			forms = append(forms, policy.TildePrefix+rel, homeVarShort+pathSep+rel, homeVarBraced+pathSep+rel)
		}
		for _, form := range forms {
			out = append(out, deny(matchAnyText+form+matchAnyText))
		}
	}
	return out, homeForms
}

// protectedSegmentRules denies any command text that mentions the home-relative segments (or the last segment outside home) of a protected path, which catches spellings the textual forms miss such as "$HOME"/.ssh and ../.ssh.
func protectedSegmentRules(p *policy.Policy) []Rule {
	var out []Rule
	seen := map[string]bool{}
	for _, pp := range p.ProtectedPaths {
		seg, ok := strings.CutPrefix(pp.Path, policy.TildePrefix)
		if !ok && p.Home.Dir != "" {
			seg, ok = strings.CutPrefix(pp.Path, p.Home.Dir+pathSep)
		}
		if !ok {
			seg = path.Base(pp.Path)
		}
		seg = strings.Trim(seg, pathSep)
		if seg == "" || seen[seg] {
			continue
		}
		seen[seg] = true
		out = append(out, deny(matchAnyText+seg+matchAnyText))
	}
	return out
}

// denyAlwaysRules also covers git global options and an xargs wrapper, which the engine looks through.
func denyAlwaysRules(p *policy.Policy) []Rule {
	var out []Rule
	for _, e := range p.DenyAlways {
		patterns := []string{entryPattern(e)}
		if v := denyVariants(e); len(v) > 0 {
			patterns = append(patterns, v[0].Resource)
		}
		if !e.IsWildcard() {
			for _, pat := range slices.Clone(patterns) {
				patterns = append(patterns, "xargs *"+pat)
			}
		}
		for _, pat := range patterns {
			out = append(out, deny(pat))
		}
	}
	return out
}
