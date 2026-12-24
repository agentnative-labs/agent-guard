package export_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"mvdan.cc/sh/v3/syntax"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/export"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	casesPath      = "../engine/testdata/readonly_cases.yaml"
	testPolicyPath = "../engine/testdata/readonly_policy.yaml"

	readonlyRole  = "readonly"
	readonlyAgent = "explorer"
	writerAgent   = "implementer"
	devEntry      = "./dev"
	envFileDeny   = "cat .env"
)

func mergeLayers(t *testing.T, global string, extra ...policy.Source) *policy.Policy {
	t.Helper()
	builtin, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	file, err := policy.Parse([]byte(global))
	if err != nil {
		t.Fatal(err)
	}
	sources := append([]policy.Source{
		{Layer: policy.LayerBuiltIn, File: builtin},
		{Layer: policy.LayerGlobal, File: file},
	}, extra...)
	p, err := policy.Merge(sources...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const basePolicy = `version: 1
deny_always: ["git push", "git reset --hard"]
agents:
  explorer: readonly
  implementer: writer
`

func rulesFor(cfg export.OpenCodeConfig, agent string) []export.Rule {
	return slices.Concat(cfg.Permissions, cfg.Agents[agent].Permissions)
}

func hasRule(rules []export.Rule, resource, effect string) bool {
	return slices.Contains(rules, export.Rule{Action: export.ActionShell, Resource: resource, Effect: effect})
}

// reading is one way OpenCode may split a command into the values it matches against the rules.
type reading struct {
	name  string
	split func(command string) ([]string, bool)
}

// readings are (a) the whole command string and (b) each simple command's raw source text. Both skip
// commands the shell cannot parse: they never run, and no pattern can express unbalanced quoting.
const wholeCommandReading = "whole command"

var readings = []reading{
	{wholeCommandReading, wholeCommand},
	{"raw simple commands", rawSimpleCommands},
}

func wholeCommand(command string) ([]string, bool) {
	if _, err := parse(command); err != nil {
		return nil, false
	}
	return []string{command}, true
}

func parse(command string) (*syntax.File, error) {
	return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
}

// rawSimpleCommands returns the exact source of each simple command, with its quoting, redirections and
// environment prefix, including those nested in substitutions and compound commands.
func rawSimpleCommands(command string) ([]string, bool) {
	file, err := parse(command)
	if err != nil {
		return nil, false
	}
	var units []string
	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		start, end := stmt.End().Offset(), stmt.Pos().Offset()
		switch stmt.Cmd.(type) {
		case *syntax.CallExpr, *syntax.DeclClause:
			start, end = stmt.Cmd.Pos().Offset(), stmt.Cmd.End().Offset()
		case nil:
		default:
			return true
		}
		for _, r := range stmt.Redirs {
			start, end = min(start, r.Pos().Offset()), max(end, r.End().Offset())
		}
		if start < end {
			units = append(units, command[start:end])
		}
		return true
	})
	return units, len(units) > 0
}

func exportAllows(rules []export.Rule, units []string) bool {
	for _, u := range units {
		if !modelAllows(rules, u) {
			return false
		}
	}
	return true
}

type caseTable struct {
	Cases []struct {
		Command string `yaml:"command"`
		Agent   string `yaml:"agent"`
		Cwd     string `yaml:"cwd"`
	} `yaml:"cases"`
}

// An exported rule set that allows a case must never be more permissive than the engine.
func TestExportNeverAllowsMoreThanEngine(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	p := mergeLayers(t, string(data))
	cfg, _ := export.OpenCode(p)

	table, err := os.ReadFile(casesPath)
	if err != nil {
		t.Fatal(err)
	}
	var cases caseTable
	if err := yaml.Unmarshal(table, &cases); err != nil {
		t.Fatal(err)
	}

	for _, r := range readings {
		var checked, bothAllow, lossy, skipped int
		for _, c := range cases.Cases {
			if p.RoleFor(c.Agent) != readonlyRole {
				continue
			}
			units, ok := r.split(c.Command)
			if !ok {
				skipped++
				continue
			}
			checked++
			exported := exportAllows(rulesFor(cfg, c.Agent), units)
			engineAllows := engine.Decide(p, c.Agent, c.Cwd, c.Command).Verdict == engine.VerdictAllowed
			switch {
			case exported && !engineAllows:
				t.Errorf("%s: export allows %q for %s but the engine denies it", r.name, c.Command, c.Agent)
			case exported:
				bothAllow++
			case engineAllows:
				lossy++
			}
		}
		t.Logf("%s: checked %d readonly cases (%d unparsable skipped): export and engine both allow %d, engine allows but export denies %d", r.name, checked, skipped, bothAllow, lossy)
		if bothAllow == 0 {
			t.Errorf("%s: no case is allowed by the export; the model or the export is broken", r.name)
		}
	}
}

// TestExportKnownGaps pins the documented forms the export allows although the engine denies them for the readonly
// role: constructs that are not simple commands, and assigning or evaluating expansions inside one. A wider gap or a fix shows up here.
func TestExportKnownGaps(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	p := mergeLayers(t, string(data))
	cfg, _ := export.OpenCode(p)
	rules := rulesFor(cfg, readonlyAgent)

	tests := []struct {
		command string
		// wholeAllows is the export verdict under the whole command reading; the raw simple command reading allows every form.
		wholeAllows bool
	}{
		{"for PATH in /tmp/x; do ls; done", false},
		{"for HOME in /tmp/x; do ls; done", false},
		{"for IFS in ,; do ls; done", false},
		{"for Path in /tmp/x; do ls; done", false},
		{"for path in /tmp/x; do ls; done", false},
		{"for cdpath in /tmp; do ls; done", false},
		{"for dirstack in /tmp; do ls; done", false},
		{"for commands in x; do ls; done", false},
		{"for manpath in /tmp; do ls; done", false},
		{"for http_proxy in http://x; do ls; done", false},
		{"for _ in a; do ls; done", false},
		{"select PATH in /tmp/x; do ls; done", false},
		{"for ((i=0;i<2;i++)); do ls; done", false},
		{"(( x )); ls", false},
		{"let x; ls", false},
		{"[[ -v x ]]; ls", false},
		{"true {PATH}</dev/null; ls", false},
		{"coproc PATH { true; }; ls", false},
		{"echo ${CDPATH:=/tmp}; cd x", false},
		{"echo ${X:=v}", true},
		{`echo "${X:=v}"`, true},
		{"echo ${X=v}", true},
		{"cat ${F:=a.txt}", true},
		{"echo ${X:Y=1}", true},
		{"echo ${X:0:IFS=0}", true},
		{"echo ${a[Y=1]}", true},
		{"echo ${X:0:3}", true},
		{"echo ${X:1}", true},
		{"echo ${X: -1}", true},
		{"echo ${a[0]}", true},
		{"echo ${a[@]}", true},
		{`echo "${X:1}"`, true},
		{"echo ${!X}", true},
		{"echo ${!_}", true},
		{"echo ${!LC*}", true},
		{"echo ${X@P}", true},
		{"echo ${X@Q}", true},
		{"echo ${X^^}", true},
		{"echo ${X,,}", true},
		{"echo $HOME[IFS=0]", true},
		{`echo "$HOME[1]"`, true},
		{"echo $#HOME[1]", true},
		{"echo $+HOME[1]", true},
		{"echo ${X:-${Y:0:1}}", true},
		{"echo $=HOME[IFS=0]", true},
		{"echo $~HOME[1]", true},
		{"echo $^HOME[1]", true},
		{`echo "$=HOME[1]"`, true},
		{"echo $=~HOME[1]", true},
	}
	for _, tt := range tests {
		if d := engine.Decide(p, readonlyAgent, "", tt.command); d.Verdict != engine.VerdictDenied {
			t.Errorf("engine must deny %q: %+v", tt.command, d.Explanations)
		}
		for _, r := range readings {
			units, ok := r.split(tt.command)
			if !ok {
				t.Fatalf("%s: %q does not parse", r.name, tt.command)
			}
			want := r.name != wholeCommandReading || tt.wholeAllows
			if got := exportAllows(rules, units); got != want {
				t.Errorf("%s: export allows %q = %v, want %v", r.name, tt.command, got, want)
			}
		}
	}
}

func TestTrickyForms(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	p := mergeLayers(t, string(data)+"deny_always: [\"git push\"]\nroles:\n  readonly:\n    deny: [\""+envFileDeny+"\"]\n")
	cfg, _ := export.OpenCode(p)

	// allowed is the expectation under the raw simple command reading; a denied case must be denied under every reading.
	tests := []struct {
		agent   string
		command string
		allowed bool
	}{
		{readonlyAgent, "git status", true},
		{readonlyAgent, "git log --oneline -5", true},
		{readonlyAgent, "git branch", true},
		{readonlyAgent, "git remote -v", true},
		{readonlyAgent, "git reflog", true},
		{readonlyAgent, "git stash list", true},
		{readonlyAgent, "git stash show -p", true},
		{readonlyAgent, "git stash", false},
		{readonlyAgent, "git stash pop", false},
		{readonlyAgent, "git stash list --output=x", false},
		{readonlyAgent, "rg foo src", true},
		{readonlyAgent, "ls -la", true},
		{readonlyAgent, "cd x && git diff", true},
		{readonlyAgent, "git diff --output=x", false},
		{readonlyAgent, "git diff --out=x", false},
		{readonlyAgent, "git diff --output x", false},
		{readonlyAgent, "git -c a=b status", false},
		{readonlyAgent, "git branch -D x", false},
		{readonlyAgent, "git branch -a --merged main", false},
		{readonlyAgent, "git remote add x y", false},
		{readonlyAgent, "git reflog expire --all", false},
		{readonlyAgent, "git diff $REF", false},
		{readonlyAgent, "git push", false},
		{readonlyAgent, "git -C x push", false},
		{readonlyAgent, "rg --pre=sh x .", false},
		{readonlyAgent, "rg --pr=sh x .", false},
		{readonlyAgent, "rg --pre sh x .", false},
		{readonlyAgent, "ls > out", false},
		{readonlyAgent, "cat $(x)", false},
		{readonlyAgent, "cat `x`", false},
		{readonlyAgent, "cat <(x)", false},
		{readonlyAgent, "sed -n 1p f", false},
		{readonlyAgent, "xargs ls", false},
		{readonlyAgent, "rm x", false},
		{readonlyAgent, "FOO=1 ls", false},
		{readonlyAgent, "git status && rm -rf x", false},
		{readonlyAgent, "cd x; rm y", false},
		{readonlyAgent, "ls\nrm x", false},
		{readonlyAgent, "ls @(x)", false},
		{readonlyAgent, envFileDeny, false},
		{readonlyAgent, "cat '.env'", false},
		{readonlyAgent, `cat .e""nv`, false},
		{readonlyAgent, "git status --ou=x", false},
		{readonlyAgent, "cat a.txt", true},
		{writerAgent, "git push", false},
		{writerAgent, "git push origin main", false},
		{writerAgent, "git -C x push", false},
		{writerAgent, "git -c a=b push", false},
		{writerAgent, "xargs git push", false},
		{writerAgent, "xargs -n1 git -C x push", false},
		{writerAgent, "ls", false},
	}
	for _, tt := range tests {
		rules := rulesFor(cfg, tt.agent)
		units, ok := rawSimpleCommands(tt.command)
		if !ok {
			t.Fatalf("%q does not parse", tt.command)
		}
		if got := exportAllows(rules, units); got != tt.allowed {
			t.Errorf("%s: %q export allows raw simple commands = %v, want %v", tt.agent, tt.command, got, tt.allowed)
		}
		if !tt.allowed && modelAllows(rules, tt.command) {
			t.Errorf("%s: %q export allows the whole command", tt.agent, tt.command)
		}
		if tt.allowed {
			if d := engine.Decide(p, tt.agent, "", tt.command); d.Verdict != engine.VerdictAllowed {
				t.Errorf("%s: %q is exported as allowed but the engine denies it", tt.agent, tt.command)
			}
		}
	}
}

// Separators are denied in the whole command, so a pipeline only works where OpenCode matches each command.
func TestPipelineReadings(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := export.OpenCode(mergeLayers(t, string(data)))
	rules := rulesFor(cfg, readonlyAgent)
	const pipeline = "cat f | head"
	units, ok := rawSimpleCommands(pipeline)
	if !ok || !exportAllows(rules, units) {
		t.Errorf("raw simple commands of %q (%q) are not allowed", pipeline, units)
	}
	if modelAllows(rules, pipeline) {
		t.Errorf("whole command %q is allowed", pipeline)
	}
}

// OpenCode may match the raw text, so quote splicing and escapes must not slip past a textual deny.
func TestRawFormsAreDenied(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := export.OpenCode(mergeLayers(t, string(data)))
	rules := rulesFor(cfg, readonlyAgent)
	for _, raw := range []string{`git diff "--out"put=x`, `git diff --o\utput=x`, `rg '--pr'e=sh x`, `git diff {--output=x,y}`, `git log ${X}`} {
		if modelAllows(rules, raw) {
			t.Errorf("raw %q is allowed", raw)
		}
	}
}

func TestUnrestrictedAgentGetsOnlyTextualDenyRules(t *testing.T) {
	cfg, notes := export.OpenCode(mergeLayers(t, basePolicy))
	got := cfg.Agents[writerAgent].Permissions
	if len(got) == 0 {
		t.Fatal("no deny_always rules for the unrestricted agent")
	}
	for _, r := range got {
		if r.Effect != export.EffectDeny {
			t.Errorf("unrestricted agent has non-deny rule %+v", r)
		}
		if r.Resource == "*" || strings.HasPrefix(r.Resource, "*>") {
			t.Errorf("unrestricted agent has a restricted-role rule %+v", r)
		}
	}
	if !hasRule(got, "git push *", export.EffectDeny) || !hasRule(got, "git reset --hard *", export.EffectDeny) {
		t.Errorf("deny_always rules missing: %+v", got)
	}
	if !slices.ContainsFunc(notes, func(n string) bool {
		return strings.Contains(n, "agent "+writerAgent) && strings.Contains(n, "unrestricted")
	}) {
		t.Errorf("no unrestricted note in %q", notes)
	}
}

func TestDenyAlwaysIsGlobalAndLast(t *testing.T) {
	cfg, _ := export.OpenCode(mergeLayers(t, basePolicy))
	if !hasRule(cfg.Permissions, "git push *", export.EffectDeny) {
		t.Errorf("top-level permissions lack deny_always: %+v", cfg.Permissions)
	}
	agent := cfg.Agents[readonlyAgent].Permissions
	if first := agent[0]; first.Resource != "*" || first.Effect != export.EffectDeny {
		t.Errorf("restricted agent does not start with deny all: %+v", first)
	}
	if last := agent[len(agent)-1]; last.Effect != export.EffectDeny {
		t.Errorf("last rule is not a deny: %+v", last)
	}
	for _, c := range []string{"*>*", "*`*", "*;*", "*&*", "*|*", "*\n*", "*(*"} {
		if !hasRule(agent, c, export.EffectDeny) {
			t.Errorf("missing construct deny %q", c)
		}
	}
}

func TestDenyEntryShadowsAllow(t *testing.T) {
	policyYAML := `version: 1
roles:
  scout:
    allow: ["git status", "git log", "ls"]
    deny: ["git status", "git"]
agents:
  scout: scout
`
	cfg, notes := export.OpenCode(mergeLayers(t, policyYAML))
	agent := cfg.Agents["scout"].Permissions
	if hasRule(agent, "git status *", export.EffectAllow) || hasRule(agent, "git log *", export.EffectAllow) {
		t.Errorf("shadowed allow entries exported: %+v", agent)
	}
	if !hasRule(agent, "ls *", export.EffectAllow) {
		t.Errorf("unshadowed allow missing: %+v", agent)
	}
	if !hasRule(agent, "git status *", export.EffectDeny) || !hasRule(agent, "git *", export.EffectDeny) {
		t.Errorf("deny entries missing: %+v", agent)
	}
	if allowIdx, denyIdx := slices.Index(agent, export.Rule{Action: export.ActionShell, Resource: "ls *", Effect: export.EffectAllow}),
		slices.Index(agent, export.Rule{Action: export.ActionShell, Resource: "git *", Effect: export.EffectDeny}); allowIdx > denyIdx {
		t.Errorf("deny entry comes before the allow entries")
	}
	if !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "skipped git status") }) {
		t.Errorf("shadowed entry not reported in %q", notes)
	}
}

func TestDenyEntryOfLowerLayerDoesNotShadow(t *testing.T) {
	global := `version: 1
roles:
  readonly:
    deny: ["git status"]
agents:
  explorer: readonly
`
	layer := policy.Source{Layer: policy.LayerProjectEntry, Project: policy.ProjectLayer{
		Roles: map[string]policy.ProjectRole{readonlyRole: {Allow: []string{"git status"}}},
	}}
	cfg, _ := export.OpenCode(mergeLayers(t, global, layer))
	if !hasRule(cfg.Agents[readonlyAgent].Permissions, "git status *", export.EffectAllow) {
		t.Errorf("higher layer allow was dropped")
	}
}

func TestRoleDenyBeatsRuleGovernedAllow(t *testing.T) {
	policyYAML := `version: 1
roles:
  readonly:
    deny: ["git log"]
agents:
  explorer: readonly
`
	cfg, _ := export.OpenCode(mergeLayers(t, policyYAML))
	rules := rulesFor(cfg, readonlyAgent)
	if modelAllows(rules, "git log") || !modelAllows(rules, "git status") {
		t.Errorf("deny entry does not override the git rule: %+v", rules)
	}
}

func TestExtendedRoleExportsInheritedEntries(t *testing.T) {
	const global = `version: 1
roles:
  researcher:
    extends: readonly
    allow: [curl]
    deny: [cat .env]
agents:
  researcher: researcher
`
	cfg, _ := export.OpenCode(mergeLayers(t, global))
	agent := cfg.Agents["researcher"].Permissions
	for _, want := range []string{"ls *", "curl *"} {
		if !hasRule(agent, want, export.EffectAllow) {
			t.Errorf("missing allow %q in %+v", want, agent)
		}
	}
	if !hasRule(agent, envFileDeny+" *", export.EffectDeny) {
		t.Errorf("own deny missing in %+v", agent)
	}
	rules := rulesFor(cfg, "researcher")
	if !modelAllows(rules, "git status") || modelAllows(rules, "git push") || modelAllows(rules, "rm x") {
		t.Errorf("inherited rule-governed entries not exported: %+v", rules)
	}
}

func TestProjectLayerAllow(t *testing.T) {
	layer := policy.Source{Layer: policy.LayerProjectEntry, Project: policy.ProjectLayer{
		Roles: map[string]policy.ProjectRole{readonlyRole: {Allow: []string{devEntry, "make check"}}},
	}}
	cfg, _ := export.OpenCode(mergeLayers(t, basePolicy, layer))
	agent := cfg.Agents[readonlyAgent].Permissions
	for _, want := range []string{devEntry + " *", "make check *"} {
		if !hasRule(agent, want, export.EffectAllow) {
			t.Errorf("missing %q in %+v", want, agent)
		}
	}
	if modelAllows(rulesFor(cfg, readonlyAgent), "make") || !modelAllows(rulesFor(cfg, readonlyAgent), "make check -j2") {
		t.Errorf("make check prefix is not honoured")
	}
}

func TestSkippedRulesAreReportedOnce(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, notes := export.OpenCode(mergeLayers(t, string(data)))
	for _, name := range []string{"sed", "awk", "xargs", "sort", "uniq", "yq", "fd", "file"} {
		want := "agent " + readonlyAgent + ": skipped " + name + ": cannot be expressed as an OpenCode pattern"
		count := 0
		for _, n := range notes {
			if n == want {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%q reported %d times", want, count)
		}
	}
	for _, name := range []string{"git", "rg"} {
		if slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "skipped "+name+":") }) {
			t.Errorf("%s is exported but reported as skipped", name)
		}
	}
	if !slices.ContainsFunc(notes, func(n string) bool {
		return strings.HasPrefix(n, "agent "+readonlyAgent+": role "+readonlyRole+", ") && strings.Contains(n, " rules, skipped ")
	}) {
		t.Errorf("no summary line in %q", notes)
	}
}

func TestSyntaxCheckRulesAreSkippedAndShellcheckExported(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, notes := export.OpenCode(mergeLayers(t, string(data)))
	rules := rulesFor(cfg, readonlyAgent)
	for _, command := range []string{"node --check a.js", "bash -n a.sh", "sh -n a.sh"} {
		if modelAllows(rules, command) {
			t.Errorf("%q must stay denied in the export", command)
		}
	}
	if !modelAllows(rules, "shellcheck scripts/build-site.sh") {
		t.Errorf("shellcheck is not exported as an allow")
	}
	for _, name := range []string{"node", "bash", "sh"} {
		want := "agent " + readonlyAgent + ": skipped " + name + ": cannot be expressed as an OpenCode pattern"
		if !slices.Contains(notes, want) {
			t.Errorf("notes lack %q", want)
		}
	}
}

func TestFetchOnlyRuleIsSkipped(t *testing.T) {
	policyYAML := `version: 1
roles:
  researcher:
    extends: readonly
    rules:
      curl: fetch-only
agents:
  researcher: researcher
`
	cfg, notes := export.OpenCode(mergeLayers(t, policyYAML))
	if modelAllows(rulesFor(cfg, "researcher"), "curl https://example.com") {
		t.Errorf("fetch-only must not be exported: %+v", rulesFor(cfg, "researcher"))
	}
	want := "agent researcher: skipped curl: cannot be expressed as an OpenCode pattern"
	if !slices.Contains(notes, want) {
		t.Errorf("notes %q lack %q", notes, want)
	}
}

func TestRuleUnderAnotherCommandIsSkipped(t *testing.T) {
	policyYAML := `version: 1
roles:
  readonly:
    allow: [ls]
    rules:
      rg: read-only
      git: no-preprocessor
agents:
  explorer: readonly
`
	cfg, notes := export.OpenCode(mergeLayers(t, policyYAML))
	rules := rulesFor(cfg, readonlyAgent)
	if modelAllows(rules, "rg foo") || modelAllows(rules, "git status") {
		t.Errorf("a mismatched rule was exported: %+v", rules)
	}
	if len(notes) < 3 {
		t.Errorf("notes %q", notes)
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	first, firstNotes := export.OpenCode(mergeLayers(t, string(data)))
	for range 5 {
		next, nextNotes := export.OpenCode(mergeLayers(t, string(data)))
		if !slices.Equal(first.Permissions, next.Permissions) || !slices.Equal(firstNotes, nextNotes) {
			t.Fatal("output differs between runs")
		}
		for agent, a := range first.Agents {
			if !slices.Equal(a.Permissions, next.Agents[agent].Permissions) {
				t.Fatalf("agent %s differs between runs", agent)
			}
		}
	}
}
