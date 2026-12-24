package export_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/export"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	fakeHomeDir  = "/home/u"
	fakeCwd      = "/home/u/proj"
	exemptAgent  = "boss"
	homeNoteText = "home directory"
)

var fakeHome = policy.Home{Dir: fakeHomeDir, User: "u"}

const protectedPolicy = `version: 1
protected_paths: ["/etc/secrets"]
agents:
  explorer: readonly
  implementer: writer
  boss: unrestricted
`

func mergeHome(t *testing.T, home policy.Home, global string) *policy.Policy {
	t.Helper()
	builtin, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	file, err := policy.Parse([]byte(global))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.MergeWithHome(home,
		policy.Source{Layer: policy.LayerBuiltIn, File: builtin},
		policy.Source{Layer: policy.LayerGlobal, File: file},
	)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func sshDenies(home string) []string {
	out := []string{"*~/.ssh*", "*$HOME/.ssh*", "*${HOME}/.ssh*"}
	if home != "" {
		out = append(out, "*"+home+"/.ssh*")
	}
	return out
}

func TestProtectedPathPatterns(t *testing.T) {
	cfg, notes := export.OpenCode(mergeHome(t, fakeHome, protectedPolicy))
	want := append(sshDenies(fakeHomeDir), "*/etc/secrets*")
	for name, rules := range map[string][]export.Rule{
		"top level":   cfg.Permissions,
		readonlyAgent: cfg.Agents[readonlyAgent].Permissions,
		writerAgent:   cfg.Agents[writerAgent].Permissions,
	} {
		for _, pattern := range want {
			if !hasRule(rules, pattern, export.EffectDeny) {
				t.Errorf("%s: missing deny %q", name, pattern)
			}
		}
		if name == readonlyAgent {
			continue
		}
		if last := rules[len(rules)-1]; !strings.HasSuffix(last.Resource, "/etc/secrets*") {
			t.Errorf("%s: protected path rules must come last, last is %+v", name, last)
		}
	}
	for _, pattern := range want {
		if hasRule(cfg.Agents[exemptAgent].Permissions, pattern, export.EffectDeny) {
			t.Errorf("exempt agent has %q", pattern)
		}
	}
	if count := countNotes(notes, homeNoteText); count != 1 {
		t.Errorf("want one note about the home directory, got %d in %q", count, notes)
	}
}

func TestProtectedSegmentPatterns(t *testing.T) {
	cfg, _ := export.OpenCode(mergeHome(t, fakeHome, protectedPolicy))
	segments := []string{"*.ssh*", "*.config/gh*", "*secrets*"}

	readonly := cfg.Agents[readonlyAgent].Permissions
	lastTextual := slices.IndexFunc(readonly, func(r export.Rule) bool { return r.Resource == "*/etc/secrets*" })
	for _, pattern := range segments {
		at := slices.Index(readonly, export.Rule{Action: export.ActionShell, Resource: pattern, Effect: export.EffectDeny})
		if at < 0 {
			t.Errorf("readonly: missing deny %q", pattern)
		} else if at < lastTextual {
			t.Errorf("readonly: %q must come after the textual forms", pattern)
		}
	}
	for name, rules := range map[string][]export.Rule{
		"top level": cfg.Permissions,
		writerAgent: cfg.Agents[writerAgent].Permissions,
		exemptAgent: cfg.Agents[exemptAgent].Permissions,
	} {
		for _, pattern := range segments {
			if hasRule(rules, pattern, export.EffectDeny) {
				t.Errorf("%s has segment pattern %q", name, pattern)
			}
		}
	}
}

func TestProtectedSegmentsDeniedForReadonly(t *testing.T) {
	p := mergeHome(t, fakeHome, protectedPolicy)
	cfg, _ := export.OpenCode(p)
	for _, command := range []string{`cat "$HOME"/.ssh/x`, "cat ../.ssh/x", "cat ~/.config/gh/hosts.yml"} {
		for _, r := range readings {
			units, ok := r.split(command)
			if ok && exportAllows(rulesFor(cfg, readonlyAgent), units) {
				t.Errorf("%s: export allows %q for the readonly agent", r.name, command)
			}
		}
	}
}

func TestProtectedPathPatternsUnknownHome(t *testing.T) {
	cfg, notes := export.OpenCode(mergeHome(t, policy.Home{}, protectedPolicy))
	for _, pattern := range sshDenies("") {
		if !hasRule(cfg.Permissions, pattern, export.EffectDeny) {
			t.Errorf("missing deny %q", pattern)
		}
	}
	if countNotes(notes, homeNoteText) != 0 {
		t.Errorf("no absolute home forms, no note: %q", notes)
	}
}

// The patterns cover the textual forms only: quote splicing such as "$HOME"/.ssh, relative paths and globs are
// denied by the engine but not by the export, so they are not in this corpus.
func TestProtectedPathExportIsSafe(t *testing.T) {
	p := mergeHome(t, fakeHome, protectedPolicy)
	cfg, _ := export.OpenCode(p)
	for _, command := range []string{
		"cat ~/.ssh/id_rsa", "cat $HOME/.ssh/id_rsa", "cat ${HOME}/.aws/x", "cat /home/u/.ssh/x",
		"ls ~", "cat a.txt", "cat /etc/secrets/x", "cat ~/.sshx/a", "rg foo ~",
	} {
		for _, agent := range []string{readonlyAgent, writerAgent} {
			engineAllows := engine.Decide(p, agent, fakeCwd, command).Verdict == engine.VerdictAllowed
			for _, r := range readings {
				units, ok := r.split(command)
				if ok && exportAllows(rulesFor(cfg, agent), units) && !engineAllows {
					t.Errorf("%s: %s: export allows %q but the engine denies it", r.name, agent, command)
				}
			}
		}
	}
}

func countNotes(notes []string, part string) int {
	return len(slices.DeleteFunc(slices.Clone(notes), func(n string) bool { return !strings.Contains(n, part) }))
}
