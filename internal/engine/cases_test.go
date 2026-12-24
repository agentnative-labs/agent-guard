package engine_test

import (
	"os"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

const (
	casesPath      = "testdata/readonly_cases.yaml"
	testPolicyPath = "testdata/readonly_policy.yaml"
	expectAllow    = "allow"
)

type caseTable struct {
	Cases []struct {
		Command string `yaml:"command"`
		Agent   string `yaml:"agent"`
		Cwd     string `yaml:"cwd"`
		Expect  string `yaml:"expect"`
	} `yaml:"cases"`
}

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	data, err := os.ReadFile(testPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	global, err := policy.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return mergeWith(t, global)
}

func mergeWith(t *testing.T, global policy.File) *policy.Policy {
	t.Helper()
	builtin, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Merge(
		policy.Source{Layer: policy.LayerBuiltIn, File: builtin},
		policy.Source{Layer: policy.LayerGlobal, File: global},
	)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadonlyCases(t *testing.T) {
	data, err := os.ReadFile(casesPath)
	if err != nil {
		t.Fatal(err)
	}
	var table caseTable
	if err := yaml.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	p := testPolicy(t)
	for _, c := range table.Cases {
		t.Run(c.Command, func(t *testing.T) {
			d := engine.Decide(p, c.Agent, c.Cwd, c.Command)
			want := engine.VerdictDenied
			if c.Expect == expectAllow {
				want = engine.VerdictAllowed
			}
			if d.Verdict != want {
				for _, x := range d.Explanations {
					t.Log(x.Line(d.Role))
				}
				t.Fatalf("agent %s: got %s, want %s", c.Agent, d.Verdict, want)
			}
		})
	}
}
