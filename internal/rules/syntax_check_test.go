package rules_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/rules"
)

func TestCheckOnly(t *testing.T) {
	check(t, rules.CheckOnly, []row{
		{"node --check a.js", true},
		{"node -c a.js", true},
		{"node --check ./site/demo/a.js", true},
		{"node --check 'a b.js'", true},
		{"node", false},
		{"node a.js", false},
		{"node --check", false},
		{"node --check a.js b.js", false},
		{"node --check -r ./x.js a.js", false},
		{"node -r ./x.js --check a.js", false},
		{"node --check --require=./x a.js", false},
		{"node --import ./x --check a.js", false},
		{"node --check -e 'code'", false},
		{"node -e 'code'", false},
		{"node -p 1", false},
		{"node --check -", false},
		{"node --check ''", false},
		{"node --check -a.js", false},
		{"node -ce a.js", false},
		{"node --check=a.js", false},
		{"node --check $F", false},
		{"node --check \"$f\"", false},
		{"node --check *.js", false},
		{"node --inspect --check a.js", false},
		{"node --check a.js --", false},
		{"node --check +x.js", false},
	})
}

func TestSyntaxOnly(t *testing.T) {
	for _, shellName := range []string{"bash", "sh"} {
		check(t, rules.SyntaxOnly, []row{
			{shellName + " -n script.sh", true},
			{shellName + " -n ./scripts/build-site.sh", true},
			{shellName, false},
			{shellName + " script.sh", false},
			{shellName + " -n", false},
			{shellName + " -n a.sh b.sh", false},
			{shellName + " -nx a.sh", false},
			{shellName + " -n -x a.sh", false},
			{shellName + " -x -n a.sh", false},
			{shellName + " -n -c 'rm x'", false},
			{shellName + " -n -", false},
			{shellName + " -n ''", false},
			{shellName + " -n -a.sh", false},
			{shellName + " -n +n", false},
			{shellName + " -n +nv", false},
			{shellName + " -n +x", false},
			{shellName + " -n +", false},
			{shellName + " --norc -n a.sh", false},
			{shellName + " -n $F", false},
			{shellName + " -n *.sh", false},
			{shellName + " -i", false},
			{shellName + " -l", false},
			{shellName + " -s", false},
		})
	}
}

func TestSyntaxCheckReasons(t *testing.T) {
	for _, tt := range []struct{ rule, line, want string }{
		{rules.CheckOnly, "node a.js", "node --check FILE"},
		{rules.CheckOnly, "node a.js", "writer agent"},
		{rules.CheckOnly, "node --check \"$f\"", "literal file operand"},
		{rules.SyntaxOnly, "bash a.sh", "bash -n FILE"},
		{rules.SyntaxOnly, "bash a.sh", "bash -c"},
		{rules.SyntaxOnly, "sh -n $F", "literal file operand"},
	} {
		ok, reason := run(t, tt.rule, tt.line, nil)
		if ok || !strings.Contains(reason, tt.want) {
			t.Errorf("%q: ok=%v reason %q lacks %q", tt.line, ok, reason, tt.want)
		}
	}
}
