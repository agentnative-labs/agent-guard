package cli_test

import (
	"flag"
	"slices"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

func TestCompletionTableMatchesFlagSets(t *testing.T) {
	sets := cli.RealFlagSets()
	takesValue := cli.CompletionFlagTakesValue()
	for name, table := range cli.CompletionFlags() {
		registered := []string{}
		if fs, ok := sets[name]; ok {
			fs.VisitAll(func(f *flag.Flag) {
				registered = append(registered, f.Name)
				bf, isBool := f.Value.(interface{ IsBoolFlag() bool })
				realTakesValue := !isBool || !bf.IsBoolFlag()
				if takesValue[name][f.Name] != realTakesValue {
					t.Errorf("%s --%s: table takes a value %v, real flag takes one %v", name, f.Name, takesValue[name][f.Name], realTakesValue)
				}
			})
		}
		slices.Sort(registered)
		if !slices.Equal(table, registered) {
			t.Errorf("%s: table flags %v, real flags %v", name, table, registered)
		}
	}
	for name := range sets {
		if _, ok := cli.CompletionFlags()[name]; !ok {
			t.Errorf("flag set %s has no table entry", name)
		}
	}
}

func TestCompletionTableMatchesUsage(t *testing.T) {
	usage := slices.Sorted(slices.Values(cli.UsageCommands()))
	table := slices.Sorted(slices.Values(cli.CompletionCommands()))
	if !slices.Equal(usage, table) {
		t.Errorf("usage commands %v, table commands %v", usage, table)
	}
}
