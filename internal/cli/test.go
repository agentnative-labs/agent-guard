package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/semiherdogan/agent-guard/internal/engine"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

const (
	expectAllow     = "allow"
	expectDeny      = "deny"
	failLabel       = "FAIL"
	casesFileName   = "policy-tests.yaml"
	maxArgsForTests = 1
)

type caseFile struct {
	Cases []testCase `yaml:"cases"`
}

type testCase struct {
	Command string `yaml:"command"`
	Agent   string `yaml:"agent"`
	Cwd     string `yaml:"cwd"`
	Expect  string `yaml:"expect"`
}

func runTest(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdTest, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() > maxArgsForTests {
		errorf(stderr, "test: expected at most one FILE\n\n%s", usage(stderr))
		return ExitError
	}

	globalPath, err := policy.GlobalPath()
	if err != nil {
		errorf(stderr, "test: %v\n", err)
		return ExitError
	}
	path := filepath.Join(filepath.Dir(globalPath), casesFileName)
	if fs.NArg() == maxArgsForTests {
		path = fs.Arg(0)
	}

	cases, err := loadCases(path)
	if err != nil {
		errorf(stderr, "test: %v\n", err)
		return ExitError
	}
	loaded, err := policy.LoadFrom(globalPath)
	if err != nil {
		errorf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, loaded.Path, loaded.Created)

	// Cases without cwd get no project, so results do not depend on where test runs.
	byCwd := map[string]*policy.Policy{"": loaded.Policy}
	failed := 0
	out := newPrinter(stdout)
	for _, c := range cases {
		p, ok := byCwd[c.Cwd]
		if !ok {
			resolved, err := loaded.Resolve(c.Cwd)
			if err != nil {
				errorf(stderr, "policy error: cwd %s: %v\n", c.Cwd, err)
				return ExitError
			}
			p = resolved.Policy
			byCwd[c.Cwd] = p
		}
		d := engine.Decide(p, c.Agent, c.Cwd, c.Command)
		if verdictName(d.Verdict) == c.Expect {
			continue
		}
		failed++
		out.Printf("%s %s %q %s %q: %s %s, %s %s\n", out.Failure(failLabel), out.Muted("command"), c.Command, out.Muted("agent"), c.Agent, out.Muted("expected"), c.Expect, out.Muted("got"), verdictName(d.Verdict))
		for _, x := range d.Explanations {
			out.Printf("  %s\n", verdictStyled(out, x.Verdict, x.Line(d.Role)))
		}
	}
	failedText := fmt.Sprintf("%d failed", failed)
	if failed > 0 {
		failedText = out.Failure(failedText)
	} else {
		failedText = out.Muted(failedText)
	}
	out.Printf("%d cases, %s, %s\n", len(cases), out.Success(fmt.Sprintf("%d passed", len(cases)-failed)), failedText)
	if failed > 0 {
		return ExitFailed
	}
	return ExitOK
}

func verdictName(v engine.Verdict) string {
	if v == engine.VerdictAllowed {
		return expectAllow
	}
	return expectDeny
}

func loadCases(path string) ([]testCase, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f caseFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, c := range f.Cases {
		if c.Command == "" {
			return nil, fmt.Errorf("%s: case %d has no command", path, i+1)
		}
		if c.Expect != expectAllow && c.Expect != expectDeny {
			return nil, fmt.Errorf("%s: case %d (%q) has expect %q, want %s or %s", path, i+1, c.Command, c.Expect, expectAllow, expectDeny)
		}
	}
	return f.Cases, nil
}
