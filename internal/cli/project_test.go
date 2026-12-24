package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	demoOrigin   = "[remote \"origin\"]\n\turl = git@github.com:Example/Demo.git\n"
	demoKey      = "github.com/example/demo"
	toolRepoFile = "version: 1\nroles:\n  readonly:\n    allow: [\"./tool\"]\n"
	repoFileName = ".agent-guard.yaml"
)

func runIn(stdin string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := cli.Run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func resolvedTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// demoProject is a hand-made git root with an origin remote and, unless repo is empty, a repository file.
func demoProject(t *testing.T, repo string) string {
	t.Helper()
	root := resolvedTempDir(t)
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte(demoOrigin), 0o600); err != nil {
		t.Fatal(err)
	}
	if repo != "" {
		if err := os.WriteFile(filepath.Join(root, repoFileName), []byte(repo), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func trustRecords(t *testing.T, cfg string) []trust.Record {
	t.Helper()
	s, err := trust.Load(trust.Path(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return s.Records
}

func TestInit(t *testing.T) {
	setup(t, policyYAML)
	root := demoProject(t, "")
	nested := filepath.Join(root, "sub")
	if err := os.Mkdir(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, repoFileName)

	code, out, errOut := run("init", nested)
	if code != cli.ExitOK || !strings.Contains(out, path) || !strings.Contains(out, "agent-guard trust") {
		t.Fatalf("exit %d out %q stderr %q", code, out, errOut)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, policy.ProjectStarter()) {
		t.Fatalf("content mismatch: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, %v", info, err)
	}
	validateUncommented(t, data)

	if _, out, _ := run("check", "--agent", "explorer", "--cwd", root, "--", "ls"); !strings.Contains(out, "repo file: untrusted") {
		t.Errorf("init must not trust the file: %q", out)
	}

	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = run("init", root)
	if got, _ := os.ReadFile(path); code != cli.ExitError || !strings.Contains(errOut, "already exists") || string(got) != "mine" {
		t.Errorf("overwrite: exit %d stderr %q content %q", code, errOut, got)
	}

	link := demoProject(t, "")
	if err := os.Symlink(filepath.Join(link, "missing"), filepath.Join(link, repoFileName)); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("init", link); code != cli.ExitError || !strings.Contains(errOut, "already exists") {
		t.Errorf("dangling symlink: exit %d stderr %q", code, errOut)
	}

	noGit := resolvedTempDir(t)
	if code, _, _ := run("init", noGit); code != cli.ExitOK {
		t.Errorf("no git root: exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(noGit, repoFileName)); err != nil {
		t.Errorf("no git root must use DIR: %v", err)
	}

	if code, _, _ := run("init", root, "extra"); code != cli.ExitError {
		t.Errorf("two DIRs: exit %d", code)
	}
}

// validateUncommented enables the starter's example lines and checks them against the built-in policy.
func validateUncommented(t *testing.T, data []byte) {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "## ") {
			continue
		}
		lines = append(lines, strings.TrimPrefix(line, "# "))
	}
	f, err := policy.ParseProjectFile([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("uncommented starter does not parse: %v", err)
	}
	builtin, err := policy.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Merge(policy.Source{Layer: policy.LayerBuiltIn, File: builtin}, policy.Source{Layer: policy.LayerRepoFile, Project: f.ProjectLayer}); err != nil {
		t.Errorf("uncommented starter does not validate: %v", err)
	}
	if len(f.DefineRoles) == 0 || len(f.Roles) == 0 || len(f.Agents) == 0 {
		t.Errorf("examples missing: %+v", f)
	}
}

func TestTrustAnswers(t *testing.T) {
	cli.SetStdinIsTerminal(t, true)
	for _, tt := range []struct {
		answer string
		code   int
	}{
		{"y\n", cli.ExitOK},
		{"YES\n", cli.ExitOK},
		{" yes ", cli.ExitOK},
		{"n\n", cli.ExitFailed},
		{"\n", cli.ExitFailed},
		{"", cli.ExitFailed},
		{"yep\n", cli.ExitFailed},
	} {
		cfg := setup(t, policyYAML)
		root := demoProject(t, toolRepoFile)
		code, out, errOut := runIn(tt.answer, "trust", root)
		if code != tt.code {
			t.Errorf("%q: exit %d out %q stderr %q", tt.answer, code, out, errOut)
		}
		for _, want := range []string{"project: " + demoKey, "file:    " + filepath.Join(root, repoFileName), "sha256:  ", "1 | version: 1\n2 | roles:\n3 |   readonly:\n4 |     allow: [\"./tool\"]\n", "\n\nTrust this file? [y/N] "} {
			if !strings.Contains(out, want) {
				t.Errorf("%q: output %q lacks %q", tt.answer, out, want)
			}
		}
		records := trustRecords(t, cfg)
		if trusted := len(records) == 1 && records[0].Project == demoKey; trusted != (tt.code == cli.ExitOK) {
			t.Errorf("%q: records %+v", tt.answer, records)
		}
	}
}

func TestTrustRefusals(t *testing.T) {
	cfg := setup(t, policyYAML)
	root := demoProject(t, toolRepoFile)
	cli.SetStdinIsTerminal(t, false)
	code, out, errOut := runIn("y\n", "trust", root)
	if code != cli.ExitError || out != "" || !strings.Contains(errOut, "must be run by the user in a terminal") {
		t.Errorf("not a terminal: exit %d out %q stderr %q", code, out, errOut)
	}

	cli.SetStdinIsTerminal(t, true)
	symlinked := demoProject(t, "")
	target := filepath.Join(t.TempDir(), "x.yaml")
	if err := os.WriteFile(target, []byte(toolRepoFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symlinked, repoFileName)); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"no file":      demoProject(t, ""),
		"invalid file": demoProject(t, "version: 1\nroles:\n  ghost: {allow: [x]}\n"),
		"parse error":  demoProject(t, "version: 1\nnope: 1\n"),
		"unusable":     symlinked,
	} {
		code, _, errOut := runIn("y\n", "trust", dir)
		if code != cli.ExitError || errOut == "" {
			t.Errorf("%s: exit %d stderr %q", name, code, errOut)
		}
	}
	if records := trustRecords(t, cfg); len(records) != 0 {
		t.Errorf("refusals must not record trust: %+v", records)
	}
}

func TestTrustShowsControlCharactersEscaped(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	const rightToLeftOverride = rune(0x202E)
	root := demoProject(t, "version: 1\nagents: {explorer: writer}\r# "+string(rightToLeftOverride)+"hidden\n")
	_, out, _ := runIn("n\n", "trust", root)
	if strings.ContainsAny(out, "\r"+string(rightToLeftOverride)) || !strings.Contains(out, `writer}\`+`u000D# \`+`u202Ehidden`) {
		t.Errorf("output %q", out)
	}
}

func TestTrustShowsYAMLLineBreaksEscaped(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	const lineSeparator, paragraphSeparator = rune(0x2028), rune(0x2029)
	root := demoProject(t, "version: 1 # note"+string(lineSeparator)+"agents: {explorer: unrestricted}"+string(paragraphSeparator)+"\n")
	_, out, _ := runIn("n\n", "trust", root)
	if strings.ContainsAny(out, string([]rune{lineSeparator, paragraphSeparator})) || !strings.Contains(out, `# note\`+`u2028agents: {explorer: unrestricted}\`+`u2029`) {
		t.Errorf("output %q", out)
	}
}

func TestTrustShowsNormalFileUnchanged(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	const content = "version: 1\n# a comment, with \"quotes\" and\ttabs\nroles:\n  readonly:\n    allow: [\"./tool --flag=x\"]\n"
	root := demoProject(t, content)
	_, out, _ := runIn("n\n", "trust", root)
	rule := strings.Repeat("-", 40) + "\n"
	want := "\n\n" + rule +
		"1 | version: 1\n" +
		"2 | # a comment, with \"quotes\" and\ttabs\n" +
		"3 | roles:\n" +
		"4 |   readonly:\n" +
		"5 |     allow: [\"./tool --flag=x\"]\n" +
		rule + "\nTrust this file? [y/N] "
	if !strings.Contains(out, want) {
		t.Errorf("output %q lacks %q", out, want)
	}
}

func TestTrustColorStylesOnlyGutterAndRules(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	cli.SetColor(t, false)
	_, plain, _ := runIn("n\n", "trust", root)
	cli.SetColor(t, true)
	_, colored, _ := runIn("n\n", "trust", root)
	if colored == plain || stripSGR(colored) != plain {
		t.Errorf("colored %q, plain %q", colored, plain)
	}
	for _, line := range strings.Split(toolRepoFile, "\n") {
		if line != "" && !strings.Contains(colored, " "+line+"\n") {
			t.Errorf("content line %q must be unstyled in %q", line, colored)
		}
	}
}

func TestUntrust(t *testing.T) {
	cfg := setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: exit %d stderr %q", code, errOut)
	}
	if code, out, _ := run("untrust", root); code != cli.ExitOK || !strings.Contains(out, "removed 1 trust record(s) for project "+demoKey) {
		t.Errorf("untrust: exit %d out %q", code, out)
	}
	if records := trustRecords(t, cfg); len(records) != 0 {
		t.Errorf("records left: %+v", records)
	}
	if code, out, _ := run("untrust", root); code != cli.ExitOK || !strings.Contains(out, "no trust records for project "+demoKey) {
		t.Errorf("second untrust: exit %d out %q", code, out)
	}

	if err := os.WriteFile(trust.Path(cfg), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("untrust", root); code != cli.ExitError || errOut == "" {
		t.Errorf("corrupt store: exit %d stderr %q", code, errOut)
	}
}

func TestCheckAndUntrustShowProjectKeyEscaped(t *testing.T) {
	setup(t, policyYAML)
	const escape, override = rune(0x1B), rune(0x202E)
	root := demoProject(t, "")
	origin := "[remote \"origin\"]\n\turl = git@example.com:team/a" + string(escape) + "b" + string(override) + "c/demo.git\n"
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte(origin), 0o600); err != nil {
		t.Fatal(err)
	}
	const want = `a\` + `u001Bb\` + `u202Ec`
	for _, args := range [][]string{
		{"check", "--cwd", root, "--", "ls"},
		{"untrust", root},
	} {
		_, out, _ := run(args...)
		if strings.ContainsAny(out, string([]rune{escape, override})) || !strings.Contains(out, want) {
			t.Errorf("%s: output %q lacks %q", args[0], out, want)
		}
	}
}

func TestCheckRepoFileStatus(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	check := func(root string) (int, string) {
		code, out, _ := run("check", "--agent", "explorer", "--cwd", root, "--", "./tool lint")
		return code, out
	}

	none := demoProject(t, "")
	if code, out := check(none); code != cli.ExitFailed || !strings.Contains(out, "project: "+demoKey+"\nrepo file: none\n") {
		t.Errorf("none: exit %d out %q", code, out)
	}

	root := demoProject(t, toolRepoFile)
	path := filepath.Join(root, repoFileName)
	if code, out := check(root); code != cli.ExitFailed || !strings.Contains(out, "repo file: untrusted, "+path+" is ignored; run agent-guard trust to apply it\n") {
		t.Errorf("untrusted: exit %d out %q", code, out)
	}
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: exit %d stderr %q", code, errOut)
	}
	code, out := check(root)
	if code != cli.ExitOK || !strings.Contains(out, "repo file: trusted, "+path+"\n") || !strings.Contains(out, `allowed: repo file (trusted), role readonly, rule "./tool"`) {
		t.Errorf("trusted: exit %d out %q", code, out)
	}

	unusable := demoProject(t, "")
	if err := os.Mkdir(filepath.Join(unusable, repoFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	if code, out := check(unusable); code != cli.ExitFailed || !strings.Contains(out, "repo file: unusable, "+filepath.Join(unusable, repoFileName)+" is not a regular file, so it is ignored\n") {
		t.Errorf("unusable: exit %d out %q", code, out)
	}
}

func TestTestCommandCwd(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: exit %d stderr %q", code, errOut)
	}
	t.Chdir(root)
	cases := writeCases(t, "cases:\n"+
		"  - {command: \"./tool lint\", agent: explorer, expect: deny}\n"+
		"  - {command: \"./tool lint\", agent: explorer, cwd: "+root+", expect: allow}\n"+
		"  - {command: \"./tool test\", agent: explorer, cwd: "+root+", expect: allow}\n"+
		"  - {command: \"./tool lint\", agent: explorer, cwd: "+resolvedTempDir(t)+", expect: deny}\n")
	if code, out, errOut := run("test", cases); code != cli.ExitOK || !strings.Contains(out, "4 cases, 4 passed, 0 failed") {
		t.Errorf("exit %d out %q stderr %q", code, out, errOut)
	}
}
