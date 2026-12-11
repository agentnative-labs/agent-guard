<<<<<<< HEAD
package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/cli"
)

func runBoth(t *testing.T, stdin string, args ...string) (on, off string) {
	t.Helper()
	return colored(t, stdin, args...)
}

func TestCheckRepoFileStatusWordsAreStyledByMeaning(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	check := func(root string) string {
		cli.SetColor(t, true)
		_, out, _ := run("check", "--agent", "explorer", "--cwd", root, "--", "./tool lint")
		return out
	}

	if out := check(demoProject(t, "")); !strings.Contains(out, muted("repo file:")+" "+muted("none")+"\n") {
		t.Errorf("none: %q", out)
	}

	root := demoProject(t, toolRepoFile)
	if out := check(root); !strings.Contains(out, muted("repo file:")+" "+sgrYellow+"untrusted"+sgrReset+", ") {
		t.Errorf("untrusted: %q", out)
	}
	cli.SetColor(t, false)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: %q", errOut)
	}
	if out := check(root); !strings.Contains(out, muted("repo file:")+" "+sgrGreen+"trusted"+sgrReset+", ") {
		t.Errorf("trusted: %q", out)
	}

	unusable := demoProject(t, "")
	if err := os.Mkdir(filepath.Join(unusable, repoFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	out := check(unusable)
	if !strings.Contains(out, muted("repo file:")+" "+sgrRed+"unusable"+sgrReset+", ") {
		t.Errorf("unusable: %q", out)
	}
	if !strings.Contains(out, muted("project:")+" "+demoKey+"\n") {
		t.Errorf("project label: %q", out)
	}
}

func TestErrorLabelIsStyledAsFailure(t *testing.T) {
	setup(t, policyYAML)
	cli.SetColor(t, true)
	var out, errOut bytes.Buffer
	code := cli.Run([]string{"check", "--cwd", t.TempDir(), "--"}, strings.NewReader(""), &out, &errOut)
	if code != cli.ExitError {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(errOut.String(), sgrRed+"check:"+sgrReset+" missing COMMAND after --\n") {
		t.Errorf("stderr %q", errOut.String())
	}
	cli.SetColor(t, false)
	errOut.Reset()
	cli.Run([]string{"check", "--cwd", t.TempDir(), "--"}, strings.NewReader(""), &out, &errOut)
	if !strings.HasPrefix(errOut.String(), "check: missing COMMAND after --\n") || strings.Contains(errOut.String(), escape) {
		t.Errorf("plain stderr %q", errOut.String())
	}
}

func TestPolicyErrorLabelIsStyled(t *testing.T) {
	setup(t, "version: 1\nnope: 1\n")
	cli.SetColor(t, true)
	_, _, errOut := run("check", "--cwd", t.TempDir(), "--", "ls")
	if !strings.HasPrefix(errOut, sgrRed+"policy error:"+sgrReset+" ") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestStarterNoticeIsStyled(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("HOME", cfg)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	cli.SetColor(t, true)
	_, _, errOut := run("check", "--cwd", t.TempDir(), "--", "ls")
	path := filepath.Join(cfg, "agent-guard", "policy.yaml")
	want := muted("agent-guard: created starter policy at ") + sgrBold + path + sgrReset + "\n"
	if !strings.Contains(errOut, want) {
		t.Errorf("stderr %q lacks %q", errOut, want)
	}
}

func TestInitAndUntrustStyles(t *testing.T) {
	cfg := setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, "")
	cli.SetColor(t, true)
	_, out, _ := run("init", root)
	path := filepath.Join(root, repoFileName)
	if !strings.HasPrefix(out, sgrGreen+"created"+sgrReset+" "+sgrBold+path+sgrReset+"\n"+sgrMuted+"It is not applied yet") {
		t.Errorf("init %q", out)
	}

	cli.SetColor(t, false)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: %q", errOut)
	}
	_ = cfg
	cli.SetColor(t, true)
	_, out, _ = run("untrust", root)
	if want := sgrGreen + "removed" + sgrReset + " 1 trust record(s) for project " + sgrBold + demoKey + sgrReset + "\n"; out != want {
		t.Errorf("untrust %q want %q", out, want)
	}
	_, out, _ = run("untrust", root)
	if want := muted("no trust records for project ") + sgrBold + demoKey + sgrReset + "\n"; out != want {
		t.Errorf("untrust none %q want %q", out, want)
	}
}

func TestTrustResultColor(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	on, _ := colored(t, "y\n", "trust", root)
	if !strings.Contains(on, sgrGreen+"trusted"+sgrReset+" "+sgrBold) {
		t.Errorf("trust %q", on)
	}
}

func TestFailingTestCaseDetailsAreReadable(t *testing.T) {
	setup(t, policyYAML)
	cases := writeCases(t, "cases:\n  - {command: \"rm x\", agent: explorer, expect: allow}\n")
	on, off := runBoth(t, "", "test", cases)
	if stripSGR(on) != off {
		t.Fatalf("on %q off %q", on, off)
	}
	for _, want := range []string{sgrRed + "FAIL" + sgrReset + " " + muted("command"), muted("agent"), muted("expected"), muted("got"), sgrRed + "1 failed" + sgrReset} {
		if !strings.Contains(on, want) {
			t.Errorf("output lacks %q: %q", want, on)
		}
	}
}

func TestCommandsColorStripsToPlain(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	for _, args := range [][]string{
		{"check", "--cwd", root, "--", "ls"},
		{"untrust", root},
		{"detect"},
	} {
		on, off := colored(t, "", args...)
		if !strings.Contains(on, escape) || stripSGR(on) != off {
			t.Errorf("%v: on %q off %q", args, on, off)
		}
	}
	newClaudeHost(t).detectAll(t)
	on, off := colored(t, "", "install", "--harness", "codex", "--agent", "implementer")
	if !strings.Contains(on, escape) || stripSGR(on) != off || !strings.Contains(stripSGR(on), "agent: implementer") {
		t.Errorf("install plan: on %q off %q", on, off)
	}
}
||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
=======
package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/cli"
)

func TestCheckRepoFileStatusWordsAreStyledByMeaning(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	check := func(root string) string {
		cli.SetColor(t, true)
		_, out, _ := run("check", "--agent", "explorer", "--cwd", root, "--", "./tool lint")
		return out
	}

	if out := check(demoProject(t, "")); !strings.Contains(out, muted("repo file:")+" "+muted("none")+"\n") {
		t.Errorf("none: %q", out)
	}

	root := demoProject(t, toolRepoFile)
	if out := check(root); !strings.Contains(out, muted("repo file:")+" "+sgrYellow+"untrusted"+sgrReset+", ") {
		t.Errorf("untrusted: %q", out)
	}
	cli.SetColor(t, false)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: %q", errOut)
	}
	if out := check(root); !strings.Contains(out, muted("repo file:")+" "+sgrGreen+"trusted"+sgrReset+", ") {
		t.Errorf("trusted: %q", out)
	}

	unusable := demoProject(t, "")
	if err := os.Mkdir(filepath.Join(unusable, repoFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	out := check(unusable)
	if !strings.Contains(out, muted("repo file:")+" "+sgrRed+"unusable"+sgrReset+", ") {
		t.Errorf("unusable: %q", out)
	}
	if !strings.Contains(out, muted("project:")+" "+demoKey+"\n") {
		t.Errorf("project label: %q", out)
	}
}

func TestErrorLabelIsStyledAsFailure(t *testing.T) {
	setup(t, policyYAML)
	cli.SetColor(t, true)
	var out, errOut bytes.Buffer
	code := cli.Run([]string{"check", "--cwd", t.TempDir(), "--"}, strings.NewReader(""), &out, &errOut)
	if code != cli.ExitError {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(errOut.String(), sgrRed+"check:"+sgrReset+" missing COMMAND after --\n") {
		t.Errorf("stderr %q", errOut.String())
	}
	cli.SetColor(t, false)
	errOut.Reset()
	cli.Run([]string{"check", "--cwd", t.TempDir(), "--"}, strings.NewReader(""), &out, &errOut)
	if !strings.HasPrefix(errOut.String(), "check: missing COMMAND after --\n") || strings.Contains(errOut.String(), escape) {
		t.Errorf("plain stderr %q", errOut.String())
	}
}

func TestPolicyErrorLabelIsStyled(t *testing.T) {
	setup(t, "version: 1\nnope: 1\n")
	cli.SetColor(t, true)
	_, _, errOut := run("check", "--cwd", t.TempDir(), "--", "ls")
	if !strings.HasPrefix(errOut, sgrRed+"policy error:"+sgrReset+" ") {
		t.Errorf("stderr %q", errOut)
	}
}

func TestStarterNoticeIsStyled(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("HOME", cfg)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	cli.SetColor(t, true)
	_, _, errOut := run("check", "--cwd", t.TempDir(), "--", "ls")
	path := filepath.Join(cfg, "agent-guard", "policy.yaml")
	want := muted("agent-guard: created starter policy at ") + sgrBold + path + sgrReset + "\n"
	if !strings.Contains(errOut, want) {
		t.Errorf("stderr %q lacks %q", errOut, want)
	}
}

func TestInitAndUntrustStyles(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, "")
	cli.SetColor(t, true)
	_, out, _ := run("init", root)
	path := filepath.Join(root, repoFileName)
	if !strings.HasPrefix(out, sgrGreen+"created"+sgrReset+" "+sgrBold+path+sgrReset+"\n"+sgrMuted+"It is not applied yet") {
		t.Errorf("init %q", out)
	}

	cli.SetColor(t, false)
	if code, _, errOut := runIn("y\n", "trust", root); code != cli.ExitOK {
		t.Fatalf("trust: %q", errOut)
	}
	cli.SetColor(t, true)
	_, out, _ = run("untrust", root)
	if want := sgrGreen + "removed" + sgrReset + " 1 trust record(s) for project " + sgrBold + demoKey + sgrReset + "\n"; out != want {
		t.Errorf("untrust %q want %q", out, want)
	}
	_, out, _ = run("untrust", root)
	if want := muted("no trust records for project ") + sgrBold + demoKey + sgrReset + "\n"; out != want {
		t.Errorf("untrust none %q want %q", out, want)
	}
}

func TestTrustResultColor(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	on, _ := colored(t, "y\n", "trust", root)
	if !strings.Contains(on, sgrGreen+"trusted"+sgrReset+" "+sgrBold) {
		t.Errorf("trust %q", on)
	}
}

func TestFailingTestCaseDetailsAreReadable(t *testing.T) {
	setup(t, policyYAML)
	cases := writeCases(t, "cases:\n  - {command: \"rm x\", agent: explorer, expect: allow}\n")
	on, off := colored(t, "", "test", cases)
	if stripSGR(on) != off {
		t.Fatalf("on %q off %q", on, off)
	}
	for _, want := range []string{sgrRed + "FAIL" + sgrReset + " " + muted("command"), muted("agent"), muted("expected"), muted("got"), sgrRed + "1 failed" + sgrReset} {
		if !strings.Contains(on, want) {
			t.Errorf("output lacks %q: %q", want, on)
		}
	}
}

func TestCommandsColorStripsToPlain(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, toolRepoFile)
	for _, args := range [][]string{
		{"check", "--cwd", root, "--", "ls"},
		{"untrust", root},
		{"detect"},
	} {
		on, off := colored(t, "", args...)
		if !strings.Contains(on, escape) || stripSGR(on) != off {
			t.Errorf("%v: on %q off %q", args, on, off)
		}
	}
	newClaudeHost(t).detectAll(t)
	on, off := colored(t, "", "install", "--harness", "codex", "--agent", "implementer")
	if !strings.Contains(on, escape) || stripSGR(on) != off || !strings.Contains(stripSGR(on), "agent: implementer") {
		t.Errorf("install plan: on %q off %q", on, off)
	}
}
>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
