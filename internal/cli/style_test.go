package cli_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
)

const escape = "\x1b"

var sgrSequence = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripSGR(s string) string {
	return sgrSequence.ReplaceAllString(s, "")
}

// colored runs a command with the color decision forced on and again forced off.
func colored(t *testing.T, stdin string, args ...string) (onOut, offOut string) {
	t.Helper()
	cli.SetColor(t, true)
	_, onOut, _ = runIn(stdin, args...)
	cli.SetColor(t, false)
	_, offOut, _ = runIn(stdin, args...)
	return onOut, offOut
}

func TestCheckOutputIsUnchangedWithoutColor(t *testing.T) {
	setup(t, policyYAML)
	dir := resolvedTempDir(t)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"check", "--agent", "explorer", "--cwd", dir, "--", "git diff --stat | head -5"},
			"allowed (agent explorer, role readonly)\n" +
				"project: %s\n" +
				"repo file: none\n" +
				"allowed: built-in, role readonly, rule \"git: read-only\"\n" +
				"allowed: built-in, role readonly, rule \"head\"\n"},
		{[]string{"check", "--agent", "explorer", "--cwd", dir, "--", "bash -c 'ls; rm x'"},
			"denied (agent explorer, role readonly)\n" +
				"project: %s\n" +
				"repo file: none\n" +
				"allowed: built-in, role readonly, rule \"ls\"\n" +
				"denied: role readonly, command \"rm x\": \"rm\" is not in this role's allowlist. For reads, use an allowlisted read command; for file changes, delegate to a writer agent.\n"},
		{[]string{"check", "--cwd", dir, "--", "git", "-C", ".", "push"},
			"denied (agent none, role unrestricted)\n" +
				"project: %s\n" +
				"repo file: none\n" +
				"denied: role unrestricted, command \"git -C . push\": matches the deny_always entry \"git push\" (global policy). This is blocked for every role; do not retry it, ask the user to run it.\n"},
	}
	cli.SetColor(t, false)
	for _, tt := range tests {
		_, out, _ := run(tt.args...)
		if want := fmt.Sprintf(tt.want, dir); out != want {
			t.Errorf("%v:\n%q\nwant\n%q", tt.args, out, want)
		}
	}
}

const (
	pinnedPolicy = "version: 1\ndeny_always: [\"git push\"]\nprotected_paths: [\"~/.vault\"]\nagents:\n  explorer: readonly\n" +
		"roles:\n  readonly:\n    deny: [\"cat .env\"]\n"
	pinnedGuidance = "For reads, use an allowlisted read command; for file changes, delegate to a writer agent."
	pinnedFloor    = "This is blocked for every role; do not retry it, ask the user to run it."
	pinnedProtect  = "Do not retry it and do not look for another way to read this path; ask the user."
)

// The expectations were copied from the output before the cause and advice split, not derived from the code.
func TestCheckOutputIsPinnedPerReason(t *testing.T) {
	setup(t, pinnedPolicy)
	t.Setenv("HOME", t.TempDir())
	dir := resolvedTempDir(t)
	tests := []struct {
		name, command, want string
	}{
		{"protected path", "cat ~/.vault/k",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, protected path \"~/.vault/k\": the command touches a protected path (global policy protected_paths ~/.vault). " + pinnedProtect + "\n" +
				"allowed: built-in, role readonly, rule \"cat\"\n"},
		{"role deny entry", "cat .env",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"cat .env\": matches the deny entry \"cat .env\" (global policy). " + pinnedGuidance + "\n"},
		{"non-literal command name", "$X ls",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"$X ls\": the command name \"$X\" is built by a shell expansion and cannot be checked; write the command name literally. " + pinnedGuidance + "\n"},
		{"environment prefix", "FOO=1 ls",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"ls\": the environment prefix sets FOO; environment prefixes can change what a command executes, so drop the prefix. " + pinnedGuidance + "\n"},
		{"substitution", "echo $(ls)",
			"denied (agent explorer, role readonly)\n" +
				"allowed: built-in, role readonly, rule \"echo\"\n" +
				"allowed: built-in, role readonly, rule \"ls\"\n" +
				"denied: role readonly, substitution \"$(ls)\": command or process substitution (a backtick, `$(`, `<(` or `>(` outside single quotes) runs a command; put literal backticks and `$` inside single quotes. " + pinnedGuidance + "\n"},
		{"redirect", "ls > out.txt",
			"denied (agent explorer, role readonly)\n" +
				"allowed: built-in, role readonly, rule \"ls\"\n" +
				"denied: role readonly, redirect \"> out.txt\": output redirection to a file (only >/dev/null, >&N and input redirection are allowed). " + pinnedGuidance + "\n"},
		{"rule reason", "sed -i s/a/b/ f",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"sed -i s/a/b/ f\": sed was blocked: sed is only allowed as `sed -n SCRIPT [files]` with a line-range print script such as `1,20p` or `$p`; other scripts and `-i` can write files or run commands. " + pinnedGuidance + "\n"},
		{"xargs inner denial", "fd . | xargs rm",
			"denied (agent explorer, role readonly)\n" +
				"allowed: built-in, role readonly, rule \"fd: no-exec\"\n" +
				"denied: role readonly, command \"xargs rm\": xargs was blocked: the command run by xargs is denied: \"rm\" is not in this role's allowlist. " + pinnedGuidance + ". " + pinnedGuidance + "\n"},
		{"xargs inner deny entry", "xargs cat .env",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"xargs cat .env\": xargs was blocked: the command run by xargs is denied: matches the deny entry \"cat .env\" (global policy). " + pinnedGuidance + ". " + pinnedGuidance + "\n"},
		{"deny_always", "git push",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"git push\": matches the deny_always entry \"git push\" (global policy). " + pinnedFloor + "\n"},
		{"deny_always through xargs", "xargs git push",
			"denied (agent explorer, role readonly)\n" +
				"denied: role readonly, command \"xargs git push\": matches the deny_always entry \"git push\" (global policy). " + pinnedFloor + "\n"},
	}
	cli.SetColor(t, false)
	for _, tt := range tests {
		_, out, _ := run("check", "--agent", "explorer", "--cwd", dir, "--", tt.command)
		want := "project: " + dir + "\nrepo file: none\n"
		head, rest, _ := strings.Cut(tt.want, "\n")
		if got := head + "\n" + want + rest; out != got {
			t.Errorf("%s:\n%q\nwant\n%q", tt.name, out, got)
		}
	}
}

func TestCheckColor(t *testing.T) {
	setup(t, policyYAML)
	dir := resolvedTempDir(t)
	args := []string{"check", "--agent", "explorer", "--cwd", dir, "--", "bash -c 'ls; rm x'"}
	on, off := colored(t, "", args...)
	if !strings.Contains(on, escape) || strings.Contains(off, escape) {
		t.Fatalf("escapes on %q off %q", on, off)
	}
	if stripSGR(on) != off {
		t.Errorf("stripped %q differs from plain %q", stripSGR(on), off)
	}
	for _, line := range strings.Split(strings.TrimSuffix(on, "\n"), "\n") {
		plain := stripSGR(line)
		styled := strings.HasPrefix(line, escape)
		isVerdict := strings.HasPrefix(plain, "allowed") || strings.HasPrefix(plain, "denied")
		isLabel := strings.HasPrefix(plain, "project:") || strings.HasPrefix(plain, "repo file:")
		if styled != (isVerdict || isLabel) {
			t.Errorf("line %q: styled %v, verdict line %v, label line %v", line, styled, isVerdict, isLabel)
		}
	}
}

func TestDoctorColor(t *testing.T) {
	h := newClaudeHost(t)
	h.detectAll(t)
	if code, _, errOut := run("install", "--yes"); code != cli.ExitOK {
		t.Fatalf("install: %q", errOut)
	}
	on, off := colored(t, "", "doctor")
	if !strings.Contains(on, escape) || strings.Contains(off, escape) || stripSGR(on) != off {
		t.Errorf("on %q off %q", on, off)
	}
}

const outdatedOwnEntry = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agent-guard hook claude","timeout":99}]}]}}`

func TestInstallPlanLayoutAndColor(t *testing.T) {
	h := newClaudeHost(t)
	h.write(t, outdatedOwnEntry)
	cli.SetStdinIsTerminal(t, true)
	on, off := colored(t, "n\n", "install", "--harness", "claude")
	if !strings.Contains(on, escape) || strings.Contains(off, escape) || stripSGR(on) != off {
		t.Errorf("on %q off %q", on, off)
	}
	lines := strings.Split(off, "\n")
	if lines[0] != "claude  "+h.settings {
		t.Errorf("heading %q", lines[0])
	}
	var removed, added int
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "    - "):
			removed++
		case strings.HasPrefix(l, "    + "):
			added++
		}
	}
	for _, want := range []string{"  update hook:\n", "    - {\n", "    -   \"timeout\": 99\n", "    +   \"timeout\": 10,\n", "    + {\n", "\n\nApply these changes? [y/N] not applied\n"} {
		if !strings.Contains(off, want) {
			t.Errorf("plan lacks %q:\n%s", want, off)
		}
	}
	if removed < 2 || added < 2 {
		t.Errorf("want multi-line - and + blocks, got %d and %d:\n%s", removed, added, off)
	}
}

func TestInstallResultLines(t *testing.T) {
	h := newClaudeHost(t)
	h.detectAll(t)
	code, out, _ := run("install", "--yes", "--agent", "implementer")
	if code != cli.ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"\nwrote " + h.settings + "\nbackup: none (new file)\n", "\nwrote " + h.piFile() + "\n", "\ncodex: note: ", "\npi: note: "} {
		if !strings.Contains(out, want) {
			t.Errorf("out lacks %q:\n%s", want, out)
		}
	}
}

func TestHookStderrNeverStyled(t *testing.T) {
	setup(t, policyYAML)
	cli.SetColor(t, true)
	const payload = `{"tool_name":"Bash","tool_input":{"command":"git push"}}`
	for _, harness := range []string{"claude", "codex"} {
		_, out, errOut := runIn(payload, "hook", harness)
		if out == "" && errOut == "" {
			t.Fatalf("%s: expected a block", harness)
		}
		if strings.Contains(out, escape) || strings.Contains(errOut, escape) {
			t.Errorf("%s: hook output styled: stdout %q stderr %q", harness, out, errOut)
		}
	}
}

func TestMachineOutputsIgnoreColor(t *testing.T) {
	setup(t, policyYAML)
	dir := t.TempDir()
	on, off := colored(t, "", "export", "opencode", "--cwd", dir)
	if on == "" || on != off {
		t.Errorf("export differs with color: %q vs %q", on, off)
	}

	newClaudeHost(t)
	for _, name := range []string{"claude", "codex", "pi"} {
		on, off := colored(t, "", "install", "--print", "--harness", name)
		if on == "" || on != off || strings.Contains(on, escape) {
			t.Errorf("install --print %s differs with color: %q vs %q", name, on, off)
		}
	}
}

func TestOtherCommandsColor(t *testing.T) {
	setup(t, policyYAML)
	cases := writeCases(t, "cases:\n  - {command: \"rm x\", agent: explorer, expect: allow}\n")
	for _, args := range [][]string{{"version"}, {"test", cases}} {
		on, off := colored(t, "", args...)
		if !strings.Contains(on, escape) || strings.Contains(off, escape) || stripSGR(on) != off {
			t.Errorf("%v: on %q off %q", args, on, off)
		}
	}
}

func TestInitColor(t *testing.T) {
	setup(t, policyYAML)
	cli.SetColor(t, true)
	_, on, _ := run("init", demoProject(t, ""))
	cli.SetColor(t, false)
	_, off, _ := run("init", demoProject(t, ""))
	if !strings.Contains(on, escape) || strings.Contains(off, escape) || !strings.HasPrefix(stripSGR(on), "created ") {
		t.Errorf("on %q off %q", on, off)
	}
}
