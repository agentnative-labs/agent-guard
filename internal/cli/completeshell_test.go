package cli_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/cli"
	"github.com/agentnative-labs/agent-guard/internal/harness"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

// bashEnv names a bash for the shell tests, for example a bash 5 on macOS where /bin/bash is 3.2.
const bashEnv = "AGENT_GUARD_TEST_BASH"

var bashShell = bashPath()

func bashPath() string {
	if path := os.Getenv(bashEnv); path != "" {
		return path
	}
	return "/bin/bash"
}

const (
	zshShell = "zsh"

	// fakeAgentGuard answers __complete agents with fixed lines, like the real binary.
	fakeAgentGuard = `#!/bin/sh
[ "$1" = __complete ] || exit 1
[ "$2" = agents ] && printf 'explorer\treadonly\nimplementer\twriter\n'
exit 0
`
	// hostileAgentGuard answers with names a shell would execute if it expanded them.
	hostileAgentGuard = `#!/bin/sh
printf '$(touch "$MARKER")\t` + "`touch \"$MARKER\"`" + `\n'
printf '%s\n' '` + "`touch \"$MARKER\"`" + `' 'x y"z' "it's" 'a b' '*' '[ab]' '-rf' '.hidden' 'x;y' '~' ''
printf 'ok.name-1\tdesc with '"'"'quote\n'
printf 'Second_2\n'
`
)

type shellEnv struct {
	dir, bin, work string
	env            []string
}

// newShellEnv writes a fake agent-guard into a temporary PATH directory; HOME and ZDOTDIR are temporary too, so no user startup file is read.
func newShellEnv(t *testing.T, binary string) shellEnv {
	t.Helper()
	dir := t.TempDir()
	bin, work := filepath.Join(dir, "bin"), filepath.Join(dir, "work")
	for _, d := range []string{bin, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "agent-guard"), []byte(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	return shellEnv{dir: dir, bin: bin, work: work, env: []string{
		"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + dir, "ZDOTDIR=" + dir, "MARKER=" + filepath.Join(dir, "ran"),
	}}
}

func (e shellEnv) ran() bool {
	_, err := os.Stat(filepath.Join(e.dir, "ran"))
	return err == nil
}

func (e shellEnv) run(t *testing.T, shell string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := exec.Command(shell, args...)
	cmd.Env, cmd.Dir = e.env, e.work
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

func lookShell(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not installed", name)
	}
	return path
}

func writeScript(t *testing.T, shell string) string {
	t.Helper()
	script, ok := cli.CompletionScript(shell)
	if !ok {
		t.Fatalf("no script for %s", shell)
	}
	return saveScript(t, shell, script)
}

func saveScript(t *testing.T, shell, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-guard."+shell)
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func lines(out string) []string {
	if out == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n")
}

// bashComplete sources the script, sets the completion variables and returns COMPREPLY.
func (e shellEnv) bashComplete(t *testing.T, script string, cword int, words ...string) []string {
	t.Helper()
	const body = `source "$0"; cword=$1; shift; COMP_WORDS=("$@"); COMP_CWORD=$cword
_agent_guard_complete
if [ ${#COMPREPLY[@]} -gt 0 ]; then printf '%s\n' "${COMPREPLY[@]}"; fi`
	out, errOut, err := e.run(t, bashShell, append([]string{"-c", body, script, strconv.Itoa(cword)}, words...)...)
	if err != nil || errOut != "" {
		t.Fatalf("%q: %v %q", words, err, errOut)
	}
	return lines(out)
}

// zshComplete runs _agent_guard with stubs for the completion builtins: _describe prints the items of its array argument, _files prints its arguments.
func (e shellEnv) zshComplete(t *testing.T, script string, current int, words ...string) []string {
	t.Helper()
	body := fmt.Sprintf(`source "$0"
_describe() { while [[ $1 == -* ]]; do [[ $1 == -t ]] && shift; shift; done; print -rl -- "${(@P)2}"; }
_files() { print -r -- "files $*"; }
words=("$@"); CURRENT=%d
_agent_guard`, current)
	out, errOut, err := e.run(t, zshShell, append([]string{"-f", "-c", body, script}, words...)...)
	if err != nil || errOut != "" {
		t.Fatalf("%q: %v %q", words, err, errOut)
	}
	return lines(out)
}

func TestCompletionScriptSyntax(t *testing.T) {
	for shell, bin := range map[string]string{"bash": bashShell, "zsh": zshShell} {
		t.Run(shell, func(t *testing.T) {
			path := lookShell(t, bin)
			if out, err := exec.Command(path, "-n", writeScript(t, shell)).CombinedOutput(); err != nil {
				t.Errorf("%s -n: %v\n%s", shell, err, out)
			}
		})
	}
}

func TestBashCompletionBehaviour(t *testing.T) {
	lookShell(t, bashShell)
	e := newShellEnv(t, fakeAgentGuard)
	out, _, _ := e.run(t, bashShell, "-c", `echo "$BASH_VERSION"`)
	t.Logf("bash %s (%s)", strings.TrimSpace(out), bashShell)
	if err := os.WriteFile(filepath.Join(e.work, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	script := writeScript(t, "bash")
	agents := []string{"explorer", "implementer"}
	tests := []struct {
		name  string
		cword int
		words []string
		want  []string
	}{
		{"first word", 1, []string{"agent-guard", ""}, cli.CompletionCommands()},
		{"first word prefix", 1, []string{"agent-guard", "ins"}, []string{"install"}},
		{"install flags", 2, []string{"agent-guard", "install", "--"}, []string{"--harness", "--agent", "--yes", "--print"}},
		{"flag prefix", 2, []string{"agent-guard", "path", "--d"}, []string{"--dir"}},
		{"single dash offers nothing", 2, []string{"agent-guard", "path", "-d"}, nil},
		{"harness names", 3, []string{"agent-guard", "install", "--harness", ""}, harness.Names()},
		{"hook harnesses", 2, []string{"agent-guard", "hook", ""}, hook.Harnesses()},
		{"hook agent", 4, []string{"agent-guard", "hook", "claude", "--agent", ""}, agents},
		{"export harness", 2, []string{"agent-guard", "export", ""}, []string{"opencode"}},
		{"check agent", 3, []string{"agent-guard", "check", "--agent", ""}, agents},
		{"check agent prefix", 3, []string{"agent-guard", "check", "--agent", "im"}, []string{"implementer"}},
		{"completion shells", 2, []string{"agent-guard", "completion", ""}, []string{"zsh", "bash"}},
		{"positional taken", 3, []string{"agent-guard", "completion", "zsh", ""}, nil},
		{"after terminator only files", 5, []string{"agent-guard", "check", "--agent", "x", "--", ""}, []string{"notes.txt"}},
		{"terminator then files", 5, []string{"agent-guard", "check", "--agent", "x", "--", "no"}, []string{"notes.txt"}},
		{"test file", 2, []string{"agent-guard", "test", "no"}, []string{"notes.txt"}},
		{"command without arguments", 2, []string{"agent-guard", "edit", ""}, nil},
		{"unknown command", 2, []string{"agent-guard", "nope", ""}, nil},
		{"binary outside PATH", 3, []string{filepath.Join(e.bin, "agent-guard"), "check", "--agent", ""}, agents},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.bashComplete(t, script, tt.cword, tt.words...); !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBashCompletionLoadsThroughEval(t *testing.T) {
	lookShell(t, bashShell)
	e := newShellEnv(t, fakeAgentGuard)
	out, errOut, err := e.run(t, bashShell, "-c", `eval "$(cat "$0")"; type -t _agent_guard_complete`, writeScript(t, "bash"))
	if err != nil || errOut != "" || strings.TrimSpace(out) != "function" {
		t.Fatalf("%v stdout %q stderr %q", err, out, errOut)
	}
}

// File names in a cloned repository are attacker controlled and reach the command line, so the escape path must quote them.
// Outside a running completion compopt fails (bash 4+) or is absent (bash 3.2), so the script escapes by itself on every bash.
func TestBashFileCandidatesAreEscaped(t *testing.T) {
	lookShell(t, bashShell)
	e := newShellEnv(t, fakeAgentGuard)
	for _, name := range []string{"$(touch pwned)", "sp ace", "[ab]"} {
		if err := os.Mkdir(filepath.Join(e.work, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.work, "a b.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	script := writeScript(t, "bash")
	dirs := []string{`\$\(touch\ pwned\)/`, `sp\ ace/`, `\[ab\]/`}
	tests := []struct {
		name  string
		words []string
		want  []string
	}{
		{"directory argument", []string{"agent-guard", "init", ""}, dirs},
		{"file argument", []string{"agent-guard", "test", ""}, append([]string{`a\ b.txt`}, dirs...)},
		{"backslash typed", []string{"agent-guard", "init", `sp\ a`}, []string{`sp\ ace/`}},
		{"double quote typed", []string{"agent-guard", "init", `"sp a`}, []string{`sp\ ace/`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := e.bashComplete(t, script, 2, tt.words...)
			slices.Sort(got)
			want := slices.Clone(tt.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
			if _, err := os.Stat(filepath.Join(e.work, "pwned")); err == nil {
				t.Fatal("a file name was executed")
			}
		})
	}
}

// Without compopt (bash 3.2) the script registers with -o nospace and adds the space itself, except after a directory.
func TestBashWithoutCompoptKeepsDirectoriesOpen(t *testing.T) {
	lookShell(t, bashShell)
	e := newShellEnv(t, fakeAgentGuard)
	if err := os.Mkdir(filepath.Join(e.work, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	const body = `enable -n compopt 2>/dev/null; source "$0"; complete -p agent-guard
COMP_WORDS=(agent-guard ins); COMP_CWORD=1; _agent_guard_entry; printf '[%s]\n' "${COMPREPLY[@]}"
COMP_WORDS=(agent-guard init su); COMP_CWORD=2; _agent_guard_entry; printf '[%s]\n' "${COMPREPLY[@]}"`
	out, errOut, err := e.run(t, bashShell, "-c", body, writeScript(t, "bash"))
	want := "complete -o nospace -F _agent_guard_entry agent-guard\n[install ]\n[sub/]\n"
	if err != nil || errOut != "" || out != want {
		t.Fatalf("%v stdout %q stderr %q, want %q", err, out, errOut, want)
	}
}

func TestZshCompletionBehaviour(t *testing.T) {
	lookShell(t, zshShell)
	e := newShellEnv(t, fakeAgentGuard)
	script := writeScript(t, "zsh")
	agents := []string{"explorer:readonly", "implementer:writer"}
	tests := []struct {
		name    string
		current int
		words   []string
		want    []string
	}{
		{"install flags", 3, []string{"agent-guard", "install", "--"}, []string{
			"--harness:harness to set up", "--agent:role identity for harnesses without one",
			"--yes:apply without asking", "--print:print the snippet instead of writing it",
		}},
		{"harness names", 4, []string{"agent-guard", "install", "--harness", ""}, harness.Names()},
		{"hook harnesses", 3, []string{"agent-guard", "hook", ""}, hook.Harnesses()},
		{"check agent", 4, []string{"agent-guard", "check", "--agent", ""}, agents},
		{"completion shells", 3, []string{"agent-guard", "completion", ""}, []string{"zsh", "bash"}},
		{"positional taken", 4, []string{"agent-guard", "completion", "zsh", ""}, nil},
		{"directory flag", 4, []string{"agent-guard", "check", "--cwd", ""}, []string{"files -/"}},
		{"after terminator", 6, []string{"agent-guard", "check", "--agent", "x", "--", ""}, []string{"files "}},
		{"command without arguments", 3, []string{"agent-guard", "edit", ""}, nil},
		{"unknown command", 3, []string{"agent-guard", "nope", ""}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.zshComplete(t, script, tt.current, tt.words...); !slices.Equal(got, tt.want) {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
	t.Run("commands carry descriptions", func(t *testing.T) {
		got := e.zshComplete(t, script, 2, "agent-guard", "")
		for _, want := range []string{"version:print the version (also --version)", "completion:print a shell completion script (zsh or bash)"} {
			if !slices.Contains(got, want) {
				t.Errorf("%q missing from %q", want, got)
			}
		}
		if len(got) != len(cli.CompletionCommands()) {
			t.Errorf("got %d commands, want %d", len(got), len(cli.CompletionCommands()))
		}
	})
}

func TestZshCompletionLoads(t *testing.T) {
	zsh := lookShell(t, zshShell)
	e := newShellEnv(t, fakeAgentGuard)
	script := writeScript(t, "zsh")
	out, errOut, err := e.run(t, zsh, "-f", "-c", `source "$0"`, script)
	if err != nil || out != "" || errOut != "" {
		t.Fatalf("source without compinit: %v stdout %q stderr %q", err, out, errOut)
	}
	const body = `autoload -U compinit; compinit -u -d "$1"; source <(cat "$0"); print -r -- ${_comps[agent-guard]}`
	out, errOut, err = e.run(t, zsh, "-f", "-c", body, script, filepath.Join(e.dir, "zcompdump"))
	if err != nil || errOut != "" || out != "_agent_guard\n" {
		t.Fatalf("after compinit: %v stdout %q stderr %q", err, out, errOut)
	}
}

// The agent names come from the binary: a hostile one is dropped and never executed, a plain one stays.
func TestCompletionNeverExecutesCandidates(t *testing.T) {
	t.Run("bash", func(t *testing.T) {
		lookShell(t, bashShell)
		e := newShellEnv(t, hostileAgentGuard)
		got := e.bashComplete(t, writeScript(t, "bash"), 3, "agent-guard", "check", "--agent", "")
		if e.ran() || !slices.Equal(got, []string{"ok.name-1", "Second_2"}) {
			t.Fatalf("ran %v, got %q", e.ran(), got)
		}
	})
	t.Run("zsh", func(t *testing.T) {
		lookShell(t, zshShell)
		e := newShellEnv(t, hostileAgentGuard)
		got := e.zshComplete(t, writeScript(t, "zsh"), 4, "agent-guard", "check", "--agent", "")
		want := []string{"ok.name-1:desc with 'quote", "Second_2"}
		if e.ran() || !slices.Equal(got, want) {
			t.Fatalf("ran %v, got %q, want %q", e.ran(), got, want)
		}
	})
}

// A table text with quotes, $( ) and backticks must stay data in the generated script.
func TestGeneratedScriptQuotesTableTexts(t *testing.T) {
	const (
		command  = "x'; touch \"$MARKER\"; '"
		flagName = "f$(touch \"$MARKER\")"
		help     = "it's `touch \"$MARKER\"` $(touch \"$MARKER\")"
		value    = "v'$(touch \"$MARKER\")"
	)
	values := []string{value, "plain"}
	for shell, bin := range map[string]string{"bash": bashShell, "zsh": zshShell} {
		t.Run(shell, func(t *testing.T) {
			path := lookShell(t, bin)
			script, ok := cli.HostileScript(shell, command, flagName, help, values)
			if !ok {
				t.Fatal("no script")
			}
			file := saveScript(t, shell, script)
			if out, err := exec.Command(path, "-n", file).CombinedOutput(); err != nil {
				t.Fatalf("%s -n: %v\n%s", shell, err, out)
			}
			e := newShellEnv(t, fakeAgentGuard)
			var first, flags, vals []string
			if shell == "bash" {
				first = e.bashComplete(t, file, 1, "agent-guard", "")
				flags = e.bashComplete(t, file, 2, "agent-guard", command, "--")
				vals = e.bashComplete(t, file, 2, "agent-guard", command, "")
			} else {
				first = e.zshComplete(t, file, 2, "agent-guard", "")
				flags = e.zshComplete(t, file, 3, "agent-guard", command, "--")
				vals = e.zshComplete(t, file, 3, "agent-guard", command, "")
			}
			wantFlag := "--" + flagName
			if shell == "zsh" {
				wantFlag += ":" + help
			}
			if e.ran() || !slices.Equal(first, []string{command}) || !slices.Equal(flags, []string{wantFlag}) || !slices.Equal(vals, values) {
				t.Fatalf("ran %v, first %q, flags %q, values %q", e.ran(), first, flags, vals)
			}
		})
	}
}
