package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/semiherdogan/agent-guard/internal/harness"
	"github.com/semiherdogan/agent-guard/internal/policy"
)

const (
	envVisual = "VISUAL"
	envEditor = "EDITOR"

	editorExample = `export EDITOR="code --wait"`

	editorStatusFmt = "editor exited with status %d"
	validLabel      = "policy is valid"
	invalidWarning  = "every hook call is blocked until the file is fixed; run agent-guard edit to open it again"
	unchangedHint   = "the file did not change; the editor may have returned before saving, in which case the editor command needs a wait flag (for example code --wait)"
)

// editorRunner starts argv directly with the given streams and returns the editor's exit status; the error is set when it could not be started.
type editorRunner func(argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error)

// runEditor is a variable so tests never start a real editor.
var runEditor editorRunner = func(argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return ExitOK, err
}

// fileStamp is what two stat calls can tell about a file.
type fileStamp struct {
	exists bool
	size   int64
	mtime  time.Time
}

func stampOf(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{exists: true, size: info.Size(), mtime: info.ModTime()}
}

func (s fileStamp) equal(o fileStamp) bool {
	return s.exists == o.exists && s.size == o.size && s.mtime.Equal(o.mtime)
}

// editorCommand returns the words of the first of VISUAL and EDITOR that is not blank.
func editorCommand() (words []string, set bool, err error) {
	for _, name := range []string{envVisual, envEditor} {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			continue
		}
		words, ok := harness.SplitWords(value)
		if !ok || len(words) == 0 {
			return nil, true, errors.New(name + " is not a plain command: use words and quotes only, without shell operators or expansions")
		}
		program, err := expandProgramTilde(words[0])
		if err != nil {
			return nil, true, fmt.Errorf("%s: %w", name, err)
		}
		words[0] = program
		return words, true, nil
	}
	return nil, false, nil
}

// expandProgramTilde expands a leading `~/`; left as is, Go would run `~/...` relative to the current directory, which may be an untrusted checkout.
func expandProgramTilde(program string) (string, error) {
	if rest, ok := strings.CutPrefix(program, policy.TildePrefix); ok {
		home := policy.CurrentHome().Dir
		if home == "" {
			return "", fmt.Errorf("cannot expand %q: the home directory is unknown; use an absolute path", program)
		}
		program = filepath.Join(home, rest)
	}
	if strings.HasPrefix(program, policy.Tilde) {
		return "", fmt.Errorf("cannot expand %q; use an absolute path or a command name", program)
	}
	return program, nil
}

func runEdit(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmdEdit, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() > 0 {
		errorf(stderr, "edit: unexpected argument %q\n\n%s", fs.Arg(0), usage(stderr))
		return ExitError
	}
	if !stdinIsTerminal(stdin) {
		errorf(stderr, "edit: stdin is not a terminal; edit must be run by the user in a terminal\n")
		return ExitError
	}
	editor, set, err := editorCommand()
	if err != nil {
		errorf(stderr, "edit: %v\n", err)
		return ExitError
	}
	if !set {
		errorf(stderr, "edit: no editor configured; set %s or %s (for example %s) or open the file printed by agent-guard path\n", envVisual, envEditor, editorExample)
		return ExitError
	}
	path, err := policy.GlobalPath()
	if err != nil {
		errorf(stderr, "edit: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, path, policy.EnsureStarter(path))

	out := newPrinter(stdout)
	before := stampOf(path)
	status, err := runEditor(append(editor, path), stdin, stdout, stderr)
	if err != nil {
		errorf(stderr, "edit: cannot run %q: %v\n", editor[0], err)
		return ExitError
	}
	if status != ExitOK {
		out.Printf("%s\n", out.Muted(fmt.Sprintf(editorStatusFmt, status)))
	}
	if stampOf(path).equal(before) {
		out.Printf("%s\n", out.Muted(unchangedHint))
	}

	loaded, err := policy.LoadFrom(path)
	if err != nil {
		errorf(stderr, "policy error: %s\n", escapeControl(err.Error()))
		out.Printf("%s\n", out.Warning(invalidWarning))
		return ExitFailed
	}
	noticeStarterCreated(stderr, loaded.Path, loaded.Created)
	out.Printf("%s: %s\n", out.Success(validLabel), out.Emph(escapeControl(path)))
	return ExitOK
}
