package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/semiherdogan/agent-guard/internal/policy"
	"github.com/semiherdogan/agent-guard/internal/project"
	"github.com/semiherdogan/agent-guard/internal/trust"
)

const (
	defaultDir     = "."
	maxDirArgs     = 1
	trustPrompt    = "Trust this file? [y/N] "
	answerEnd      = '\n'
	lineEnd        = "\n"
	escapedRuneFmt = `\u%04X`
	keptControls   = "\n\t"

	projectFileMode os.FileMode = 0o644
)

var trustAnswers = []string{"y", "yes"}

// stdinIsTerminal is a variable so tests can stand in for a terminal.
var stdinIsTerminal = func(stdin io.Reader) bool {
	f, ok := stdin.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// askYes prints prompt and reads one answer line. It returns ExitOK for yes, ExitFailed (after printing declined) for any other answer and ExitError when the read fails.
func askYes(cmd string, stdin io.Reader, stdout, stderr io.Writer, prompt, declined string) int {
	printf(stdout, "%s", prompt)
	answer, err := bufio.NewReader(stdin).ReadString(answerEnd)
	if err != nil && !errors.Is(err, io.EOF) {
		printf(stderr, "%s: %v\n", cmd, err)
		return ExitError
	}
	if !slices.Contains(trustAnswers, strings.ToLower(strings.TrimSpace(answer))) {
		printf(stdout, "%s\n", declined)
		return ExitFailed
	}
	return ExitOK
}

func dirArg(name string, args []string, stderr io.Writer) (string, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return "", false
	}
	switch fs.NArg() {
	case 0:
		return defaultDir, true
	case maxDirArgs:
		return fs.Arg(0), true
	default:
		printf(stderr, "%s: expected at most one DIR\n\n%s", name, usage)
		return "", false
	}
}

func runInit(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	dir, ok := dirArg(cmdInit, args, stderr)
	if !ok {
		return ExitError
	}
	proj, err := project.Find(dir)
	if err != nil {
		printf(stderr, "init: %v\n", err)
		return ExitError
	}
	path := filepath.Join(proj.Root, policy.ProjectFileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, projectFileMode)
	if errors.Is(err, fs.ErrExist) {
		printf(stderr, "init: %s already exists and was not changed\n", path)
		return ExitError
	}
	if err != nil {
		printf(stderr, "init: %v\n", err)
		return ExitError
	}
	_, werr := f.Write(policy.ProjectStarter())
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(path)
		printf(stderr, "init: %s: %v\n", path, errors.Join(werr, cerr))
		return ExitError
	}
	printf(stdout, "created %s\nIt is not applied yet: after editing it, run agent-guard trust yourself in a terminal to review and approve it.\n", path)
	return ExitOK
}

func runTrust(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dir, ok := dirArg(cmdTrust, args, stderr)
	if !ok {
		return ExitError
	}
	if !stdinIsTerminal(stdin) {
		printf(stderr, "trust: stdin is not a terminal; trust must be run by the user in a terminal\n")
		return ExitError
	}
	loaded, err := policy.Load()
	if err != nil {
		printf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, loaded.Path, loaded.Created)
	proj, err := project.Find(dir)
	if err != nil {
		printf(stderr, "trust: %v\n", err)
		return ExitError
	}
	repo := policy.ReadRepoFile(proj.Root)
	switch {
	case repo.Status == policy.RepoNone:
		printf(stderr, "trust: no %s at the project root %s\n", policy.ProjectFileName, proj.Root)
		return ExitError
	case !repo.Usable():
		printf(stderr, "trust: %s %s\n", repo.Path, repo.Reason)
		return ExitError
	}
	if err := loaded.CheckRepoFile(proj.Key, repo.Data); err != nil {
		printf(stderr, "trust: %s is invalid: %v\n", repo.Path, err)
		return ExitError
	}

	content := escapeControl(string(repo.Data))
	if !strings.HasSuffix(content, lineEnd) {
		content += lineEnd
	}
	printf(stdout, "project: %s\nfile: %s\nsha256: %s\n\n%s\n", escapeControl(proj.Key), escapeControl(repo.Path), repo.SHA256, content)
	if code := askYes(cmdTrust, stdin, stdout, stderr, trustPrompt, "not trusted"); code != ExitOK {
		return code
	}

	storePath := trust.Path(filepath.Dir(loaded.Path))
	store, err := trust.Load(storePath)
	if err != nil {
		printf(stderr, "trust: %v\n", err)
		return ExitError
	}
	store.Add(proj.Key, repo.Path, repo.SHA256, time.Now())
	if err := trust.Save(storePath, store); err != nil {
		printf(stderr, "trust: %v\n", err)
		return ExitError
	}
	printf(stdout, "trusted %s for project %s\n", escapeControl(repo.Path), escapeControl(proj.Key))
	return ExitOK
}

func runUntrust(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	dir, ok := dirArg(cmdUntrust, args, stderr)
	if !ok {
		return ExitError
	}
	proj, err := project.Find(dir)
	if err != nil {
		printf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	storePath, err := policy.TrustStorePath()
	if err != nil {
		printf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	store, err := trust.Load(storePath)
	if err != nil {
		printf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	removed := store.Remove(proj.Key)
	if removed == 0 {
		printf(stdout, "no trust records for project %s\n", proj.Key)
		return ExitOK
	}
	if err := trust.Save(storePath, store); err != nil {
		printf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	printf(stdout, "removed %d trust record(s) for project %s\n", removed, proj.Key)
	return ExitOK
}

// escapeControl makes every non-printable rune visible (controls, format characters, and the line and paragraph separators YAML treats as line breaks), so the reviewed text is the text that gets trusted.
func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) && !strings.ContainsRune(keptControls, r) {
			_, _ = fmt.Fprintf(&b, escapedRuneFmt, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
