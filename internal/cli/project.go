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
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/term"

	"github.com/semiherdogan/agent-guard/internal/policy"
	"github.com/semiherdogan/agent-guard/internal/project"
	"github.com/semiherdogan/agent-guard/internal/trust"
	"github.com/semiherdogan/agent-guard/internal/ui"
)

const (
	defaultDir     = "."
	maxDirArgs     = 1
	trustPrompt    = "Trust this file? [y/N] "
	answerEnd      = '\n'
	lineEnd        = "\n"
	escapedRuneFmt = `\u%04X`
	keptControls   = "\n\t"

	createdWord    = "created"
	trustedWord    = "trusted"
	removedWord    = "removed"
	reviewKeyWidth = len("project:")
	ruleChar       = "-"
	ruleWidth      = 40
	gutterSep      = "|"

	projectFileMode os.FileMode = 0o644
)

var trustAnswers = []string{"y", "yes"}

// stdinIsTerminal is a variable so tests can stand in for a terminal.
var stdinIsTerminal = func(stdin io.Reader) bool {
	f, ok := stdin.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// askYes prints prompt and reads one answer line. It returns ExitOK for yes, ExitFailed (after printing declined) for any other answer and ExitError when the read fails.
func askYes(cmd string, stdin io.Reader, out *ui.Printer, stderr io.Writer, prompt, declined string) int {
	out.Blank()
	out.Printf("%s", out.Emph(prompt))
	answer, err := bufio.NewReader(stdin).ReadString(answerEnd)
	if err != nil && !errors.Is(err, io.EOF) {
		printf(stderr, "%s: %v\n", cmd, err)
		return ExitError
	}
	if !slices.Contains(trustAnswers, strings.ToLower(strings.TrimSpace(answer))) {
		out.Printf("%s\n", out.Warning(declined))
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
		printf(stderr, "%s: expected at most one DIR\n\n%s", name, usage(stderr))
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
	p := newPrinter(stdout)
	p.Printf("%s %s\nIt is not applied yet: after editing it, run agent-guard trust yourself in a terminal to review and approve it.\n", p.Success(createdWord), escapeControl(path))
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

	out := newPrinter(stdout)
	printTrustReview(out, escapeControl(proj.Key), escapeControl(repo.Path), repo.SHA256, escapeControl(string(repo.Data)))
	if code := askYes(cmdTrust, stdin, out, stderr, trustPrompt, "not trusted"); code != ExitOK {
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
	out.Printf("%s %s for project %s\n", out.Success(trustedWord), escapeControl(repo.Path), escapeControl(proj.Key))
	return ExitOK
}

// printTrustReview shows the header and the escaped file; only the gutter and rules are styled, never the content.
func printTrustReview(out *ui.Printer, project, file, sum, escaped string) {
	out.Printf("%-*s %s\n", reviewKeyWidth, "project:", project)
	out.Printf("%-*s %s\n", reviewKeyWidth, "file:", file)
	out.Printf("%-*s %s\n", reviewKeyWidth, "sha256:", sum)
	out.Blank()
	rule := out.Muted(strings.Repeat(ruleChar, ruleWidth))
	lines := strings.Split(strings.TrimSuffix(escaped, lineEnd), lineEnd)
	gutter := len(strconv.Itoa(len(lines)))
	out.Printf("%s\n", rule)
	for i, line := range lines {
		out.Printf("%s %s\n", out.Muted(fmt.Sprintf("%*d %s", gutter, i+1, gutterSep)), line)
	}
	out.Printf("%s\n", rule)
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
	out := newPrinter(stdout)
	removed := store.Remove(proj.Key)
	if removed == 0 {
		out.Printf("%s\n", out.Muted(fmt.Sprintf("no trust records for project %s", escapeControl(proj.Key))))
		return ExitOK
	}
	if err := trust.Save(storePath, store); err != nil {
		printf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	out.Printf("%s %d trust record(s) for project %s\n", out.Success(removedWord), removed, escapeControl(proj.Key))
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
