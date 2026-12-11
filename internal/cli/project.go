package cli

import (
	"bufio"
	"bytes"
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

	"go.yaml.in/yaml/v3"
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

<<<<<<< HEAD
	blankChars    = " \t"
	commentMarker = "#"
	doubleQuote   = '"'
	singleQuote   = '\''
	escapeRune    = '\\'

	initHint = "It is not applied yet: after editing it, run agent-guard trust yourself in a terminal to review and approve it."

||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
=======
	blankChars    = " \t"
	commentMarker = "#"
	doubleQuote   = '"'
	singleQuote   = '\''
	escapeRune    = '\\'

	// Line breaks YAML recognizes besides \n.
	carriageReturn     = '\r'
	nextLine           = '\u0085'
	lineSeparator      = rune(0x2028)
	paragraphSeparator = rune(0x2029)

	initHint = "It is not applied yet: after editing it, run agent-guard trust yourself in a terminal to review and approve it."

>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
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
		errorf(stderr, "%s: %v\n", cmd, err)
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
		errorf(stderr, "%s: expected at most one DIR\n\n%s", name, usage(stderr))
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
		errorf(stderr, "init: %v\n", err)
		return ExitError
	}
	path := filepath.Join(proj.Root, policy.ProjectFileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, projectFileMode)
	if errors.Is(err, fs.ErrExist) {
		errorf(stderr, "init: %s already exists and was not changed\n", path)
		return ExitError
	}
	if err != nil {
		errorf(stderr, "init: %v\n", err)
		return ExitError
	}
	_, werr := f.Write(policy.ProjectStarter())
	if cerr := f.Close(); werr != nil || cerr != nil {
		_ = os.Remove(path)
		errorf(stderr, "init: %s: %v\n", path, errors.Join(werr, cerr))
		return ExitError
	}
	p := newPrinter(stdout)
	p.Printf("%s %s\n%s\n", p.Success(createdWord), p.Emph(escapeControl(path)), p.Muted(initHint))
	return ExitOK
}

func runTrust(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dir, ok := dirArg(cmdTrust, args, stderr)
	if !ok {
		return ExitError
	}
	if !stdinIsTerminal(stdin) {
		errorf(stderr, "trust: stdin is not a terminal; trust must be run by the user in a terminal\n")
		return ExitError
	}
	loaded, err := policy.Load()
	if err != nil {
		errorf(stderr, "policy error: %v\n", err)
		return ExitError
	}
	noticeStarterCreated(stderr, loaded.Path, loaded.Created)
	proj, err := project.Find(dir)
	if err != nil {
		errorf(stderr, "trust: %v\n", err)
		return ExitError
	}
	repo := policy.ReadRepoFile(proj.Root)
	switch {
	case repo.Status == policy.RepoNone:
		errorf(stderr, "trust: no %s at the project root %s\n", policy.ProjectFileName, proj.Root)
		return ExitError
	case !repo.Usable():
		errorf(stderr, "trust: %s %s\n", repo.Path, repo.Reason)
		return ExitError
	}
	if err := loaded.CheckRepoFile(proj.Key, repo.Data); err != nil {
		errorf(stderr, "trust: %s is invalid: %v\n", repo.Path, err)
		return ExitError
	}

	out := newPrinter(stdout)
	printTrustReview(out, escapeControl(proj.Key), escapeControl(repo.Path), repo.SHA256, repo.Data)
	if code := askYes(cmdTrust, stdin, out, stderr, trustPrompt, "not trusted"); code != ExitOK {
		return code
	}

	storePath := trust.Path(filepath.Dir(loaded.Path))
	store, err := trust.Load(storePath)
	if err != nil {
		errorf(stderr, "trust: %v\n", err)
		return ExitError
	}
	store.Add(proj.Key, repo.Path, repo.SHA256, time.Now())
	if err := trust.Save(storePath, store); err != nil {
		errorf(stderr, "trust: %v\n", err)
		return ExitError
	}
	out.Printf("%s %s for project %s\n", out.Success(trustedWord), out.Emph(escapeControl(repo.Path)), out.Emph(escapeControl(proj.Key)))
	return ExitOK
}

<<<<<<< HEAD
// printTrustReview shows the header and the escaped file; styling only wraps whole lines of the already escaped text.
func printTrustReview(out *ui.Printer, project, file, sum, escaped string) {
	header := func(key, value string) {
		out.Printf("%s%s %s\n", out.Muted(key), strings.Repeat(" ", reviewKeyWidth-len(key)), out.Emph(value))
	}
	header("project:", project)
	header("file:", file)
	header("sha256:", sum)
||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
// printTrustReview shows the header and the escaped file; only the gutter and rules are styled, never the content.
func printTrustReview(out *ui.Printer, project, file, sum, escaped string) {
	out.Printf("%-*s %s\n", reviewKeyWidth, "project:", project)
	out.Printf("%-*s %s\n", reviewKeyWidth, "file:", file)
	out.Printf("%-*s %s\n", reviewKeyWidth, "sha256:", sum)
=======
// printTrustReview shows the header and the escaped file; styling only wraps whole lines of the already escaped text.
func printTrustReview(out *ui.Printer, project, file, sum string, raw []byte) {
	header := func(key, value string) {
		out.Printf("%s%s %s\n", out.Muted(key), strings.Repeat(" ", reviewKeyWidth-len(key)), out.Emph(value))
	}
	header("project:", project)
	header("file:", file)
	header("sha256:", sum)
>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
	out.Blank()
	rule := out.Muted(strings.Repeat(ruleChar, ruleWidth))
	escaped := escapeControl(string(raw))
	lines := strings.Split(strings.TrimSuffix(escaped, lineEnd), lineEnd)
	gutter := len(strconv.Itoa(len(lines)))
<<<<<<< HEAD
	dim := commentsAreSafeToDim(escaped)
||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
=======
	dim := commentsAreSafeToDim(raw, escaped)
>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
	out.Printf("%s\n", rule)
	for i, line := range lines {
		if dim && isCommentLine(line) {
			line = out.Muted(line)
		}
		out.Printf("%s %s\n", out.Muted(fmt.Sprintf("%*d %s", gutter, i+1, gutterSep)), line)
	}
	out.Printf("%s\n", rule)
}

<<<<<<< HEAD
func isCommentLine(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, blankChars), commentMarker)
}

// commentsAreSafeToDim reports whether every line starting with # is a YAML comment. Inside a block scalar or a quoted scalar that spans lines such a line is content that takes effect, so dimming it would hide what the file does; anything not provably free of those constructs, including unparsable text, answers false.
func commentsAreSafeToDim(escaped string) bool {
	dec := yaml.NewDecoder(strings.NewReader(escaped))
	src := strings.Split(escaped, lineEnd)
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil || hasMultiLineScalar(&doc, src) {
			return false
		}
	}
}

func hasMultiLineScalar(n *yaml.Node, src []string) bool {
	if n.Kind == yaml.ScalarNode {
		switch {
		case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
			return true
		case n.Style&yaml.DoubleQuotedStyle != 0:
			return !quoteClosesOnLine(n, src, doubleQuote)
		case n.Style&yaml.SingleQuotedStyle != 0:
			return !quoteClosesOnLine(n, src, singleQuote)
		}
	}
	return slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return hasMultiLineScalar(c, src) })
}

// quoteClosesOnLine looks for the opening quote at or after the node position (an anchor or tag may come first) and then for its closing quote on the same line; any doubt answers false.
func quoteClosesOnLine(n *yaml.Node, src []string, quote rune) bool {
	if n.Line < 1 || n.Line > len(src) || n.Column < 1 {
		return false
	}
	runes := []rune(src[n.Line-1])
	if n.Column > len(runes) {
		return false
	}
	rest := runes[n.Column-1:]
	open := slices.Index(rest, quote)
	if open < 0 {
		return false
	}
	for i := open + 1; i < len(rest); i++ {
		switch {
		case quote == doubleQuote && rest[i] == escapeRune:
			i++
		case rest[i] == quote && quote == singleQuote && i+1 < len(rest) && rest[i+1] == singleQuote:
			i++
		case rest[i] == quote:
			return true
		}
	}
	return false
}

||||||| parent of 931b09e (feat: show trust status styling for repo file in check output)
=======
func isCommentLine(line string) bool {
	return strings.HasPrefix(strings.TrimLeft(line, blankChars), commentMarker)
}

// commentsAreSafeToDim reports whether every line starting with # is a YAML comment. Inside a block scalar or a quoted scalar that spans lines such a line is content that takes effect, so dimming it would hide what the file does; anything not provably free of those constructs, including unparsable text, answers false.
// Only when escaping changed nothing are the displayed lines the lines YAML parses: an escaped line break would merge a comment with the content after it.
func commentsAreSafeToDim(raw []byte, escaped string) bool {
	if string(raw) != escaped || bytes.ContainsFunc(raw, isOtherYAMLBreak) {
		return false
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	src := strings.Split(escaped, lineEnd)
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil || hasUnsafeNode(&doc, src) {
			return false
		}
	}
}

func isOtherYAMLBreak(r rune) bool {
	switch r {
	case carriageReturn, nextLine, lineSeparator, paragraphSeparator:
		return true
	}
	return false
}

// hasUnsafeNode also rejects tags, anchors and aliases: a tag may contain a quote, and without them a quoted scalar starts exactly at its node position.
func hasUnsafeNode(n *yaml.Node, src []string) bool {
	if n.Style&yaml.TaggedStyle != 0 || n.Anchor != "" || n.Kind == yaml.AliasNode {
		return true
	}
	if n.Kind == yaml.ScalarNode {
		switch {
		case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
			return true
		case n.Style&yaml.DoubleQuotedStyle != 0:
			return !quoteClosesOnLine(n, src, doubleQuote)
		case n.Style&yaml.SingleQuotedStyle != 0:
			return !quoteClosesOnLine(n, src, singleQuote)
		}
	}
	return slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return hasUnsafeNode(c, src) })
}

// quoteClosesOnLine requires the opening quote exactly at the node position and its closing quote on the same line; any doubt answers false.
func quoteClosesOnLine(n *yaml.Node, src []string, quote rune) bool {
	if n.Line < 1 || n.Line > len(src) || n.Column < 1 {
		return false
	}
	runes := []rune(src[n.Line-1])
	if n.Column > len(runes) {
		return false
	}
	rest := runes[n.Column-1:]
	if rest[0] != quote {
		return false
	}
	for i := 1; i < len(rest); i++ {
		switch {
		case quote == doubleQuote && rest[i] == escapeRune:
			i++
		case rest[i] == quote && quote == singleQuote && i+1 < len(rest) && rest[i+1] == singleQuote:
			i++
		case rest[i] == quote:
			return true
		}
	}
	return false
}

>>>>>>> 931b09e (feat: show trust status styling for repo file in check output)
func runUntrust(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	dir, ok := dirArg(cmdUntrust, args, stderr)
	if !ok {
		return ExitError
	}
	proj, err := project.Find(dir)
	if err != nil {
		errorf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	storePath, err := policy.TrustStorePath()
	if err != nil {
		errorf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	store, err := trust.Load(storePath)
	if err != nil {
		errorf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	out := newPrinter(stdout)
	removed := store.Remove(proj.Key)
	key := escapeControl(proj.Key)
	if removed == 0 {
		out.Printf("%s%s\n", out.Muted("no trust records for project "), out.Emph(key))
		return ExitOK
	}
	if err := trust.Save(storePath, store); err != nil {
		errorf(stderr, "untrust: %v\n", err)
		return ExitError
	}
	out.Printf("%s %d trust record(s) for project %s\n", out.Success(removedWord), removed, out.Emph(key))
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
