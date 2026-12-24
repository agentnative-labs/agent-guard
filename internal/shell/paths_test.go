package shell_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	home   = shell.HomeMarker
	opaque = shell.OpaqueMarker
)

func pathWords(t *testing.T, src string) []shell.PathWord {
	t.Helper()
	got, err := shell.Analyze(src)
	if err != nil {
		t.Fatalf("%q: %v", src, err)
	}
	return got.PathWords
}

// textsOf returns the texts of the word whose source is source.
func textsOf(t *testing.T, src, source string) shell.PathWord {
	t.Helper()
	for _, w := range pathWords(t, src) {
		if w.Source == source {
			return w
		}
	}
	t.Fatalf("%q: no word %q in %+v", src, source, pathWords(t, src))
	return shell.PathWord{}
}

func TestPathText(t *testing.T) {
	tests := []struct {
		word string
		want string
	}{
		{`"$HOME"/.ssh/id_rsa`, home + "/.ssh/id_rsa"},
		{`$HOME"/.ssh"`, home + "/.ssh"},
		{`${HOME}/.ssh`, home + "/.ssh"},
		{`${HOME:-x}/.ssh`, home + "/.ssh"},
		{`"${HOME%/}"/.ssh`, home + "/.ssh"},
		{`$HOME/.s'sh'`, home + "/.ssh"},
		{`$HOME/.\ssh`, home + "/.ssh"},
		{`$'\x2essh'`, ".ssh"},
		{`~/.ssh`, "~/.ssh"},
		{`~`, "~"},
		{`~name/.ssh`, "~name/.ssh"},
		{`"~/.ssh"`, "./~/.ssh"},
		{`'~'/.ssh`, "./~/.ssh"},
		{`\~/.ssh`, "./~/.ssh"},
		{`a~/.ssh`, "a~/.ssh"},
		{`$X/.ssh`, opaque + "/.ssh"},
		{`${#HOME}`, opaque},
		{`${!HOME}`, opaque},
		{`$(echo ~)/.ssh`, opaque + "/.ssh"},
		{"`x`/.ssh", opaque + "/.ssh"},
		{`$((1))/.ssh`, opaque + "/.ssh"},
		{`--key=/home/u/.ssh/id`, "--key=/home/u/.ssh/id"},
	}
	for _, tt := range tests {
		w := textsOf(t, "x "+tt.word, tt.word)
		if !reflect.DeepEqual(w.Texts, []string{tt.want}) {
			t.Errorf("%s: texts %q, want %q", tt.word, w.Texts, tt.want)
		}
	}
}

func TestPathExtGlob(t *testing.T) {
	for word, want := range map[string]string{
		`~/.@(ssh)/id_rsa`: "~/." + shell.ExtGlobMarker + "/id_rsa",
		`~/.+(ssh)/id_rsa`: "~/." + shell.ExtGlobMarker + "/id_rsa",
		`!(x)`:             shell.ExtGlobMarker,
	} {
		w := textsOf(t, "x "+word, word)
		if !reflect.DeepEqual(w.Texts, []string{want}) || !w.UnquotedGlob {
			t.Errorf("%s: %+v, want %q as a glob", word, w, want)
		}
	}
}

func TestPathDefaultValues(t *testing.T) {
	tests := []struct {
		word string
		want []string
	}{
		{`${X:-$HOME}/.ssh`, []string{opaque + "/.ssh", home + "/.ssh"}},
		{`${X:-~}/.ssh`, []string{opaque + "/.ssh", "~/.ssh"}},
		{`${X-a}`, []string{opaque, "a"}},
		{`${X:=a}`, []string{opaque, "a"}},
		{`${X=a}`, []string{opaque, "a"}},
		{`${X:+a}`, []string{opaque, "a"}},
		{`${X+a}`, []string{opaque, "a"}},
		{`${X:-"~"}`, []string{opaque, "./~"}},
		{`${X:-}`, []string{opaque, ""}},
		{`${X:?a}`, []string{opaque}},
		{`${X:-${Y:-a}}`, []string{opaque, opaque, "a"}},
		{`${X:-a}${Y:-b}`, []string{opaque + opaque, "a" + opaque, opaque + "b", "ab"}},
	}
	for _, tt := range tests {
		w := textsOf(t, "x "+tt.word, tt.word)
		if !reflect.DeepEqual(w.Texts, tt.want) {
			t.Errorf("%s: texts %q, want %q", tt.word, w.Texts, tt.want)
		}
	}
	if w := textsOf(t, "x ${X:-~/.s*}", "${X:-~/.s*}"); !w.UnquotedGlob {
		t.Errorf("a glob in a default word is a glob: %+v", w)
	}

	many := strings.Repeat("${X:-a}", 8)
	if w := textsOf(t, "x "+many, many); len(w.Texts) != shell.MaxVariantResults || w.Texts[0] != strings.Repeat(opaque, 8) || !w.Truncated {
		t.Errorf("variants must stay within the limit with the opaque text first: %d texts", len(w.Texts))
	}
}

func TestPathGlob(t *testing.T) {
	for word, want := range map[string]bool{
		`~/.s*/id_rsa`: true,
		`~/.ssh/?`:     true,
		`"~/*"`:        false,
		`\*`:           false,
		`~/.ssh`:       false,
	} {
		if got := textsOf(t, "x "+word, word).UnquotedGlob; got != want {
			t.Errorf("%s: glob %v, want %v", word, got, want)
		}
	}
}

func TestPathBraceExpansion(t *testing.T) {
	w := textsOf(t, "cat ~/.{ssh,x}/id_rsa", "~/.{ssh,x}/id_rsa")
	if !reflect.DeepEqual(w.Texts, []string{"~/.ssh/id_rsa", "~/.x/id_rsa"}) || w.Truncated {
		t.Errorf("list: %+v", w)
	}
	w = textsOf(t, "cat f{1..3}", "f{1..3}")
	if !reflect.DeepEqual(w.Texts, []string{"f1", "f2", "f3"}) {
		t.Errorf("range: %+v", w)
	}
	w = textsOf(t, "cat '{a,b}'", "'{a,b}'")
	if !reflect.DeepEqual(w.Texts, []string{"{a,b}"}) {
		t.Errorf("quoted braces: %+v", w)
	}

	atLimit := fmt.Sprintf("f{1..%d}", shell.MaxBraceResults)
	if w := textsOf(t, "cat "+atLimit, atLimit); len(w.Texts) != shell.MaxBraceResults || w.Truncated {
		t.Errorf("at the limit: %d texts, truncated %v", len(w.Texts), w.Truncated)
	}
	over := fmt.Sprintf("f{1..%d}", shell.MaxBraceResults+1)
	if w := textsOf(t, "cat "+over, over); !reflect.DeepEqual(w.Texts, []string{over}) || !w.Truncated {
		t.Errorf("over the limit: %+v", w)
	}
}

func TestPathWordsOutsideCommands(t *testing.T) {
	const target = "~/.ssh/id_rsa"
	for _, src := range []string{
		"k=" + target,
		"for f in " + target + "; do echo; done",
		"case " + target + " in x) ;; esac",
		"a=(x " + target + ")",
		"export k=" + target,
		"echo $(cat " + target + ")",
		"bash -c 'cat " + target + "'",
	} {
		if !hasText(pathWords(t, src), target) {
			t.Errorf("%q: %s not collected: %+v", src, target, pathWords(t, src))
		}
	}
}

func TestPathWordsRedirectTargets(t *testing.T) {
	const target = "~/.ssh/x"
	for _, op := range []string{"<", ">", ">>", ">|", "&>", "&>>", "<>", "<&", ">&", "<<<", "2>"} {
		for _, src := range []string{"cat " + op + " " + target, "{ cat; } " + op + " " + target} {
			if !hasText(pathWords(t, src), target) {
				t.Errorf("%q: target not collected", src)
			}
		}
	}
}

func TestPathWordsSkipHeredocBody(t *testing.T) {
	words := pathWords(t, "cat <<EOF\n~/.ssh/id_rsa\n$(cat ~/.aws/x)\nEOF")
	for _, w := range words {
		if slices.ContainsFunc(w.Texts, func(s string) bool { return strings.Contains(s, ".ssh") }) {
			t.Errorf("heredoc body collected: %+v", w)
		}
	}
	if !hasText(words, "~/.aws/x") {
		t.Errorf("a substitution inside a heredoc runs and must be collected: %+v", words)
	}
}

func TestDirChanges(t *testing.T) {
	tests := []struct {
		src  string
		want []string
	}{
		{"cd x", []string{"x"}},
		{"cd ~/.ssh && ls", []string{"~/.ssh"}},
		{"pushd /tmp/a", []string{"/tmp/a"}},
		{"cd -P -- d", []string{"d"}},
		{"cd", []string{home}},
		{"cd -", []string{home}},
		{"cd $X", []string{home}},
		{"cd {a,b}", []string{home}},
		{`cd "~"`, []string{"./~"}},
		{"bash -c 'cd y'", []string{"y"}},
		{"ls x", nil},
		{"cd -P ..", []string{".."}},
		{"cd -- ..", []string{".."}},
		{"builtin cd", []string{home}},
		{"command cd ~", []string{"~"}},
		{"builtin command pushd d", []string{"d"}},
		{"command ls d", nil},
		{"$X cd d", nil},
	}
	for _, tt := range tests {
		got, err := shell.Analyze(tt.src)
		if err != nil {
			t.Fatal(err)
		}
		var targets []string
		for _, ev := range got.DirEvents {
			if ev.Kind == shell.DirChange {
				targets = append(targets, ev.Targets[0])
			}
		}
		if !reflect.DeepEqual(targets, tt.want) {
			t.Errorf("%q: %q, want %q", tt.src, targets, tt.want)
		}
	}
}

func TestDirChangeSubstitute(t *testing.T) {
	tests := []struct {
		src  string
		want shell.DirEvent
	}{
		{"cd proj .ssh", shell.DirEvent{Kind: shell.DirChange, Targets: []string{"proj"}, Substitute: true, From: "proj", To: ".ssh"}},
		{"cd -- a b", shell.DirEvent{Kind: shell.DirChange, Targets: []string{"a"}, Substitute: true, From: "a", To: "b"}},
		{"cd proj $X", shell.DirEvent{Kind: shell.DirChange, Targets: []string{"proj", home}}},
		{"cd a b c", shell.DirEvent{Kind: shell.DirChange, Targets: []string{"a"}}},
	}
	for _, tt := range tests {
		got, err := shell.Analyze(tt.src)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.DirEvents) != 1 || !reflect.DeepEqual(got.DirEvents[0], tt.want) {
			t.Errorf("%q: %+v, want %+v", tt.src, got.DirEvents, tt.want)
		}
	}
}

// dirPositions returns the scope events and the DirEvents position of each word named in sources.
func dirPositions(t *testing.T, src string, sources ...string) (string, []int) {
	t.Helper()
	got, err := shell.Analyze(src)
	if err != nil {
		t.Fatal(err)
	}
	var kinds strings.Builder
	for _, ev := range got.DirEvents {
		kinds.WriteString(map[shell.DirEventKind]string{shell.DirChange: "c", shell.DirScopeStart: "(", shell.DirScopeEnd: ")"}[ev.Kind])
	}
	positions := make([]int, len(sources))
	for i, source := range sources {
		positions[i] = -1
		for _, w := range got.PathWords {
			if w.Source == source {
				positions[i] = w.DirEvents
			}
		}
	}
	return kinds.String(), positions
}

func TestDirEventScopes(t *testing.T) {
	tests := []struct {
		src       string
		events    string
		sources   []string
		positions []int
	}{
		{"cd a && x1", "c", []string{"a", "x1"}, []int{0, 1}},
		{"(cd a && x1); x2", "(c)", []string{"x1", "x2"}, []int{2, 3}},
		{"echo $(cd a; x1) x2", "(c)", []string{"x1", "x2"}, []int{2, 3}},
		{"cat <(cd a; x1) x2", "(c)", []string{"x1", "x2"}, []int{2, 3}},
		{"cd a | x1; x2", "(c)", []string{"x1", "x2"}, []int{3, 3}},
		// zsh runs the last stage in the current shell.
		{"x1 | cd a; x2", "()c", []string{"x1", "x2"}, []int{1, 3}},
		{"{ cd a; }; x2", "c", []string{"x2"}, []int{1}},
	}
	for _, tt := range tests {
		events, positions := dirPositions(t, tt.src, tt.sources...)
		if events != tt.events || !slices.Equal(positions, tt.positions) {
			t.Errorf("%q: events %q positions %v, want %q %v", tt.src, events, positions, tt.events, tt.positions)
		}
	}
}

func TestPathPatternReplacement(t *testing.T) {
	tests := []struct {
		word string
		want []string
	}{
		{`${X/a/$HOME}/.ssh`, []string{opaque + "/.ssh", home + "/.ssh"}},
		{`${X//a/~}/.ssh`, []string{opaque + "/.ssh", "~/.ssh"}},
		{`"${X/a/b}"`, []string{opaque, "b"}},
		{`${X/a}`, []string{opaque, ""}},
		{`${X#a}`, []string{opaque}},
	}
	for _, tt := range tests {
		w := textsOf(t, "x "+tt.word, tt.word)
		if !reflect.DeepEqual(w.Texts, tt.want) {
			t.Errorf("%s: texts %q, want %q", tt.word, w.Texts, tt.want)
		}
	}
}

func TestPathLimitsSetTruncated(t *testing.T) {
	for name, word := range map[string]string{
		"variants":       strings.Repeat("${X:-a}", 7),
		"parts":          strings.Repeat(`"a"`, shell.MaxWordParts+1),
		"length":         "'" + strings.Repeat("a", shell.MaxPathTextLen+1) + "'",
		"braces":         fmt.Sprintf("f{1..%d}", shell.MaxBraceResults+1),
		"brace variants": "{a,b}" + strings.Repeat("${X:-a}", 7),
	} {
		if w := textsOf(t, "x "+word, word); !w.Truncated {
			t.Errorf("%s: not truncated: %d texts", name, len(w.Texts))
		}
	}
	for name, word := range map[string]string{
		"variants": strings.Repeat("${X:-a}", 6),
		"parts":    strings.Repeat(`"a"`, shell.MaxWordParts),
		"length":   "'" + strings.Repeat("a", shell.MaxPathTextLen) + "'",
		"braces":   fmt.Sprintf("f{1..%d}", shell.MaxBraceResults),
	} {
		if w := textsOf(t, "x "+word, word); w.Truncated {
			t.Errorf("%s: truncated within the limit", name)
		}
	}
}

func TestHeredocBodies(t *testing.T) {
	got, err := shell.Analyze("bash <<'EOF'\ncat ~/.ssh/id_rsa\nEOF\nbash -c 'cat <<X\nbody2\nX'")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Heredocs) != 2 || !strings.Contains(got.Heredocs[0], "cat ~/.ssh/id_rsa") || !strings.Contains(got.Heredocs[1], "body2") {
		t.Errorf("bodies %q", got.Heredocs)
	}
}

func TestUnparsedPayload(t *testing.T) {
	got, err := shell.Analyze("cd a; bash -c 'cat ../x\nfi'")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Unparsed) != 1 || got.Unparsed[0].Text != "cat ../x\nfi" || got.Unparsed[0].DirEvents != 1 {
		t.Errorf("unparsed %+v", got.Unparsed)
	}
}

func hasText(words []shell.PathWord, text string) bool {
	for _, w := range words {
		if slices.Contains(w.Texts, text) {
			return true
		}
	}
	return false
}
