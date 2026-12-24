package shell_test

import (
	"reflect"
	"slices"
	"testing"

	"mvdan.cc/sh/v3/syntax"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

func names(a shell.Analysis) [][]string {
	var out [][]string
	for _, c := range a.Commands {
		out = append(out, c.Texts())
	}
	return out
}

func kinds(a shell.Analysis) []shell.FindingKind {
	var out []shell.FindingKind
	for _, f := range a.Findings {
		out = append(out, f.Kind)
	}
	return out
}

func TestAnalyzeCommandsAndFindings(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		commands [][]string
		findings []shell.FindingKind
	}{
		{"pipeline", "a x | b y", [][]string{{"a", "x"}, {"b", "y"}}, nil},
		{"and or list", "a && b || c; d", [][]string{{"a"}, {"b"}, {"c"}, {"d"}}, nil},
		{"background and newline", "a & b\nc", [][]string{{"a"}, {"b"}, {"c"}}, nil},
		{"subshell and block", "(a; b) && { c; }", [][]string{{"a"}, {"b"}, {"c"}}, nil},
		{"control flow", "if a; then b; fi; for i in 1 2; do c; done; while d; do e; done", [][]string{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}}, nil},
		{"negation and time", "! a; time b", [][]string{{"a"}, {"b"}}, nil},
		{"assignment only", "A=1 B=2", nil, nil},
		{"leading assignment dropped", "A=1 cmd arg", [][]string{{"cmd", "arg"}}, nil},
		{"command substitution", "echo $(rm x)", [][]string{{"echo", "$(rm x)"}, {"rm", "x"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"backticks", "echo `rm x`", [][]string{{"echo", "`rm x`"}, {"rm", "x"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"substitution in double quotes", `echo "$(rm x)"`, [][]string{{"echo", `"$(rm x)"`}, {"rm", "x"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"process substitution", "cat <(rm x)", [][]string{{"cat", "<(rm x)"}, {"rm", "x"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"heredoc", "cat <<EOF\nhello\nEOF", [][]string{{"cat"}}, nil},
		{"heredoc with substitution", "cat <<EOF\n$(rm x)\nEOF", [][]string{{"cat"}, {"rm", "x"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"here string", "cat <<< hi", [][]string{{"cat"}}, nil},
		{"input redirect", "cat < f", [][]string{{"cat"}}, nil},
		{"output to dev null", "a > /dev/null", [][]string{{"a"}}, nil},
		{"append to dev null", "a >> /dev/null", [][]string{{"a"}}, nil},
		{"and-output to dev null", "a &> /dev/null; b &>> /dev/null", [][]string{{"a"}, {"b"}}, nil},
		{"clobber to dev null", "a >| /dev/null", [][]string{{"a"}}, nil},
		{"output to file", "a > out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"append to file", "a >> out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"clobber to file", "a >| out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"and-output to file", "a &> out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"and-append to file", "a &>> out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"output to variable", "a > $F", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"descriptor dup", "a 2>&1 >&2 <&0 >&-", [][]string{{"a"}}, nil},
		{"descriptor dup to file", "a >&out", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"read write", "a <> f", [][]string{{"a"}}, []shell.FindingKind{shell.KindRedirect}},
		{"function definition", "f() { rm x; }", [][]string{{"rm", "x"}}, []shell.FindingKind{shell.KindFunction}},
		{"declare clause", "export A=1 B", [][]string{{"export", "A=1", "B"}}, nil},
		{"test and arithmetic", "[[ -f x ]]; (( 1 + 1 ))", nil, []shell.FindingKind{shell.KindArithmetic, shell.KindArithmetic}},
		{"let clause", "let x", nil, []shell.FindingKind{shell.KindArithmetic}},
		{"c-style loop", "for ((i=0;i<2;i++)); do a; done", [][]string{{"a"}}, []shell.FindingKind{shell.KindArithmetic}},
		{"arithmetic expansion", "echo $((x))", [][]string{{"echo", "$((x))"}}, []shell.FindingKind{shell.KindArithmetic}},
		{"extended glob with substitution", "ls *($(touch /tmp/x))", [][]string{{"ls", "*($(touch /tmp/x))"}}, []shell.FindingKind{shell.KindExtGlob}},
		{"extended glob with backticks", "echo ?(`touch /tmp/x`)", [][]string{{"echo", "?(`touch /tmp/x`)"}}, []shell.FindingKind{shell.KindExtGlob}},
		{"extended glob operators", "ls @(a) +(b) !(c)", [][]string{{"ls", "@(a)", "+(b)", "!(c)"}}, []shell.FindingKind{shell.KindExtGlob, shell.KindExtGlob, shell.KindExtGlob}},
		{"bash -c payload", "bash -c 'ls; rm x'", [][]string{{"ls"}, {"rm", "x"}}, nil},
		{"sh -c payload with finding", `sh -c 'echo $(id)'`, [][]string{{"echo", "$(id)"}, {"id"}}, []shell.FindingKind{shell.KindSubstitution}},
		{"nested payload", `bash -c "sh -c 'rm x'"`, [][]string{{"rm", "x"}}, nil},
		{"zsh payload stays", "zsh -c 'ls'", [][]string{{"zsh", "-c", "ls"}}, nil},
		{"payload with extra args stays", "bash -c 'ls' arg", [][]string{{"bash", "-c", "ls", "arg"}}, nil},
		{"payload with other flag stays", "bash -lc 'ls'", [][]string{{"bash", "-lc", "ls"}}, nil},
		{"non literal payload stays", `bash -c "$X"`, [][]string{{"bash", "-c", `"$X"`}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := shell.Analyze(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(names(got), tt.commands) {
				t.Errorf("commands = %v, want %v", names(got), tt.commands)
			}
			if !reflect.DeepEqual(kinds(got), tt.findings) {
				t.Errorf("findings = %v, want %v", kinds(got), tt.findings)
			}
		})
	}
}

func TestAnalyzePayloadDepthLimit(t *testing.T) {
	src := "ls"
	for i := 0; i <= shell.MaxPayloadDepth; i++ {
		src = "bash -c '" + escapeSingle(src) + "'"
	}
	got, err := shell.Analyze(src)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kinds(got), []shell.FindingKind{shell.KindPayloadDepth}) {
		t.Errorf("findings = %v", kinds(got))
	}
}

func escapeSingle(s string) string {
	out := ""
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
			continue
		}
		out += string(r)
	}
	return out
}

func TestAssignmentPrefixes(t *testing.T) {
	tests := []struct {
		src      string
		assigns  []string
		prefixes []string
	}{
		{"cmd x", nil, nil},
		{"A=1 B+=2 cmd x", []string{"A", "B"}, nil},
		{"BASH_ENV=/dev/stdin bash -c ls", nil, []string{"BASH_ENV"}},
	}
	for _, tt := range tests {
		got, err := shell.Analyze(tt.src)
		if err != nil || len(got.Commands) != 1 {
			t.Fatalf("%q: err=%v commands=%v", tt.src, err, got.Commands)
		}
		var prefixes []string
		for _, c := range got.ShellPrefixes {
			prefixes = append(prefixes, c.Assigns...)
		}
		assigns := got.Commands[0].Assigns
		if !reflect.DeepEqual(assigns, tt.assigns) || !reflect.DeepEqual(prefixes, tt.prefixes) {
			t.Errorf("%q: assigns %v prefixes %v, want %v %v", tt.src, assigns, prefixes, tt.assigns, tt.prefixes)
		}
	}
}

func TestStandaloneAssignments(t *testing.T) {
	tests := []struct {
		src  string
		want []shell.Assignment
	}{
		{"PATH=/tmp/x; ls", []shell.Assignment{{Kind: shell.AssignStandalone, Names: []string{"PATH"}, Source: "PATH=/tmp/x"}}},
		{"A=1 B=2", []shell.Assignment{{Kind: shell.AssignStandalone, Names: []string{"A", "B"}, Source: "A=1 B=2"}}},
		{"ls; x=1; y+=2", []shell.Assignment{{Kind: shell.AssignStandalone, Names: []string{"x"}, Source: "x=1"}, {Kind: shell.AssignStandalone, Names: []string{"y"}, Source: "y+=2"}}},
		{"for f in a b; do ls; done", []shell.Assignment{{Kind: shell.AssignLoop, Names: []string{"f"}, Source: "for f in a b"}}},
		{"select f in a; do ls; done", []shell.Assignment{{Kind: shell.AssignLoop, Names: []string{"f"}, Source: "select f in a"}}},
		{"bash -c 'PATH=/tmp/x; ls'", []shell.Assignment{{Kind: shell.AssignStandalone, Names: []string{"PATH"}, Source: "PATH=/tmp/x"}}},
		{"true {PATH}</dev/null; ls", []shell.Assignment{{Kind: shell.AssignNamedFd, Names: []string{"PATH"}, Source: "{PATH}</dev/null"}}},
		{"ls {fd}>&1", []shell.Assignment{{Kind: shell.AssignNamedFd, Names: []string{"fd"}, Source: "{fd}>&1"}}},
		{"coproc PATH { true; }; ls", []shell.Assignment{{Kind: shell.AssignCoproc, Names: []string{"PATH"}, Source: "coproc PATH { true; }"}}},
		{"coproc { true; }", []shell.Assignment{{Kind: shell.AssignCoproc, Names: []string{"COPROC"}, Source: "coproc { true; }"}}},
		{"echo ${X:=v}", []shell.Assignment{{Kind: shell.AssignParamExp, Names: []string{"X"}, Source: "${X:=v}"}}},
		{"echo ${X=v}", []shell.Assignment{{Kind: shell.AssignParamExp, Names: []string{"X"}, Source: "${X=v}"}}},
		{`echo "a${X:=v}"`, []shell.Assignment{{Kind: shell.AssignParamExp, Names: []string{"X"}, Source: "${X:=v}"}}},
		{"cat < ${F:=a}", []shell.Assignment{{Kind: shell.AssignParamExp, Names: []string{"F"}, Source: "${F:=a}"}}},
		{"bash -c 'echo ${X:=v}'", []shell.Assignment{{Kind: shell.AssignParamExp, Names: []string{"X"}, Source: "${X:=v}"}}},
		{"A=1 ls", nil},
		{"for ((i=0;i<2;i++)); do ls; done", nil},
		{"ls 2>&1", nil},
		{"ls 2>/dev/null", nil},
		{"echo ${X:-v} ${X-v} ${X} ${#X} ${X%.go}", nil},
	}
	for _, tt := range tests {
		got, err := shell.Analyze(tt.src)
		if err != nil {
			t.Fatalf("%q: %v", tt.src, err)
		}
		if !reflect.DeepEqual(got.Assignments, tt.want) {
			t.Errorf("%q: assignments %+v, want %+v", tt.src, got.Assignments, tt.want)
		}
	}
	got, err := shell.Analyze("A=1 ls")
	if err != nil || len(got.Commands) != 1 || !reflect.DeepEqual(got.Commands[0].Assigns, []string{"A"}) {
		t.Errorf("a prefix assignment must stay on its command: %+v %v", got.Commands, err)
	}
}

func TestExpansionFindings(t *testing.T) {
	denied := []string{
		"echo ${X:Y=1}", "echo ${X:0:IFS=0}", "echo ${a[Y=1]}", "echo ${X:0:3}", "echo ${X:1}", "echo ${X: -1}",
		"echo ${a[0]}", "echo ${a[@]}", `echo "${X:1}"`, "echo ${!X}", "echo ${!_}", "echo ${!LC*}",
		"echo ${X@P}", "echo ${X@Q}", "echo ${X^^}", "echo ${X,,}", "echo $HOME[IFS=0]", "echo $HOME[1]", `echo "$HOME[1]"`,
		"echo $#HOME[1]", "echo $+HOME[1]", `echo "$+HOME[1]"`, "echo ${X:-${Y:0:1}}", "bash -c 'echo ${X:0:1}'",
		"echo ${LANG[IFS=0]:=x}", "cat <<EOF\n$+A[1]\nEOF", "echo $=HOME[IFS=0]", "echo $~HOME[1]", "echo $^HOME[1]",
		`echo "$=HOME[1]"`, "echo $=~HOME[1]", "echo $==HOME[1]", "echo $^^HOME[1]", "cat <<EOF\n$HOME[1]\nEOF",
	}
	for _, src := range denied {
		got, err := shell.Analyze(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if !slices.Contains(kinds(got), shell.KindExpansion) {
			t.Errorf("%q: findings %v, want %s", src, kinds(got), shell.KindExpansion)
		}
	}
	allowed := []string{
		"echo $HOME", "echo ${HOME}", `echo "$HOME/x"`, "echo ${X:-v}", "echo ${X-v}", "echo ${X:+v}", "echo ${X+v}",
		"echo ${X:?msg}", "echo ${#X}", "echo ${X%.go}", "echo ${X%%.*}", "echo ${X#*/}", "echo ${X##*/}",
		"echo ${X/a/b}", "echo ${X//a/b}", "echo $?", "echo $$", "echo $1", `echo "$@"`, "echo $_", "echo ${X:=v}",
		`echo \$+HOME[1] '$+HOME[1]'`, "echo $HOME/[1]", "cat <<'EOF'\n$+A[1] $B[1]\nEOF",
		"echo $=HOME", "echo a=$HOME", "echo x^2", "echo ~/x", `echo \$=HOME[1]`,
		"cat <<'EOF'\n$HOME[1]\nEOF", "cat <<\"EOF\"\n$HOME[1]\nEOF", "cat <<\\EOF\n$HOME[1]\nEOF",
	}
	for _, src := range allowed {
		got, err := shell.Analyze(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if len(got.Findings) > 0 {
			t.Errorf("%q: unexpected findings %v", src, kinds(got))
		}
	}
}

// A parser upgrade that adds a ParamExp field would otherwise pass allowedParamExp unchecked.
func TestParamExpFields(t *testing.T) {
	want := []string{
		"Dollar", "Rbrace", "Short", "Flags", "Excl", "Length", "Width", "IsSet", "Split", "GlobSubst", "RcExpand",
		"Param", "NestedParam", "Index", "Subscripts", "Modifiers", "Slice", "Repl", "Names", "Exp",
	}
	var got []string
	for f := range reflect.TypeFor[syntax.ParamExp]().Fields() {
		got = append(got, f.Name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("syntax.ParamExp fields changed to %v; review allowedParamExp in expansion.go, then update this list", got)
	}
}

func TestArrayAssignFindings(t *testing.T) {
	for _, src := range []string{"LANG[IFS=0]=C", "LANG=([IFS=0]=x)", "LANG=(a b)", "declare LANG[0]=x", "bash -c 'LANG[IFS=0]=C'"} {
		got, err := shell.Analyze(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if !slices.Contains(kinds(got), shell.KindArrayAssign) {
			t.Errorf("%q: findings %v, want %s", src, kinds(got), shell.KindArrayAssign)
		}
	}
	// The parser rejects subscripted and array prefix assignments, so restricted roles deny them as parse errors.
	for _, src := range []string{"A[1]=x ls", "A=(x) ls"} {
		if _, err := shell.Analyze(src); err == nil {
			t.Errorf("%q: expected a parse error", src)
		}
	}
	got, err := shell.Analyze("LANG=C sort f")
	if err != nil || len(got.Findings) > 0 {
		t.Errorf("a plain prefix assignment has no finding: %v %v", kinds(got), err)
	}
}

func TestAnalyzeParseError(t *testing.T) {
	for _, src := range []string{"echo 'open", "if x"} {
		if _, err := shell.Analyze(src); err == nil {
			t.Errorf("%q: expected a parse error", src)
		}
	}
}

func TestAnalyzeNestedParseErrorIsFinding(t *testing.T) {
	got, err := shell.Analyze("cat ~/x; bash -c 'echo \"open'; ls")
	if err != nil {
		t.Fatal(err)
	}
	want := []shell.Finding{{Kind: shell.KindPayloadParse, Source: `bash -c 'echo "open'`}}
	if !reflect.DeepEqual(got.Findings, want) {
		t.Errorf("findings %+v, want %+v", got.Findings, want)
	}
	if len(got.Commands) != 2 || len(got.PathWords) == 0 || got.PathWords[1].Texts[0] != "~/x" {
		t.Errorf("the outer analysis must be kept: %+v %+v", got.Commands, got.PathWords)
	}
}

func TestWordFlags(t *testing.T) {
	tests := []struct {
		src     string
		text    string
		literal bool
		glob    bool
	}{
		{"x plain", "plain", true, false},
		{"x 'single *'", "single *", true, false},
		{`x "double *"`, "double *", true, false},
		{`x "a\"b"`, `a"b`, true, false},
		{"x *.go", "*.go", true, true},
		{"x f?", "f?", true, true},
		{"x [ab]", "[ab]", true, true},
		{`x \*`, "*", true, false},
		{`x "$HOME"`, `"$HOME"`, false, false},
		{"x $HOME", "$HOME", false, false},
		{"x $((1+2))", "$((1+2))", false, false},
		{"x a'b'\"c\"", "abc", true, false},
		{"x {a,b}", "{a,b}", false, false},
		{"x {-o,/tmp/x}", "{-o,/tmp/x}", false, false},
		{"x pre{1..3}", "pre{1..3}", false, false},
		{"x '{a,b}'", "{a,b}", true, false},
		{`x "{a,b}"`, "{a,b}", true, false},
		{`x \{a,b\}`, "{a,b}", true, false},
		{"x {}", "{}", true, false},
		{"x {a}", "{a}", true, false},
	}
	for _, tt := range tests {
		got, err := shell.Analyze(tt.src)
		if err != nil || len(got.Commands) != 1 {
			t.Fatalf("%q: err=%v commands=%v", tt.src, err, got.Commands)
		}
		w := got.Commands[0].Words[1]
		if w.Text != tt.text || w.Literal != tt.literal || w.UnquotedGlob != tt.glob {
			t.Errorf("%q: got %+v, want text=%q literal=%v glob=%v", tt.src, w, tt.text, tt.literal, tt.glob)
		}
	}
}
