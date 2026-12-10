package rules_test

import (
	"testing"

	"github.com/semiherdogan/agent-guard/internal/rules"
	"github.com/semiherdogan/agent-guard/internal/shell"
)

// run parses line as a single command and applies the rule to its arguments.
func run(t *testing.T, rule, line string, inner func([]shell.Word) (bool, string)) (bool, string) {
	t.Helper()
	a, err := shell.Analyze(line)
	if err != nil || len(a.Commands) != 1 {
		t.Fatalf("%q: err=%v commands=%d", line, err, len(a.Commands))
	}
	fn, ok := rules.Lookup(rule)
	if !ok {
		t.Fatalf("rule %q is not registered", rule)
	}
	return fn(a.Commands[0].Words[1:], rules.Context{DecideInner: inner})
}

type row struct {
	line  string
	allow bool
}

func check(t *testing.T, rule string, rows []row) {
	t.Helper()
	for _, r := range rows {
		ok, reason := run(t, rule, r.line, nil)
		if ok != r.allow {
			t.Errorf("%s %q: ok=%v want %v (reason %q)", rule, r.line, ok, r.allow, reason)
		}
		if !ok && reason == "" {
			t.Errorf("%s %q: denied without a reason", rule, r.line)
		}
	}
}

func TestPrintOnly(t *testing.T) {
	check(t, rules.PrintOnly, []row{
		{"sed -n 5p f g", true},
		{"sed -n '1,20p' f", true},
		{"sed -n '$p'", true},
		{"sed -n '1,3p;10,$p' f", true},
		{"sed -n 1p 'a*.txt'", true},
		{"sed -n 1p *.txt", false},
		{"sed -n 1p f?", false},
		{"sed -n", false},
		{"sed", false},
		{"sed 1p f", false},
		{"sed -n 's/a/b/p' f", false},
		{"sed -n '1w out' f", false},
		{"sed -n '1p' f -i", false},
		{"sed -n '1p' -- f", false},
		{"sed -n -e 1p f", false},
		{"sed -n 1p $F", false},
		{`sed -n "$S" f`, false},
		{"sed -n 1p {-i,f}", false},
	})
}

func TestNoExecNoRedirect(t *testing.T) {
	check(t, rules.NoExecNoRedirect, []row{
		{"awk '{print $1}' f", true},
		{"awk -F: '$1<260'", true},
		{"awk -F , -v n=2 '$1>5 || NR==1 {print $n}' f g", true},
		{"awk 'BEGIN{while ((getline line < \"f\") > 0) n++; print n}'", true},
		{"awk '{print}' 'x*'", true},
		{"awk '{print}' *.txt", false},
		{"awk", false},
		{"awk -f prog f", false},
		{"awk -e '{print}' f", false},
		{"awk -i inplace '{print}' f", false},
		{"awk '{print}' f -i", false},
		{"awk '{print > \"out\"}'", false},
		{"awk '{printf \"%s\", $1 > \"out\"}'", false},
		{"awk '{print | \"sh\"}'", false},
		{"awk 'BEGIN{\"date\" | getline d}'", false},
		{"awk 'BEGIN{system(\"x\")}'", false},
		{"awk '@include \"x\"'", false},
		{"awk \"$P\" f", false},
	})
}

func TestInnerCommandChecked(t *testing.T) {
	decide := func(argv []shell.Word) (bool, string) {
		return argv[0].Text == "wc", "inner denied"
	}
	rows := []struct {
		line  string
		allow bool
	}{
		{"xargs", true},
		{"xargs -0 -r -t wc -l", true},
		{"xargs -n1 -P4 wc", true},
		{"xargs -n 1 wc", true},
		{"xargs -I {} wc {}", true},
		{"xargs -a list wc", false},
		{"xargs -E END wc", false},
		{"xargs rm", false},
		{"xargs sed -n 1p", false},
		{"xargs awk '{print}'", false},
		{"xargs -p wc", false},
		{"xargs --max-args=1 wc", false},
		{"xargs -0r wc", false},
		{"xargs wc $F", false},
	}
	for _, r := range rows {
		ok, reason := run(t, rules.InnerCommandCheck, r.line, decide)
		if ok != r.allow {
			t.Errorf("%q: ok=%v want %v (%s)", r.line, ok, r.allow, reason)
		}
	}
}

func TestXargsInner(t *testing.T) {
	a, err := shell.Analyze("xargs -p -n 2 -0 git push")
	if err != nil {
		t.Fatal(err)
	}
	args := a.Commands[0].Words[1:]
	if _, ok := rules.XargsInner(args, true); ok {
		t.Error("strict mode must reject -p")
	}
	inner, ok := rules.XargsInner(args, false)
	if !ok || len(inner) != 2 || inner[0].Text != "git" {
		t.Errorf("lenient inner = %v ok=%v", inner, ok)
	}
}

func TestXargsInnerLenientValueOptions(t *testing.T) {
	for _, line := range []string{
		"xargs -a list git push",
		"xargs -alist git push",
		"xargs -E END git push",
		"xargs --arg-file list git push",
		"xargs --arg-file=list git push",
		"xargs --delimiter , git push",
		"xargs --max-args 1 git push",
		"xargs --max-args=1 git push",
		"xargs --max-chars 9 git push",
		"xargs --max-procs 2 git push",
		"xargs --process-slot-var V git push",
		"xargs --eof=END git push",
		"xargs --replace=R git push",
		"xargs --max-lines=1 git push",
		"xargs --replace git push",
	} {
		a, err := shell.Analyze(line)
		if err != nil {
			t.Fatal(err)
		}
		args := a.Commands[0].Words[1:]
		inner, ok := rules.XargsInner(args, false)
		if !ok || len(inner) != 2 || inner[0].Text != "git" {
			t.Errorf("%q: lenient inner = %v ok=%v", line, inner, ok)
		}
		if _, ok := rules.XargsInner(args, true); ok {
			t.Errorf("%q: strict mode must reject the option", line)
		}
	}
}

func TestGitReadOnly(t *testing.T) {
	check(t, rules.ReadOnly, []row{
		{"git status", true},
		{"git diff --stat", true},
		{"git --no-pager diff", true},
		{"git -C /tmp/x log", true},
		{"git log --oneline -5", true},
		{"git show HEAD", true},
		{"git rev-parse HEAD", true},
		{"git ls-files", true},
		{"git blame f", true},
		{"git merge-base a b", true},
		{"git branch", true},
		{"git branch -a", true},
		{"git branch --list 'f*'", true},
		{"git branch --contains abc", true},
		{"git branch -a --merged main", true},
		{"git branch --sort -committerdate", true},
		{"git branch --format '%(refname)'", true},
		{"git reflog", true},
		{"git reflog show HEAD", true},
		{"git reflog --oneline", true},
		{"git remote", true},
		{"git remote -v", true},
		{"git remote --verbose", true},
		{"git remote show origin", true},
		{"git remote get-url origin", true},
		{"git", false},
		{"git commit -m x", false},
		{"git push", false},
		{"git -c core.pager=x log", false},
		{"git -C x", false},
		{"git diff --output=out", false},
		{"git log --output out", false},
		{"git diff --outp=x", false},
		{"git diff --o", true},
		{"git branch newbranch", false},
		{"git branch -D x", false},
		{"git branch -m a b", false},
		{"git branch --delete x", false},
		{"git branch --dele x", false},
		{"git branch -f x y", false},
		{"git branch --set-upstream-to=o/x", false},
		{"git branch --sort -committerdate newname", false},
		{"git reflog expire --all", false},
		{"git reflog delete HEAD@{0}", false},
		{"git remote add x y", false},
		{"git remote -v origin", false},
		{"git log $REF", false},
		{"git log -1 {--output=/tmp/x,HEAD}", false},
	})
}

func TestStdinOnly(t *testing.T) {
	check(t, rules.StdinOnly, []row{
		{"uniq", true},
		{"uniq -c", true},
		{"uniq -f 1", true},
		{"uniq -f1 -c", true},
		{"uniq --skip-fields 1", true},
		{"uniq in", false},
		{"uniq - out", false},
		{"uniq -", false},
		{"uniq -f 1 in", false},
		{"uniq --skip-fields 1 in", false},
		{"uniq -- in", false},
	})
}

func TestDeniedFlagRules(t *testing.T) {
	check(t, rules.NoOutputFile, []row{
		{"sort -n f", true},
		{"sort -o out in", false},
		{"sort -no out in", false},
		{"sort --output x in", false},
		{"sort --output=x in", false},
		{"sort --outp x", false},
		{"sort --out=x in", false},
		{"sort --ou x", false},
		{"sort --o x", true},
		{"sort --compress-program=gzip f", false},
		{"sort --compress-prog gzip f", false},
		{"sort {-o,/tmp/x} f", false},
	})
	check(t, rules.NoInplace, []row{
		{"yq '.a' f", true},
		{"yq -i '.a=1' f", false},
		{"yq --inplace '.a=1' f", false},
		{"yq --inpl '.a=1' f", false},
		{"yq -s '.a' f", false},
		{"yq --split-exp '.a' f", false},
		{"yq --split-exp='.a' f", false},
		{"yq {-i,.a=1} f.yaml", false},
	})
	check(t, rules.NoCompile, []row{
		{"file f", true},
		{"file -b f", true},
		{"file -C -m magic", false},
		{"file -bC f", false},
		{"file --compile -m magic", false},
		{"file $F", false},
	})
	check(t, rules.NoExec, []row{
		{"fd -e ts", true},
		{"fd -x rm", false},
		{"fd -X rm", false},
		{"fd --exec rm", false},
		{"fd --exec-batch rm", false},
		{"fd --exec-b rm", false},
		{"fd --exe rm", false},
		{"fd . {-x,rm}", false},
	})
	check(t, rules.NoPreprocessor, []row{
		{"rg foo", true},
		{"rg {--pre=sh,x} .", false},
		{"rg --pre ./x foo", false},
		{"rg --pre=x foo", false},
		{"rg --files foo", true},
		{"rg $F", false},
	})
}

func TestRegistry(t *testing.T) {
	if rules.Registered("nope") {
		t.Error("unknown rule reported as registered")
	}
	if _, ok := rules.Lookup("nope"); ok {
		t.Error("unknown rule found")
	}
}
