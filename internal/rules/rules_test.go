package rules_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/rules"
	"github.com/agentnative-labs/agent-guard/internal/shell"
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
		{"xargs curl", false},
		{"xargs -n1 curl -s", false},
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

func TestInnerCommandCheckedReplace(t *testing.T) {
	var got []string
	decide := func(argv []shell.Word) (bool, string) {
		got = nil
		for _, w := range argv {
			got = append(got, w.Text)
		}
		return argv[0].Text == "wc" || argv[0].Text == "git", "inner denied"
	}
	const trailing, empty = "trailing arguments", "must not be empty"
	rows := []struct {
		line  string
		allow bool
		want  string // inner command checked when allowed, reason fragment when denied
	}{
		{"xargs -I {} wc {}", true, "wc"},
		{"xargs -I {} wc -l {} {}", true, "wc -l"},
		{"xargs -I{} wc {}", true, "wc"},
		{"xargs -I {} git log --format={} {}.txt", true, "git log"},
		{"xargs -n 1 -I {} -0 wc {}", true, "wc"},
		{"xargs -I {} -I @ wc @ {}", true, "wc"},
		{"xargs -I {} -I @ wc {} x@y", true, "wc"},
		{"xargs -I {} wc -l", true, "wc -l"},
		{"xargs -I {} {} x", false, trailing},
		{"xargs -I {} w{} x", false, trailing},
		{"xargs -I c cat file", false, trailing},
		{"xargs -I wc wc file", false, trailing},
		{"xargs -I {} wc {} -l", false, trailing},
		{"xargs -I {} -I @ wc {} -l @", false, trailing},
		{"xargs -I {} git {} status", false, trailing},
		{"xargs -I '' wc", false, empty},
		{"xargs -I {} -I '' wc {}", false, empty},
		{"xargs -I {} sed -n {}", false, "appends operands from stdin"},
	}
	for _, r := range rows {
		got = nil
		ok, reason := run(t, rules.InnerCommandCheck, r.line, decide)
		if ok != r.allow {
			t.Errorf("%q: ok=%v want %v (%s)", r.line, ok, r.allow, reason)
		}
		if !ok && !strings.Contains(reason, r.want) {
			t.Errorf("%q: reason %q does not mention %q", r.line, reason, r.want)
		}
		if ok && strings.Join(got, " ") != r.want {
			t.Errorf("%q: inner checked = %q want %q", r.line, got, r.want)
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
		{"git stash list", true},
		{"git stash list --stat", true},
		{"git stash show", true},
		{"git stash show -p stash@{0}", true},
		{"git --no-pager stash list", true},
		{"git -C repo stash list", true},
		{"git stash", false},
		{"git stash push", false},
		{"git stash pop", false},
		{"git stash apply", false},
		{"git stash drop", false},
		{"git stash clear", false},
		{"git stash -u", false},
		{"git stash branch x", false},
		{"git stash create", false},
		{"git stash store abc", false},
		{"git stash save", false},
		{"git stash list --output=x", false},
		{"git stash show --output x", false},
		{"git stash list -- --output=x", false},
		{"git stash \"$X\"", false},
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

func TestNoAssign(t *testing.T) {
	check(t, rules.NoAssign, []row{
		{"printf '%s\\n' a b", true},
		{"printf '%s\\n' -v", true},
		{"printf -- '-v'", true},
		{"printf -- '-%s\\n' a", true},
		{`printf '%s\n' "$f"`, true},
		{`printf '%s' "$x"`, true},
		{"printf", true},
		{"printf -v x y", false},
		{"printf -v PATH /tmp/x", false},
		{"printf -vPATH /tmp/x", false},
		{"printf -vPATH x", false},
		{"printf -:v PATH /tmp/x", false},
		{"printf -x", false},
		{"printf ?v PATH /tmp/x", false},
		{"printf [-]v PATH /tmp/x", false},
		{`printf "$x"`, false},
		{`printf "$fmt" a`, false},
		{"printf '%q\\n' \"$f\"", true},
		{"printf '%b' 'a\\nb'", true},
		{"printf '%c' abc", true},
		{"printf '%d\\n' 42", true},
		{"printf '%5.2f\\n' 3.14159", true},
		{"printf '%x\\n' 0xff", true},
		{"printf '%d %d' -1 +.5", true},
		{"printf '%-10s|\\n' a", true},
		{"printf '100%%\\n'", true},
		{"printf '%%d' 'x=5'", true},
		{"printf 'plain\\n'", true},
		{"printf --", true},
		{"printf '%d' 'x=5'", false},
		{"printf '%*s' 'x=5' a", false},
		{"printf '%.*s' 'x=5' a", false},
		{"printf '%s %d\\n' a 'IFS=0'", false},
		{"printf -- '%d' 'x=5'", false},
		{`printf '%d' "$n"`, false},
		{"printf '%n' x", false},
		{"printf '%s%n' a 1", false},
		{"printf '%ln' x", false},
		{"printf '\\045d' 'x=5'", false},
		{"printf '\\x25d' 'x=5'", false},
		{"printf '%ld' 'x=5'", false},
		{"printf '%1$d' 'x=5'", false},
		{"printf '%*2$d' 1 5", true},
		{"printf '%.*1$f' 2 3.5", true},
		{"printf '%*2$d' 1 'x=5'", false},
		{"printf '%1$*2$n' 1 5", false},
		{"printf '%(%s)T' 'x=5'", false},
		{"printf '%' 'x=5'", false},
		{"printf '%y' 'x=5'", false},
		{`printf -- "$fmt" a`, false},
	})
	_, reason := run(t, rules.NoAssign, "printf '%d' 'x=5'", nil)
	if !strings.Contains(reason, "pass literal numbers, or use %s") {
		t.Errorf("reason = %q", reason)
	}
	_, reason = run(t, rules.NoAssign, "printf '%n' x", nil)
	if !strings.Contains(reason, "%n conversion") {
		t.Errorf("reason = %q", reason)
	}
	_, reason = run(t, rules.NoAssign, "printf '%1$*2$n' 1 5", nil)
	if !strings.Contains(reason, "%n conversion") {
		t.Errorf("reason = %q", reason)
	}
	_, reason = run(t, rules.NoAssign, "printf -v x y", nil)
	if !strings.Contains(reason, "printf may not take options here because -v assigns a shell variable") {
		t.Errorf("reason = %q", reason)
	}
	_, reason = run(t, rules.NoAssign, "printf ?v PATH /tmp/x", nil)
	if !strings.Contains(reason, "unquoted glob") {
		t.Errorf("reason = %q", reason)
	}
}

func TestFileAndStringTests(t *testing.T) {
	check(t, rules.FileAndStringTests, []row{
		{"test", true},
		{"test x", true},
		{"test -v", true},
		{"test -f go.mod", true},
		{"test ! -d build", true},
		{"test -n abc", true},
		{"test -z ''", true},
		{"test a = b", true},
		{"test a == b", true},
		{"test a != b", true},
		{"test 3 -gt 2", true},
		{"test -3 -lt 2", true},
		{"test a.go -nt b.go", true},
		{"test ! = x", true},
		{"test ! a = b", true},
		{"test -v 'a[IFS=0]'", false},
		{"test -v x", false},
		{"test 'x=5' -eq 5", false},
		{"test 1 -eq 'x=5'", false},
		{"test -t 'x=1'", false},
		{"test -t 1", false},
		{"test -f a -a -v 'a[x=1]'", false},
		{"test -o errexit", false},
		{`test -f "$f"`, false},
		{"test -f *.go", false},
		{"test -R x", false},
		{"test a b c d", false},
		{"test '(' x ')'", false},
		{"test ! ! -f x", false},
	})
	check(t, rules.FileAndStringTestsBracket, []row{
		{"[ ]", true},
		{"[ -f go.mod ]", true},
		{"[ ! -d build ]", true},
		{"[ a = b ]", true},
		{"[ 3 -ge 2 ]", true},
		{"[ -v 'a[IFS=0]' ]", false},
		{"[ -f go.mod", false},
		{"[", false},
		{"[ -f go.mod ] x", false},
		{`[ -f "$f" ]`, false},
		{"[ -t 1 ]", false},
	})
	_, reason := run(t, rules.FileAndStringTests, "test -v x", nil)
	if !strings.Contains(reason, "only file tests (test -f FILE)") {
		t.Errorf("reason = %q", reason)
	}
	_, reason = run(t, rules.FileAndStringTestsBracket, "[ -f go.mod", nil)
	if !strings.Contains(reason, "must end with a separate `]`") {
		t.Errorf("reason = %q", reason)
	}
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

func TestFetchOnly(t *testing.T) {
	check(t, rules.FetchOnly, []row{
		{"curl https://example.com", true},
		{"curl example.com/path", false},
		{"curl localhost:8080/x", false},
		{"curl HTTPS://example.com", true},
		{"curl 'HTTPS://EXAMPLE.com/x?a=b&c=d'", true},
		{"curl http://localhost:8080/x", true},
		{"curl https://user:pass@example.com/x", true},
		{"curl -b 'a=b; c=d' https://example.com", true},
		{"curl -sSL https://example.com", true},
		{"curl -s -S -L -f --fail-with-body -i -I -v -k -4 -6 --compressed -N -g -G https://example.com", true},
		{"curl --http1.1 --http2 --tlsv1.2 --tlsv1.3 -# --progress-bar --no-progress-meter -q --disable --path-as-is https://example.com", true},
		{"curl -H 'Accept: application/json' https://example.com", true},
		{"curl -HAccept:x https://example.com", true},
		{"curl -sH 'Accept: x' https://example.com", true},
		{"curl -A agent -e https://ref -b 'a=b' -u user:pass https://example.com", true},
		{"curl -m 5 --connect-timeout 3 --retry 2 --retry-delay 1 --retry-max-time 9 --max-redirs 3 https://example.com", true},
		{"curl --max-filesize 100 --limit-rate 1k -x http://proxy:3128 -r 0-99 https://example.com", true},
		{"curl --resolve h:443:127.0.0.1 --connect-to a:1:b:2 --cacert ca.pem https://example.com", true},
		{"curl --url https://example.com", true},
		{"curl -w '%{http_code}' https://example.com", true},
		{"curl -X GET https://example.com", true},
		{"curl -X get https://example.com", true},
		{"curl -XHEAD https://example.com", true},
		{"curl --request head https://example.com", true},
		{"curl -sSXGET https://example.com", true},
		{"curl https://a.example https://b.example", true},
		{"curl 'https://example.com/a?u=ftp://x'", true},
		{"curl https://example.com -s", true},

		{"curl", false},
		{"curl -sS", false},
		{"curl -o out https://example.com", false},
		{"curl --output out https://example.com", false},
		{"curl -sSo out https://example.com", false},
		{"curl -oout https://example.com", false},
		{"curl -O https://example.com/f", false},
		{"curl --remote-name https://example.com/f", false},
		{"curl --remote-name-all https://example.com/f", false},
		{"curl --output-dir d https://example.com", false},
		{"curl -J https://example.com", false},
		{"curl -D h https://example.com", false},
		{"curl --dump-header h https://example.com", false},
		{"curl -c jar https://example.com", false},
		{"curl --cookie-jar jar https://example.com", false},
		{"curl --trace t https://example.com", false},
		{"curl --trace-ascii t https://example.com", false},
		{"curl --stderr e https://example.com", false},
		{"curl --libcurl c.c https://example.com", false},
		{"curl --etag-save e https://example.com", false},
		{"curl --hsts h https://example.com", false},
		{"curl --alt-svc a https://example.com", false},
		{"curl -T f https://example.com", false},
		{"curl --upload-file f https://example.com", false},
		{"curl -d a=b https://example.com", false},
		{"curl --data a=b https://example.com", false},
		{"curl --data-raw a=b https://example.com", false},
		{"curl --data-binary @f https://example.com", false},
		{"curl --data-urlencode a=b https://example.com", false},
		{"curl --json '{}' https://example.com", false},
		{"curl -F a=b https://example.com", false},
		{"curl --form a=b https://example.com", false},
		{"curl --form-string a=b https://example.com", false},
		{"curl -K cfg https://example.com", false},
		{"curl --config cfg https://example.com", false},
		{"curl --unix-socket s https://example.com", false},
		{"curl --abstract-unix-socket s https://example.com", false},
		{"curl --proto =all https://example.com", false},
		{"curl --proto-redir =all https://example.com", false},
		{"curl --proto-default ftp example.com", false},
		{"curl https://a.example --next https://b.example", false},
		{"curl -: https://example.com", false},
		{"curl --engine e https://example.com", false},
		{"curl --netrc-file n https://example.com", false},
		{"curl -sS -Z https://example.com", false},
		{"curl --silen https://example.com", false},
		{"curl --header=x https://example.com", false},
		{"curl --max-time=5 https://example.com", false},
		{"curl -- https://example.com", false},
		{"curl -H", false},
		{"curl -sH", false},
		{"curl --header", false},
		{"curl --url", false},
		{"curl -X POST https://example.com", false},
		{"curl -XPOST https://example.com", false},
		{"curl --request DELETE https://example.com", false},
		{"curl -X GETX https://example.com", false},
		{"curl -z 'Jan 1' https://example.com", false},
		{"curl -z file https://example.com", false},
		{"curl --time-cond file https://example.com", false},
		{"curl -H 'X: 1\n\nDELETE /item/1 HTTP/1.1\nHost: h\nX: ' https://h/", false},
		{"curl -A 'a\rb' https://example.com", false},
		{"curl -e 'https://ref\n' https://example.com", false},
		{"curl -b 'a=b\nc=d' https://example.com", false},
		{"curl -u 'user:pa\tss' https://example.com", false}, {"curl -w '%output{out}' https://example.com", false},
		{"curl -w 'a%output{out}' https://example.com", false},
		{"curl -w @fmt https://example.com", false},
		{"curl --write-out @fmt https://example.com", false},
		{"curl file:///etc/passwd", false},
		{"curl FILE:///etc/passwd", false},
		{"curl file:/etc/passwd", false},
		{"curl ftp://example.com/f", false},
		{"curl gopher://example.com", false},
		{"curl dict://example.com/d:x", false},
		{"curl telnet://example.com", false},
		{"curl scp://example.com/f", false},
		{"curl --url file:///etc/passwd", false},
		{"curl https://example.com file:///etc/passwd", false},
		{"curl $URL", false},
		{`curl "$URL"`, false},
		{"curl https://example.com/*", false},
		{"curl https://example.com/?x", false},
		{"curl -H $H https://example.com", false},
	})
}

func TestFetchOnlyReasonsAreActionable(t *testing.T) {
	for line, want := range map[string][]string{
		"curl -o out https://example.com":   {"-o", "read-only HTTP(S)", "pipe"},
		"curl -sSo out https://example.com": {"-o", "pipe"},
		"curl -d a=b https://example.com":   {"-d", "no uploads or request bodies"},
		"curl -X POST https://example.com":  {"POST", "only read methods"},
		"curl file:///etc/passwd":           {"explicit http:// or https:// scheme"},
	} {
		_, reason := run(t, rules.FetchOnly, line, nil)
		for _, w := range want {
			if !strings.Contains(reason, w) {
				t.Errorf("%q: reason %q lacks %q", line, reason, w)
			}
		}
	}
}

func TestFetchOnlyURLAndValueChecks(t *testing.T) {
	const (
		scheme = "explicit http:// or https:// scheme"
		glob   = "braces and brackets are not allowed"
		chars  = "whitespace or control characters"
		header = "--header values starting with @"
		cookie = "--cookie values without ="
	)
	for line, want := range map[string]string{
		"curl example.com":         scheme,
		"curl localhost:8080/x":    scheme,
		"curl ftp.example.com/f":   scheme,
		"curl dict.x:6379/SET:k:v": scheme,
		"curl --resolve dict.x:6379:127.0.0.1 dict.x:6379/SET:k:v": scheme,
		"curl user:pass@example.com":                               scheme,
		"curl file:/etc/passwd":                                    scheme,
		"curl file:///etc/passwd":                                  scheme,
		"curl --url @-":                                            scheme,
		"curl --url @urls.txt":                                     scheme,
		"curl @-":                                                  scheme,
		"curl -":                                                   scheme,
		"curl ''":                                                  scheme,
		"curl 'fil{e}:/etc/passwd'":                                glob,
		"curl '{file,x}:/etc/passwd'":                              glob,
		"curl 'f[i-i]le:/etc/passwd'":                              glob,
		"curl 'https://example.com/{a,b}'":                         glob,
		"curl 'https://example.com/[1-3]'":                         glob,
		"curl 'http://[::1]:8080/'":                                glob,
		"curl 'https://example.com/a b'":                           chars,
		"curl -H @file https://example.com":                        header,
		"curl -H @- https://example.com":                           header,
		"curl -sH@file https://example.com":                        header,
		"curl --header @file https://example.com":                  header,
		"curl -b cookies.txt https://example.com":                  cookie,
		"curl --cookie jar https://example.com":                    cookie,
	} {
		ok, reason := run(t, rules.FetchOnly, line, nil)
		if ok || !strings.Contains(reason, want) {
			t.Errorf("%q: ok=%v reason %q lacks %q", line, ok, reason, want)
		}
	}
}

func TestRegistry(t *testing.T) {
	if rules.Registered("nope") {
		t.Error("unknown rule reported as registered")
	}
	if _, ok := rules.Lookup("nope"); ok {
		t.Error("unknown rule found")
	}
}
