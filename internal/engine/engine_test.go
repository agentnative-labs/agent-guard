package engine_test

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/engine"
	"github.com/agentnative-labs/agent-guard/internal/policy"
)

func globalPolicy(t *testing.T, src string) *policy.Policy {
	t.Helper()
	f, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return mergeWith(t, f)
}

const (
	agentReadonly = "explorer"
	agentWriter   = "implementer"
	baseAgents    = "version: 1\nagents:\n  explorer: readonly\n  implementer: writer\n"
)

func decide(p *policy.Policy, agent, command string) engine.Decision {
	return engine.Decide(p, agent, "/tmp", command)
}

func TestPrecedence(t *testing.T) {
	tests := []struct {
		name    string
		policy  string
		agent   string
		command string
		want    engine.Verdict
		layer   policy.Layer
	}{
		{
			"global deny beats built-in allow",
			baseAgents + "roles:\n  readonly:\n    deny: [cat]\n",
			agentReadonly, "cat f", engine.VerdictDenied, 0,
		},
		{
			"global allow beats built-in rule",
			baseAgents + "roles:\n  readonly:\n    allow: [\"git stash\"]\n",
			agentReadonly, "git stash", engine.VerdictAllowed, policy.LayerGlobal,
		},
		{
			"rule still applies without the exception",
			baseAgents + "roles:\n  readonly:\n    allow: [\"git stash\"]\n",
			agentReadonly, "git commit -m x", engine.VerdictDenied, 0,
		},
		{
			"same layer deny beats allow",
			baseAgents + "roles:\n  readonly:\n    allow: [\"git stash\"]\n    deny: [\"git stash\"]\n",
			agentReadonly, "git stash", engine.VerdictDenied, 0,
		},
		{
			"specific deny beats wildcard allow in the same layer",
			baseAgents + "roles:\n  writer:\n    deny: [rm]\n",
			agentWriter, "rm x", engine.VerdictDenied, 0,
		},
		{
			"global wildcard allow makes a restricted role unrestricted",
			baseAgents + "roles:\n  readonly:\n    allow: [\"*\"]\n",
			agentReadonly, "npm test", engine.VerdictAllowed, policy.LayerGlobal,
		},
		{
			"deny entry matches git with global options",
			baseAgents + "roles:\n  writer:\n    deny: [\"git reset\"]\n",
			agentWriter, "git -C x reset --hard", engine.VerdictDenied, 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decide(globalPolicy(t, tt.policy), tt.agent, tt.command)
			if d.Verdict != tt.want {
				t.Fatalf("got %s, want %s: %+v", d.Verdict, tt.want, d.Explanations)
			}
			if tt.want == engine.VerdictAllowed && d.Explanations[0].Layer != tt.layer {
				t.Errorf("layer = %s, want %s", d.Explanations[0].Layer, tt.layer)
			}
		})
	}
}

func TestDenyAlways(t *testing.T) {
	p := globalPolicy(t, baseAgents+"deny_always: [\"git push\", \"git reset --hard\"]\n")
	for _, agent := range []string{agentWriter, agentReadonly, "", "stranger"} {
		for _, command := range []string{
			"git push",
			"git push origin main",
			"git -C x push",
			"git --no-pager push",
			"git -c user.name=x push",
			"git --git-dir=.git push",
			"git --git-dir .git --work-tree . push",
			"git --namespace=n push",
			"git reset --hard HEAD",
			"echo x && git push",
			"bash -c 'ls; git push'",
			"xargs git push",
			"xargs -n 1 git -C x push",
			"xargs -p git push",
			"echo a | xargs xargs git push",
		} {
			d := decide(p, agent, command)
			if d.Verdict != engine.VerdictDenied {
				t.Errorf("agent %q %q must be denied by deny_always", agent, command)
			}
		}
	}
	for _, command := range []string{"git pushx", "git status", "git reset --soft HEAD"} {
		if d := decide(p, agentWriter, command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("%q must stay allowed: %+v", command, d.Explanations)
		}
	}
	d := decide(p, "", "git -C x push")
	if !strings.Contains(d.Explanations[0].Reason, "deny_always") {
		t.Errorf("reason = %q", d.Explanations[0].Reason)
	}
}

func TestDenyAlwaysGitGlobalOptionsAndXargs(t *testing.T) {
	p := globalPolicy(t, baseAgents+"deny_always: [\"git push\"]\n")
	for _, command := range []string{
		"git -P push",
		"git --bare push",
		"git --no-optional-locks push",
		"git --exec-path=/x push",
		"git --exec-path push",
		"git --config-env=k=v push",
		"git --config-env k=v push",
		"git --super-prefix p push",
		"git --attr-source HEAD push",
		"git --namespace n -P --bare push",
		"xargs -a list git push",
		"xargs -E END git push",
		"xargs --max-args 1 git push",
		"xargs --max-args=1 git push",
		"xargs --arg-file list git push",
		"xargs --delimiter , git push",
		"xargs --eof=END git push",
		"xargs --replace git push",
	} {
		d := decide(p, "", command)
		if d.Verdict != engine.VerdictDenied || !strings.Contains(d.Explanations[0].Reason, "deny_always") {
			t.Errorf("unrestricted %q must be denied by deny_always: %+v", command, d.Explanations)
		}
	}
	for _, command := range []string{"git -P log", "git --bare status", "xargs -a list git status"} {
		if d := decide(p, "", command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("%q must stay allowed: %+v", command, d.Explanations)
		}
	}
}

func TestEnvironmentPrefix(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	for _, command := range []string{
		"GIT_EXTERNAL_DIFF='cmd' git diff",
		"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.fsmonitor GIT_CONFIG_VALUE_0=cmd git status",
		"RIPGREP_CONFIG_PATH=f rg x",
		"BASH_ENV=/dev/stdin bash -c ls",
		"LC_ALL=C PAGER=x git log",
		"LC_ALL=C BASH_ENV=x sh -c 'ls'",
	} {
		d := decide(p, agentReadonly, command)
		var reasons []string
		for _, x := range d.Explanations {
			reasons = append(reasons, x.Reason)
		}
		all := strings.Join(reasons, "\n")
		if d.Verdict != engine.VerdictDenied || !strings.Contains(all, "environment prefixes can change what a command executes") {
			t.Errorf("readonly %q: verdict %s reasons %q", command, d.Verdict, all)
		}
		if d := decide(p, agentWriter, command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("writer %q must stay allowed: %+v", command, d.Explanations)
		}
	}
	for _, command := range []string{"LC_ALL=C sort f", "TZ=UTC date", "LANG=C LANGUAGE=en NO_COLOR=1 TERM=dumb COLUMNS=80 LINES=24 ls", "LC_ALL=C bash -c 'ls'", "LC_ALL=C; sort f"} {
		if d := decide(p, agentReadonly, command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("readonly %q must stay allowed: %+v", command, d.Explanations)
		}
	}
}

// Loop, named fd, coproc and assigning expansion cases live here, not in the shared cases fixture: the OpenCode
// export cannot deny them (see TestExportKnownGaps), so the export test would flag them.
func TestStandaloneAssignment(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	for _, command := range []string{
		"x=1", "PATH=/tmp/x; ls", "for PATH in /tmp/x; do ls; done", "select PATH in /tmp/x; do ls; done",
		"true {PATH}</dev/null; ls", "coproc PATH { true; }; ls", "echo ${X:=v}", "echo ${CDPATH:=/tmp}; cd x", `echo "${X:=v}"`, "echo ${X=v}", "cat ${F:=a.txt}",
	} {
		d := decide(p, agentReadonly, command)
		if d.Verdict != engine.VerdictDenied || !strings.Contains(d.Explanations[len(d.Explanations)-1].Reason, "shell variable") {
			t.Errorf("readonly %q must be denied by the assignment check: %+v", command, d.Explanations)
		}
	}
	// Each mechanism gets its own reason and no other mechanism's.
	const (
		reasonStandalone = "the assignment sets the shell variable"
		reasonLoop       = "the loop sets the shell variable"
		reasonNamedFd    = "the redirect takes its file descriptor from, or stores it in, the shell variable"
		reasonCoproc     = "coproc sets the shell variable"
		reasonParamExp   = "the expansion assigns a default to the shell variable"
		loopTail         = "; a loop variable must be an ordinary lowercase name such as f or file, because uppercase names and names the shell gives meaning to can change how later commands run"
	)
	allReasons := []string{reasonStandalone, reasonLoop, reasonNamedFd, reasonCoproc, reasonParamExp}
	for _, tt := range []struct{ command, want, tail string }{
		{"x=1", reasonStandalone, ""},
		{"for PATH in /tmp/x; do ls; done", reasonLoop, loopTail},
		{"for Path in /tmp/x; do ls; done", reasonLoop, loopTail},
		{"true {PATH}</dev/null; ls", reasonNamedFd, "; use a numeric file descriptor such as 3 instead"},
		{"ls {X}>&-", reasonNamedFd, "; use a numeric file descriptor such as 3 instead"},
		{"coproc PATH { true; }; ls", reasonCoproc, "; run the command directly instead"},
		{"echo ${X:=v}", reasonParamExp, "; use ${NAME:-value} or ${NAME-value} to get a default without assigning"},
	} {
		d := decide(p, agentReadonly, tt.command)
		var reason string
		for _, x := range d.Explanations {
			if x.Verdict == engine.VerdictDenied {
				reason += x.Reason + "\n"
			}
		}
		if d.Verdict != engine.VerdictDenied || reason == "" {
			t.Fatalf("%q: %+v", tt.command, d.Explanations)
		}
		for _, other := range allReasons {
			if has := strings.Contains(reason, other); has != (other == tt.want) {
				t.Errorf("%q: reason %q, contains %q = %v", tt.command, reason, other, has)
			}
		}
		if !strings.Contains(reason, tt.tail) {
			t.Errorf("%q: reason %q lacks advice tail %q", tt.command, reason, tt.tail)
		}
	}
	// A loop variable with an uppercase or reserved name stays denied; the export cannot deny these (see TestExportKnownGaps).
	for _, command := range []string{
		"for PATH in /tmp/x; do ls; done", "for HOME in /tmp/x; do ls; done", "for IFS in ,; do ls; done", "for Path in /tmp/x; do ls; done",
		"for path in /tmp/x; do ls; done", "for cdpath in /tmp; do ls; done", "for dirstack in /tmp; do ls; done", "for commands in x; do ls; done",
		"for manpath in /tmp; do ls; done", "for http_proxy in http://x; do ls; done", "for _ in a; do ls; done", "select PATH in /tmp/x; do ls; done",
	} {
		d := decide(p, agentReadonly, command)
		last := d.Explanations[len(d.Explanations)-1].Reason
		if d.Verdict != engine.VerdictDenied || !strings.Contains(last, reasonLoop) || !strings.Contains(last, "a loop variable must be an ordinary lowercase name") {
			t.Errorf("readonly %q must be denied by the loop variable check: %+v", command, d.Explanations)
		}
	}
	// The empty agent gets the default role, unrestricted.
	for _, agent := range []string{agentWriter, ""} {
		for _, command := range []string{"PATH=/tmp/x; ls", "for f in a b; do wc -l $f; done", "true {PATH}</dev/null; ls", "echo ${X:=v}", "printf -v x y"} {
			if d := decide(p, agent, command); d.Verdict != engine.VerdictAllowed {
				t.Errorf("%s %q must stay allowed: %+v", agent, command, d.Explanations)
			}
		}
	}
}

// The forms the OpenCode export allows live here, not in the shared cases fixture (see TestExportKnownGaps).
func TestExpansionForms(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	const (
		reasonExpansion   = "this form of parameter expansion can evaluate arithmetic, assign a variable or run code in some shells"
		reasonArrayAssign = "an array or subscripted assignment evaluates its subscript as arithmetic"
	)
	for _, command := range []string{
		"echo ${X:Y=1}", "echo ${X:0:IFS=0}", "echo ${a[Y=1]}", "echo ${X:0:3}", "echo ${X:1}", "echo ${X: -1}",
		"echo ${a[0]}", "echo ${a[@]}", `echo "${X:1}"`, "echo ${!X}", "echo ${!_}", "echo ${!LC*}",
		"echo ${X@P}", "echo ${X@Q}", "echo ${X^^}", "echo ${X,,}", "echo $HOME[IFS=0]", `echo "$HOME[1]"`,
		"echo $#HOME[1]", "echo $+HOME[1]", "echo ${X:-${Y:0:1}}", "echo $=HOME[IFS=0]", "echo $~HOME[1]",
		"echo $^HOME[1]", `echo "$=HOME[1]"`, "echo $=~HOME[1]",
	} {
		d := decide(p, agentReadonly, command)
		if d.Verdict != engine.VerdictDenied || !strings.Contains(d.Explanations[len(d.Explanations)-1].Reason, reasonExpansion) {
			t.Errorf("readonly %q must be denied by the expansion check: %+v", command, d.Explanations)
		}
	}
	for _, command := range []string{"echo $=HOME", "echo a=$HOME", "echo x^2", "echo ~/x"} {
		if d := decide(p, agentReadonly, command); d.Verdict != engine.VerdictAllowed {
			t.Errorf("readonly %q must stay allowed: %+v", command, d.Explanations)
		}
	}
	d := decide(p, agentReadonly, "LANG[IFS=0]=C")
	if d.Verdict != engine.VerdictDenied || !strings.Contains(d.Explanations[len(d.Explanations)-1].Reason, reasonArrayAssign) {
		t.Errorf("readonly array assignment must be denied: %+v", d.Explanations)
	}
	// The empty agent gets the default role, unrestricted.
	for _, agent := range []string{agentWriter, ""} {
		for _, command := range []string{"echo ${X:0:3}", "echo ${!X}", "LANG[IFS=0]=C"} {
			if d := decide(p, agent, command); d.Verdict != engine.VerdictAllowed {
				t.Errorf("%s %q must stay allowed: %+v", agent, command, d.Explanations)
			}
		}
	}
}

func TestFindingsAndRoleRestriction(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	tests := []struct {
		command    string
		restricted engine.Verdict
		writer     engine.Verdict
	}{
		{"echo $(id)", engine.VerdictDenied, engine.VerdictAllowed},
		{"echo hi > out", engine.VerdictDenied, engine.VerdictAllowed},
		{"f() { :; }", engine.VerdictDenied, engine.VerdictAllowed},
		{"$CMD x", engine.VerdictDenied, engine.VerdictAllowed},
		{"ls *($(touch /tmp/x))", engine.VerdictDenied, engine.VerdictAllowed},
		{"(( x ))", engine.VerdictDenied, engine.VerdictAllowed},
		{"for ((i=0;i<2;i++)); do ls; done", engine.VerdictDenied, engine.VerdictAllowed},
		{"[[ $x -eq 0 ]]", engine.VerdictDenied, engine.VerdictAllowed},
		{"zsh -c 'ls'", engine.VerdictDenied, engine.VerdictAllowed},
		{"sort {-o,/tmp/x} f", engine.VerdictDenied, engine.VerdictAllowed},
		{"echo 'open", engine.VerdictDenied, engine.VerdictAllowed},
		{"ls", engine.VerdictAllowed, engine.VerdictAllowed},
	}
	for _, tt := range tests {
		if got := decide(p, agentReadonly, tt.command).Verdict; got != tt.restricted {
			t.Errorf("readonly %q = %s", tt.command, got)
		}
		if got := decide(p, agentWriter, tt.command).Verdict; got != tt.writer {
			t.Errorf("writer %q = %s", tt.command, got)
		}
	}
}

func TestDenyReasonsAreActionable(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	tests := []struct {
		command string
		want    string
	}{
		{"echo $(id)", "command or process substitution"},
		{"cat <(ls)", "command or process substitution"},
		{"echo hi > out.txt", "output redirection to a file"},
		{"npm test", "not in this role's allowlist"},
		{"rg -n \"a|^\\| *`?auth\" f", "could not be parsed"},
		{"git stash", "git"},
		{"ls *($(touch /tmp/x))", "extended glob"},
		{"(( x ))", "arithmetic and test constructs"},
		{"PAGER=x git log", "PAGER"},
		{"x=1", `the assignment sets the shell variable "x"`},
		{"PATH=/tmp/x; ls", `the assignment sets the shell variable "PATH"`},
		{"for PATH in /tmp/x; do ls; done", "a loop variable must be an ordinary lowercase name such as f or file"},
		{"true {PATH}</dev/null; ls", "use a numeric file descriptor such as 3 instead"},
		{"printf -v x y", "printf may not take options here because -v assigns a shell variable"},
		{"for ((i=0;i<2;i++)); do ls; done", "arithmetic and test constructs"},
	}
	for _, tt := range tests {
		d := decide(p, agentReadonly, tt.command)
		var reasons []string
		for _, x := range d.Explanations {
			reasons = append(reasons, x.Message())
		}
		all := strings.Join(reasons, "\n")
		if d.Verdict != engine.VerdictDenied || !strings.Contains(all, tt.want) {
			t.Errorf("%q: verdict %s reasons %q, want %q", tt.command, d.Verdict, all, tt.want)
		}
		if !strings.Contains(all, "writer agent") && !strings.Contains(all, "fix the shell syntax") {
			t.Errorf("%q: reason does not say what to do instead: %q", tt.command, all)
		}
	}
}

func TestXargsDenialKeepsCauseAndAdviceApart(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	d := decide(p, agentReadonly, "xargs rm")
	if len(d.Explanations) != 1 {
		t.Fatalf("%+v", d.Explanations)
	}
	x := d.Explanations[0]
	const wantReason = `xargs was blocked: the command run by xargs is denied: "rm" is not in this role's allowlist`
	if x.Reason != wantReason || strings.Contains(x.Reason, x.Advice) {
		t.Errorf("reason %q", x.Reason)
	}
	if len(x.InnerAdvice) != 1 || x.InnerAdvice[0] != x.Advice || x.Advice == "" {
		t.Errorf("inner advice %q, advice %q", x.InnerAdvice, x.Advice)
	}
}

func TestExplanationLines(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	allowed := decide(p, agentReadonly, "ls -la").Explanations[0].Line("readonly")
	if allowed != `allowed: built-in, role readonly, rule "ls"` {
		t.Errorf("allowed line = %s", allowed)
	}
	denied := decide(p, agentReadonly, "git stash").Explanations[0].Line("readonly")
	if !strings.HasPrefix(denied, `denied: role readonly, command "git stash": `) {
		t.Errorf("denied line = %s", denied)
	}
}

func TestAgentToRoleAndCwd(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	d := engine.Decide(p, agentReadonly, "/some/dir", "ls")
	if d.Role != "readonly" || d.Agent != agentReadonly || d.Cwd != "/some/dir" {
		t.Errorf("decision = %+v", d)
	}
	if d := decide(p, "", "rm x"); d.Role != "unrestricted" || d.Verdict != engine.VerdictAllowed {
		t.Errorf("empty agent must use the default role: %+v", d)
	}
}

func TestUnrestrictedParseErrorAllowed(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	if d := decide(p, "", "echo 'open"); d.Verdict != engine.VerdictAllowed {
		t.Errorf("unrestricted role must allow a parse error: %+v", d)
	}
}

func TestEmptyCommand(t *testing.T) {
	p := globalPolicy(t, baseAgents)
	if d := decide(p, agentReadonly, ""); d.Verdict != engine.VerdictAllowed || len(d.Explanations) != 0 {
		t.Errorf("%+v", d)
	}
}
