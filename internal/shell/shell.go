// Package shell parses a command string and reports the simple commands it runs
// plus the constructs that cannot be analysed statically.
package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

type AssignmentKind string

const (
	AssignStandalone AssignmentKind = "standalone assignment"
	AssignLoop       AssignmentKind = "loop variable"
	AssignNamedFd    AssignmentKind = "named file descriptor"
	AssignCoproc     AssignmentKind = "coproc"
	AssignParamExp   AssignmentKind = "parameter expansion"
)

type FindingKind string

const (
	KindSubstitution FindingKind = "substitution"
	KindRedirect     FindingKind = "redirect"
	KindFunction     FindingKind = "function definition"
	KindPayloadDepth FindingKind = "payload nesting"
	KindPayloadParse FindingKind = "unparsable payload"
	// The parser keeps an extended glob body as raw text, so a substitution inside it is not visible.
	KindExtGlob FindingKind = "extended glob"
	// Bash evaluates array subscripts inside these, so a variable value can run a command.
	KindArithmetic FindingKind = "arithmetic or test construct"
	// Subscripts, slices, indirection and `@` operators can evaluate arithmetic or run code; zsh also subscripts `$NAME[...]`.
	KindExpansion FindingKind = "parameter expansion form"
	// The subscript is evaluated as arithmetic whatever the variable name.
	KindArrayAssign FindingKind = "array assignment"
)

// MaxPayloadDepth bounds nested `bash -c` re-parsing.
const MaxPayloadDepth = 4

const (
	shellBash = "bash"
	shellSh   = "sh"

	payloadFlag     = "-c"
	payloadArgCount = 3
	devNull         = "/dev/null"
	closeDescriptor = "-"
	globChars       = "*?["
	backslash       = '\\'
	// The shell stores the fd it allocates for `{NAME}>file` in NAME.
	namedFdOpen  = "{"
	namedFdClose = "}"
	// coproc without a name sets this array.
	defaultCoprocName = "COPROC"
)

// Payloads are parsed as bash, so only shells with bash-compatible syntax are re-parsed.
var payloadShells = map[string]bool{shellBash: true, shellSh: true}

// doubleQuoteEscapes are the characters a backslash escapes inside double quotes.
const doubleQuoteEscapes = "$`\"\\\n"

type Word struct {
	Text string
	// Literal is true when the word is made of plain text and quotes only, so Text is what the shell passes.
	Literal      bool
	UnquotedGlob bool
}

type Command struct {
	Words []Word
	// Assigns names the variables of a leading assignment prefix such as `A=1 cmd`.
	Assigns []string
	Source  string
}

func (c Command) Name() Word { return c.Words[0] }

func (c Command) Texts() []string {
	texts := make([]string, len(c.Words))
	for i, w := range c.Words {
		texts[i] = w.Text
	}
	return texts
}

// Assignment is a construct that sets shell variables; Names holds one empty name when the analysis cannot determine it.
type Assignment struct {
	Kind   AssignmentKind
	Names  []string
	Source string
}

type Finding struct {
	Kind   FindingKind
	Source string
}

type Analysis struct {
	Commands []Command
	// ShellPrefixes are `bash -c` style commands with an assignment prefix whose payload was analysed in
	// their place; only their Assigns still need a check.
	ShellPrefixes []Command
	// Assignments are the other constructs that set a shell variable, in source order: standalone assignments (`A=1`),
	// `for`/`select` loop variables, named fd redirects (`{A}>&1`), coproc names and `${A:=v}` expansions.
	Assignments []Assignment
	Findings    []Finding
	// PathWords are all words the walk visits, outside commands too (assignments, loop lists, redirection targets), except heredoc bodies.
	PathWords []PathWord
	// DirEvents are cd and pushd targets and the scopes that undo them, in source order; they give the bases of relative paths.
	DirEvents []DirEvent
	// Heredocs are the raw here-document bodies, which a shell reading its script from stdin would run.
	Heredocs []string
	// Unparsed are nested payloads that failed to parse.
	Unparsed []Unparsed
}

// Unparsed is a nested payload that failed to parse; DirEvents counts the directory events before it.
type Unparsed struct {
	Text      string
	Source    string
	DirEvents int
}

// Analyze returns commands and findings in source order. A parse error is returned as is; one inside a nested payload is a KindPayloadParse finding.
func Analyze(src string) (Analysis, error) {
	var out Analysis
	err := analyze(src, 0, &out)
	return out, err
}

func analyze(src string, depth int, out *Analysis) error {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return err
	}
	w := &walker{
		src: src, depth: depth, out: out, heredocs: map[*syntax.Word]bool{}, literalBodies: map[*syntax.Word]bool{},
		stages: map[*syntax.Stmt]bool{}, dirChanges: map[*syntax.CallExpr]DirEvent{},
	}
	syntax.Walk(file, w.visit)
	return nil
}

type walker struct {
	src   string
	depth int
	out   *Analysis
	// heredocs are body words: data, not paths; substitutions inside them are still walked.
	heredocs map[*syntax.Word]bool
	// literalBodies are heredoc bodies with a quoted delimiter, which the shell does not expand.
	literalBodies map[*syntax.Word]bool
	// open holds the nodes being walked, so the end of a node is known when Walk reports nil.
	open []syntax.Node
	// stages are pipeline stages that run in a subshell.
	stages map[*syntax.Stmt]bool
	// dirChanges take effect at the end of their command, after its own words.
	dirChanges map[*syntax.CallExpr]DirEvent
}

func (w *walker) visit(node syntax.Node) bool {
	if node == nil {
		w.leave()
		return true
	}
	w.open = append(w.open, node)
	switch n := node.(type) {
	case *syntax.CallExpr:
		w.call(n)
	case *syntax.DeclClause:
		w.decl(n)
	case *syntax.Subshell:
		w.dirEvent(DirEvent{Kind: DirScopeStart})
	case *syntax.CmdSubst, *syntax.ProcSubst:
		w.dirEvent(DirEvent{Kind: DirScopeStart})
		w.finding(KindSubstitution, node)
	case *syntax.BinaryCmd:
		// zsh runs the last stage in the current shell, so only the stages before it are scoped.
		if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
			w.stages[n.X] = true
		}
	case *syntax.Stmt:
		if w.stages[n] {
			w.dirEvent(DirEvent{Kind: DirScopeStart})
		}
	case *syntax.FuncDecl:
		w.finding(KindFunction, node)
	case *syntax.ExtGlob:
		w.finding(KindExtGlob, node)
	case *syntax.ForClause:
		if iter, ok := n.Loop.(*syntax.WordIter); ok {
			w.loopVariable(n, iter)
		}
	case *syntax.ArithmCmd, *syntax.LetClause, *syntax.TestClause, *syntax.ArithmExp, *syntax.CStyleLoop:
		w.finding(KindArithmetic, node)
	case *syntax.CoprocClause:
		w.coproc(n)
	case *syntax.ParamExp:
		if n.Exp != nil && assigningOps[n.Exp.Op] {
			w.paramAssignment(n)
		}
		if !allowedParamExp(n) {
			w.finding(KindExpansion, node)
		}
	case *syntax.Assign:
		if n.Index != nil || n.Array != nil {
			w.finding(KindArrayAssign, node)
		}
	case *syntax.Redirect:
		if n.Hdoc != nil {
			w.heredocs[n.Hdoc] = true
			if quotedDelimiter(n.Word) {
				w.literalBodies[n.Hdoc] = true
			}
			w.out.Heredocs = append(w.out.Heredocs, w.slice(n.Hdoc.Pos(), n.Hdoc.End()))
		}
		if name, ok := namedFd(n); ok {
			w.assignment(AssignNamedFd, name, n)
		}
		w.redirect(n)
	case *syntax.Word:
		if !w.literalBodies[n] && zshSubscript(n.Parts) {
			w.finding(KindExpansion, node)
		}
		if !w.heredocs[n] {
			w.pathWord(n)
		}
	}
	return true
}

func (w *walker) leave() {
	if len(w.open) == 0 {
		return
	}
	node := w.open[len(w.open)-1]
	w.open = w.open[:len(w.open)-1]
	switch n := node.(type) {
	case *syntax.CallExpr:
		if ev, ok := w.dirChanges[n]; ok {
			w.dirEvent(ev)
		}
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
		w.dirEvent(DirEvent{Kind: DirScopeEnd})
	case *syntax.Stmt:
		if w.stages[n] {
			w.dirEvent(DirEvent{Kind: DirScopeEnd})
		}
	}
}

func (w *walker) dirEvent(ev DirEvent) {
	w.out.DirEvents = append(w.out.DirEvents, ev)
}

func (w *walker) finding(kind FindingKind, node syntax.Node) {
	w.out.Findings = append(w.out.Findings, Finding{Kind: kind, Source: w.slice(node.Pos(), node.End())})
}

func (w *walker) slice(from, to syntax.Pos) string {
	start, end := int(from.Offset()), int(to.Offset())
	if start < 0 || start > end || end > len(w.src) {
		return ""
	}
	return w.src[start:end]
}

func (w *walker) call(n *syntax.CallExpr) {
	if len(n.Args) == 0 {
		if len(n.Assigns) > 0 {
			w.out.Assignments = append(w.out.Assignments, Assignment{Kind: AssignStandalone, Names: assignNames(n.Assigns), Source: w.slice(n.Pos(), n.End())})
		}
		return
	}
	words := make([]Word, len(n.Args))
	for i, arg := range n.Args {
		words[i] = w.word(arg)
	}
	source := w.slice(n.Args[0].Pos(), n.End())
	assigns := assignNames(n.Assigns)
	if i, ok := dirChangeIndex(words); ok {
		w.dirChanges[n] = dirChange(n.Args[i+1:], words[i+1:])
	}
	if payload, ok := shellPayload(words); ok {
		if len(assigns) > 0 {
			w.out.ShellPrefixes = append(w.out.ShellPrefixes, Command{Words: words, Assigns: assigns, Source: w.slice(n.Pos(), n.End())})
		}
		w.nested(payload, source)
		return
	}
	w.out.Commands = append(w.out.Commands, Command{Words: words, Assigns: assigns, Source: source})
}

func assignNames(assigns []*syntax.Assign) []string {
	if len(assigns) == 0 {
		return nil
	}
	names := make([]string, len(assigns))
	for i, a := range assigns {
		if a.Name != nil {
			names[i] = a.Name.Value
		}
	}
	return names
}

// loopVariable records the variable of `for NAME in ...` or `select NAME in ...`; a missing name stays empty, which no safe list contains.
func (w *walker) loopVariable(n *syntax.ForClause, iter *syntax.WordIter) {
	var names []string
	if iter.Name != nil {
		names = append(names, iter.Name.Value)
	}
	for _, name := range iter.Names {
		names = append(names, name.Value)
	}
	if len(names) == 0 {
		names = []string{""}
	}
	w.out.Assignments = append(w.out.Assignments, Assignment{Kind: AssignLoop, Names: names, Source: w.slice(n.Pos(), iter.End())})
}

// assigningOps are the expansion operators that assign the parameter when it is unset (or empty).
var assigningOps = map[syntax.ParExpOperator]bool{syntax.AssignUnset: true, syntax.AssignUnsetOrNull: true}

func (w *walker) assignment(kind AssignmentKind, name string, node syntax.Node) {
	w.out.Assignments = append(w.out.Assignments, Assignment{Kind: kind, Names: []string{name}, Source: w.slice(node.Pos(), node.End())})
}

// paramAssignment records `${NAME:=v}`; a missing name stays empty, which no safe list contains.
func (w *walker) paramAssignment(n *syntax.ParamExp) {
	var name string
	if n.Param != nil {
		name = n.Param.Value
	}
	w.assignment(AssignParamExp, name, n)
}

func (w *walker) coproc(n *syntax.CoprocClause) {
	name := defaultCoprocName
	if n.Name != nil {
		name = w.word(n.Name).Text
	}
	w.assignment(AssignCoproc, name, n)
}

// namedFd returns NAME for a `{NAME}` redirect; a numeric fd assigns nothing.
func namedFd(r *syntax.Redirect) (string, bool) {
	if r.N == nil || !strings.HasPrefix(r.N.Value, namedFdOpen) || !strings.HasSuffix(r.N.Value, namedFdClose) {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimPrefix(r.N.Value, namedFdOpen), namedFdClose), true
}

func (w *walker) decl(n *syntax.DeclClause) {
	words := []Word{{Text: n.Variant.Value, Literal: true}}
	for _, arg := range n.Args {
		word := Word{Text: w.slice(arg.Pos(), arg.End()), Literal: arg.Array == nil}
		if arg.Value != nil {
			word.Literal = word.Literal && w.word(arg.Value).Literal
		}
		words = append(words, word)
	}
	w.out.Commands = append(w.out.Commands, Command{Words: words, Source: w.slice(n.Pos(), n.End())})
}

func (w *walker) nested(payload, source string) {
	if w.depth+1 > MaxPayloadDepth {
		w.out.Findings = append(w.out.Findings, Finding{Kind: KindPayloadDepth, Source: source})
		return
	}
	// A payload that does not parse must not discard what the outer command already contributed.
	if err := analyze(payload, w.depth+1, w.out); err != nil {
		w.out.Findings = append(w.out.Findings, Finding{Kind: KindPayloadParse, Source: source})
		w.out.Unparsed = append(w.out.Unparsed, Unparsed{Text: payload, Source: source, DirEvents: len(w.out.DirEvents)})
	}
}

func shellPayload(words []Word) (string, bool) {
	if len(words) != payloadArgCount {
		return "", false
	}
	name, flag, payload := words[0], words[1], words[2]
	if !name.Literal || !payloadShells[name.Text] || !flag.Literal || flag.Text != payloadFlag || !payload.Literal {
		return "", false
	}
	return payload.Text, true
}

func (w *walker) redirect(r *syntax.Redirect) {
	if redirectAllowed(w, r) {
		return
	}
	end := r.End()
	if r.Word != nil {
		end = r.Word.End()
	}
	w.out.Findings = append(w.out.Findings, Finding{Kind: KindRedirect, Source: w.slice(r.Pos(), end)})
}

func redirectAllowed(w *walker, r *syntax.Redirect) bool {
	switch r.Op {
	case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
		return true
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob,
		syntax.RdrAll, syntax.AppAll, syntax.RdrAllClob, syntax.AppAllClob:
		target := w.word(r.Word)
		return target.Literal && target.Text == devNull
	case syntax.DplIn, syntax.DplOut:
		target := w.word(r.Word)
		return target.Literal && (target.Text == closeDescriptor || isDigits(target.Text))
	default:
		return false
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (w *walker) word(word *syntax.Word) Word {
	var text strings.Builder
	literal, glob := !hasBraceExpansion(word), false
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			value, hasGlob := unescapeUnquoted(p.Value)
			text.WriteString(value)
			glob = glob || hasGlob
		case *syntax.SglQuoted:
			if p.Dollar {
				literal = false
			}
			text.WriteString(p.Value)
		case *syntax.DblQuoted:
			literal = literal && !p.Dollar && w.doubleQuoted(p, &text)
		default:
			literal = false
		}
	}
	if !literal {
		return Word{Text: w.slice(word.Pos(), word.End()), UnquotedGlob: glob}
	}
	return Word{Text: text.String(), Literal: true, UnquotedGlob: glob}
}

// hasBraceExpansion reports an unquoted `{a,b}` or `{1..3}`; it splits a copy so the walked tree is unchanged.
func hasBraceExpansion(word *syntax.Word) bool {
	probe := syntax.Word{Parts: word.Parts}
	return syntax.SplitBraces(&probe)
}

func (w *walker) doubleQuoted(q *syntax.DblQuoted, text *strings.Builder) bool {
	for _, part := range q.Parts {
		lit, ok := part.(*syntax.Lit)
		if !ok {
			return false
		}
		text.WriteString(unescapeDouble(lit.Value))
	}
	return true
}

func unescapeUnquoted(s string) (string, bool) {
	var b strings.Builder
	glob := false
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if c == backslash && i+1 < len(runes) {
			i++
			b.WriteRune(runes[i])
			continue
		}
		if strings.ContainsRune(globChars, c) {
			glob = true
		}
		b.WriteRune(c)
	}
	return b.String(), glob
}

func unescapeDouble(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		if c == backslash && i+1 < len(runes) && strings.ContainsRune(doubleQuoteEscapes, runes[i+1]) {
			i++
			if runes[i] == '\n' {
				continue
			}
			b.WriteRune(runes[i])
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}
