package engine

import (
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/agentnative-labs/agent-guard/internal/policy"
	"github.com/agentnative-labs/agent-guard/internal/shell"
)

const (
	pathSep      = "/"
	dotPrefix    = "."
	tildeChar    = '~'
	pathSepChar  = '/'
	segmentChars = "._-~+"
	anyText      = "*"
	globChars    = "*?["

	// Unparsed strings such as a `zsh -c` payload keep HOME as written.
	homeVarShort  = "$HOME"
	homeVarBraced = "${HOME}"
	// Tilde prefixes for the current and the previous working directory.
	currentDirTilde  = "~+"
	previousDirTilde = "~-"

	// maxBases bounds the working directories that cd and pushd targets can lead to.
	maxBases = 256
	// maxAttached bounds the path candidates taken from one word: attached paths and pieces between separators.
	maxAttached = 256
	// attachedBoundaries end an option name or prefix after which a path may start, as in `--key=PATH`, `host:PATH` or `@PATH`.
	attachedBoundaries = "=:,@"
	optionPrefixChar   = '-'
	// shortOptionLen is the length of `-X`, after which a short option's value may be attached.
	shortOptionLen = 2

	// unparsedSeparators split input that could not be parsed into pieces that may be paths; unparsedQuotes are dropped from each piece.
	unparsedSeparators = " \t\r\n;&|()<>`"
	unparsedQuotes     = "'\"\\"
)

// protectedTarget is a protected path case folded, since the common macOS file system is case-insensitive.
type protectedTarget struct {
	entry    policy.ProtectedPath
	path     string
	segments []string
	// forms are the textual spellings searched for inside a path text.
	forms []string
}

// protectedMatcher checks command text only; it never touches the file system.
type protectedMatcher struct {
	home    string
	user    string
	targets []protectedTarget
}

func newProtectedMatcher(p *policy.Policy) *protectedMatcher {
	m := &protectedMatcher{home: foldCase(p.Home.Dir), user: foldCase(p.Home.User)}
	for _, pp := range p.ProtectedPaths {
		normalized := foldCase(pp.Path)
		m.targets = append(m.targets, protectedTarget{
			entry:    pp,
			path:     normalized,
			segments: strings.Split(normalized, pathSep),
			forms:    m.forms(normalized),
		})
	}
	return m
}

// protectedDenials runs the protected path tests on a parsed command.
func protectedDenials(p *policy.Policy, cwd, command string, a shell.Analysis) []Explanation {
	m := newProtectedMatcher(p)
	basesAt, complete := m.basesAt(cwd, a.DirEvents)
	var out []Explanation
	if !complete {
		out = append(out, limitDenial(command, reasonTooManyDirChanges()))
	}
	// Past the cap the command is denied anyway, so relative words are not resolved against a partial set.
	out = append(out, m.denials(a.PathWords, basesAt, complete)...)
	for _, body := range a.Heredocs {
		out = append(out, m.textDenials(body)...)
	}
	for _, f := range a.Findings {
		if f.Kind == shell.KindPayloadDepth {
			out = append(out, limitDenial(f.Source, reasonNestedTooDeep()))
			break
		}
	}
	for _, u := range a.Unparsed {
		out = append(out, m.pieceDenials(u.Text, m.withHome(basesAt[min(u.DirEvents, len(basesAt)-1)]))...)
	}
	return out
}

// unparsedDenials runs the text test on a command that failed to parse, and the path test on its pieces against cwd and home.
func unparsedDenials(p *policy.Policy, cwd, command string) []Explanation {
	m := newProtectedMatcher(p)
	out := m.textDenials(command)
	for _, x := range m.pieceDenials(command, m.withHome(m.cwdBases(cwd))) {
		if !slices.ContainsFunc(out, func(y Explanation) bool { return y.Matched == x.Matched }) {
			out = append(out, x)
		}
	}
	return out
}

func limitDenial(source, reason string) Explanation {
	return Explanation{Subject: SubjectProtectedPath, Source: source, Verdict: VerdictDenied, Reason: reason}
}

// foldCase maps each rune to one representative of its simple case folding orbit, so that `ſ` and the Kelvin sign compare equal to `s` and `k`
// as on a case-insensitive file system.
func foldCase(s string) string {
	return strings.Map(foldRune, s)
}

func foldRune(r rune) rune {
	// The least member of an orbit that holds an ASCII letter is the ASCII capital, so ASCII lowercase is the representative.
	if r < utf8.RuneSelf {
		return unicode.ToLower(r)
	}
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	return unicode.ToLower(least)
}

// forms lists the absolute, `~/`, `~USER/`, HOME marker and literal `$HOME` spellings of a protected path.
func (m *protectedMatcher) forms(normalized string) []string {
	var forms []string
	if path.IsAbs(normalized) {
		forms = append(forms, normalized)
	}
	rel, ok := strings.CutPrefix(normalized, policy.TildePrefix)
	if !ok && m.home != "" {
		rel, ok = strings.CutPrefix(normalized, m.home+pathSep)
	}
	if !ok {
		return forms
	}
	forms = append(forms, policy.TildePrefix+rel, shell.HomeMarker+pathSep+rel,
		foldCase(homeVarShort)+pathSep+rel, foldCase(homeVarBraced)+pathSep+rel)
	if m.user != "" {
		forms = append(forms, policy.Tilde+m.user+pathSep+rel)
	}
	return forms
}

// baseSet is an immutable set of working directories; with returns a copy when it adds to it.
type baseSet struct {
	dirs []string
	seen map[string]bool
}

// with returns the set extended by dirs, and false when that would exceed maxBases.
func (s *baseSet) with(dirs []string) (*baseSet, bool) {
	next := s
	for _, dir := range dirs {
		if next.seen[dir] {
			continue
		}
		if len(next.dirs) == maxBases {
			return next, false
		}
		if next == s {
			next = &baseSet{dirs: slices.Clone(s.dirs), seen: maps.Clone(s.seen)}
		}
		next.seen[dir] = true
		next.dirs = append(next.dirs, dir)
	}
	return next, true
}

// basesAt replays the directory events from cwd and returns the bases in effect after each prefix of them, and false when they exceed maxBases.
// A change resolves against every base before it and keeps them, since it may fail or sit in a branch; a scope end restores the set of its start.
func (m *protectedMatcher) basesAt(cwd string, events []shell.DirEvent) ([][]string, bool) {
	cur, _ := (&baseSet{seen: map[string]bool{}}).with(m.cwdBases(cwd))
	out := make([][]string, 0, len(events)+1)
	out = append(out, cur.dirs)
	var saved []*baseSet
	complete := true
	for _, ev := range events {
		switch {
		case !complete:
		case ev.Kind == shell.DirScopeStart:
			saved = append(saved, cur)
		case ev.Kind == shell.DirScopeEnd && len(saved) > 0:
			cur, saved = saved[len(saved)-1], saved[:len(saved)-1]
		case ev.Kind == shell.DirChange:
			cur, complete = cur.with(m.changeDirs(ev, cur.dirs))
		}
		out = append(out, cur.dirs)
	}
	return out, complete
}

// changeDirs resolves the targets of a change against bases; a substitution also replaces the first From in each base with To.
func (m *protectedMatcher) changeDirs(ev shell.DirEvent, bases []string) []string {
	var dirs []string
	for _, target := range ev.Targets {
		dirs = append(dirs, m.resolve(foldCase(target), bases)...)
	}
	if !ev.Substitute {
		return dirs
	}
	from, to := foldCase(ev.From), foldCase(ev.To)
	for _, base := range bases {
		if strings.Contains(base, from) {
			dirs = append(dirs, m.resolve(strings.Replace(base, from, to, 1), bases)...)
		}
	}
	return dirs
}

func (m *protectedMatcher) cwdBases(cwd string) []string {
	if cwd == "" {
		return nil
	}
	return m.resolve(foldCase(cwd), nil)
}

// withHome returns bases plus the home directory, without changing bases.
func (m *protectedMatcher) withHome(bases []string) []string {
	home := m.home
	if home == "" {
		home = policy.Tilde
	}
	if slices.Contains(bases, home) {
		return bases
	}
	return append(slices.Clone(bases), home)
}

// denials reports each protected path once, preferring a word that names it on its own over one that reaches it only relative to a base,
// so the message points at the obvious word. A word that hit a limit is reported once as too complex.
func (m *protectedMatcher) denials(words []shell.PathWord, basesAt [][]string, resolveRelative bool) []Explanation {
	seen := make([]bool, len(m.targets))
	var out []Explanation
	complex := -1
	for _, relative := range []bool{false, true} {
		if relative && !resolveRelative {
			break
		}
		for k, word := range words {
			var bases []string
			if relative {
				bases = basesAt[min(word.DirEvents, len(basesAt)-1)]
			}
			i, ok, exceeded := m.match(word, bases, relative)
			if complex < 0 && (word.Truncated || exceeded) {
				complex = k
			}
			if !ok || seen[i] {
				continue
			}
			seen[i] = true
			out = append(out, m.denial(i, word.Source))
		}
	}
	if complex >= 0 {
		out = append(out, limitDenial(words[complex].Source, reasonTooComplexWord()))
	}
	return out
}

// textDenials runs only the text test on raw input.
func (m *protectedMatcher) textDenials(raw string) []Explanation {
	text := foldCase(raw)
	var out []Explanation
	for i, t := range m.targets {
		if textMatch(text, t) {
			out = append(out, m.denial(i, raw))
		}
	}
	return out
}

// pieceDenials runs the protected path tests on each piece of input that could not be parsed, split at whitespace and shell separators.
func (m *protectedMatcher) pieceDenials(text string, bases []string) []Explanation {
	var words []shell.PathWord
	for _, field := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(unparsedSeparators, r) }) {
		piece := strings.Map(dropQuote, field)
		words = append(words, shell.PathWord{Texts: []string{piece}, UnquotedGlob: strings.ContainsAny(piece, globChars), Source: field})
	}
	return m.denials(words, [][]string{bases}, true)
}

func dropQuote(r rune) rune {
	if strings.ContainsRune(unparsedQuotes, r) {
		return -1
	}
	return r
}

func (m *protectedMatcher) denial(i int, source string) Explanation {
	entry := m.targets[i].entry
	cause, advice := reasonProtectedPath(entry)
	return Explanation{
		Subject: SubjectProtectedPath, Source: source, Verdict: VerdictDenied,
		Layer: entry.Layer, Matched: entry.Text, Reason: cause, Advice: advice,
	}
}

// match returns the index of the first protected path the word names: by itself and as text, or with relative set, joined with a base.
// Besides the whole text, the path test also runs on path candidates inside the word; the last result reports that they exceeded maxAttached.
func (m *protectedMatcher) match(word shell.PathWord, bases []string, relative bool) (int, bool, bool) {
	attached, exceeded := 0, false
	for _, text := range word.Texts {
		text = foldCase(text)
		resolved := m.resolve(text, bases)
		for i, t := range m.targets {
			if (!relative && textMatch(text, t)) || pathMatch(resolved, t, word.UnquotedGlob) {
				return i, true, exceeded
			}
		}
		candidates, over := pathCandidates(text, maxAttached-attached)
		exceeded = exceeded || over
		attached += len(candidates)
		for _, candidate := range candidates {
			resolved := m.resolve(candidate, bases)
			for i, t := range m.targets {
				if pathMatch(resolved, t, word.UnquotedGlob) {
					return i, true, exceeded
				}
			}
		}
	}
	return 0, false, exceeded
}

// pathCandidates returns up to limit attached paths and pieces between attachedBoundaries, as in `../.ssh:/k`, and true when there are more.
func pathCandidates(text string, limit int) ([]string, bool) {
	out := attachedPaths(text, limit+1)
	out = append(out, separatedPieces(text, limit+1-len(out))...)
	if len(out) > limit {
		return out[:limit], true
	}
	return out, false
}

// attachedPaths returns up to limit suffixes of text where a path may start: after a short option letter and after each attachedBoundaries character.
func attachedPaths(text string, limit int) []string {
	var out []string
	if len(text) > shortOptionLen && text[0] == optionPrefixChar && isASCIILetter(text[1]) {
		out = append(out, text[shortOptionLen:])
	}
	for i := 0; i+1 < len(text) && len(out) < limit; i++ {
		if strings.IndexByte(attachedBoundaries, text[i]) >= 0 {
			out = append(out, text[i+1:])
		}
	}
	return out[:min(len(out), limit)]
}

// separatedPieces returns up to limit non-empty pieces of text before an attachedBoundaries character; the piece after the last one is an attached path.
func separatedPieces(text string, limit int) []string {
	var out []string
	start := 0
	for i := 0; i < len(text) && len(out) < limit; i++ {
		if strings.IndexByte(attachedBoundaries, text[i]) < 0 {
			continue
		}
		if i > start {
			out = append(out, text[start:i])
		}
		start = i + 1
	}
	return out
}

func isASCIILetter(c byte) bool {
	return c < unicode.MaxASCII && unicode.IsLetter(rune(c))
}

func pathMatch(resolved []string, t protectedTarget, glob bool) bool {
	for _, r := range resolved {
		if glob && globMatch(r, t.segments) {
			return true
		}
		if !glob && (r == t.path || strings.HasPrefix(r, t.path+pathSep)) {
			return true
		}
	}
	return false
}

// resolve returns the absolute forms of text, one per base when it is relative; with an unknown home directory, home paths stay under policy.Tilde like the protected paths.
func (m *protectedMatcher) resolve(text string, bases []string) []string {
	if strings.Contains(text, shell.OpaqueMarker) {
		return nil
	}
	if m.home != "" {
		text = strings.ReplaceAll(text, shell.HomeMarker, m.home)
	} else if rest, ok := strings.CutPrefix(text, shell.HomeMarker); ok {
		text = policy.Tilde + rest
	}
	if strings.Contains(text, shell.HomeMarker) {
		return nil
	}
	if rest, ok := cutDirPrefix(text, currentDirTilde); ok {
		return m.joinAll(rest, bases)
	}
	// The previous directory is not tracked, so it may be any base or home.
	if rest, ok := cutDirPrefix(text, previousDirTilde); ok {
		return append(m.joinAll(rest, bases), m.resolve(policy.Tilde+rest, nil)...)
	}
	if rest, ok := m.cutTilde(text); ok {
		if m.home == "" {
			return []string{policy.CleanHomeRelative(policy.Tilde + rest)}
		}
		return []string{path.Clean(m.home + rest)}
	}
	if path.IsAbs(text) {
		return []string{path.Clean(text)}
	}
	return m.joinAll(text, bases)
}

// cutTilde strips a leading `~` or `~USER` for the current user and returns the rest, which is empty or starts with a slash.
// Without a known user name any `~USER` may be the current user.
func (m *protectedMatcher) cutTilde(text string) (string, bool) {
	rest, ok := strings.CutPrefix(text, policy.Tilde)
	if !ok {
		return "", false
	}
	if rest == "" || strings.HasPrefix(rest, pathSep) {
		return rest, true
	}
	if m.user == "" {
		if i := strings.Index(rest, pathSep); i >= 0 {
			return rest[i:], true
		}
		return "", true
	}
	rest, ok = strings.CutPrefix(rest, m.user)
	if ok && (rest == "" || strings.HasPrefix(rest, pathSep)) {
		return rest, true
	}
	return "", false
}

// cutDirPrefix strips prefix when it is the whole first segment and returns the rest, which is empty or starts with a slash.
func cutDirPrefix(text, prefix string) (string, bool) {
	rest, ok := strings.CutPrefix(text, prefix)
	if !ok || (rest != "" && !strings.HasPrefix(rest, pathSep)) {
		return "", false
	}
	return rest, true
}

func (m *protectedMatcher) joinAll(text string, bases []string) []string {
	out := make([]string, 0, len(bases))
	for _, base := range bases {
		joined := base + pathSep + text
		if strings.HasPrefix(base, policy.Tilde) {
			out = append(out, policy.CleanHomeRelative(joined))
			continue
		}
		out = append(out, path.Clean(joined))
	}
	return out
}

// globMatch compares a pattern segment by segment, so it matches when it names the protected path or something inside it, never an ancestor alone.
func globMatch(pattern string, protected []string) bool {
	segments := strings.Split(pattern, pathSep)
	if len(segments) < len(protected) {
		return false
	}
	for i, name := range protected {
		if !segmentMatch(segments[i], name) {
			return false
		}
	}
	return true
}

// segmentMatch lets a wildcard match a leading dot, as bash dotglob, GLOBIGNORE and zsh globdots do, except in a segment of only `*`,
// so that `~/*` stays a parent of the protected paths. An extended glob group matches anything.
func segmentMatch(pattern, name string) bool {
	if pattern != "" && strings.Trim(pattern, anyText) == "" && strings.HasPrefix(name, dotPrefix) {
		return false
	}
	pattern = strings.ReplaceAll(pattern, shell.ExtGlobMarker, anyText)
	ok, err := path.Match(pattern, name)
	if err != nil {
		return pattern == name
	}
	return ok
}

// textMatch finds a spelling of the protected path inside text, such as an attached `--key=` value, at a segment boundary.
func textMatch(text string, t protectedTarget) bool {
	for _, form := range t.forms {
		for from := 0; ; {
			i := strings.Index(text[from:], form)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(form)
			if leftBoundary(text, start, form) && rightBoundary(text, end) {
				return true
			}
			from = start + 1
		}
	}
	return false
}

// leftBoundary: a tilde form must not be a directory called `~`; other forms count wherever they start, as in `-T/abs` or `file:///abs`.
func leftBoundary(text string, start int, form string) bool {
	return start == 0 || form[0] != tildeChar || text[start-1] != pathSepChar
}

func rightBoundary(text string, end int) bool {
	if end == len(text) {
		return true
	}
	next := rune(text[end])
	return next == pathSepChar || !isSegmentChar(next)
}

func isSegmentChar(r rune) bool {
	return r > unicode.MaxASCII || unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(segmentChars, r)
}
