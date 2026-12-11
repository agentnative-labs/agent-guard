package engine

import (
	"path"
	"strings"
	"unicode"

	"github.com/semiherdogan/agent-guard/internal/policy"
	"github.com/semiherdogan/agent-guard/internal/shell"
)

const (
	pathSep      = "/"
	dotPrefix    = "."
	tildeChar    = '~'
	pathSepChar  = '/'
	segmentChars = "._-~+"
	anyText      = "*"

	// Unparsed strings such as a `zsh -c` payload keep HOME as written.
	homeVarShort  = "$HOME"
	homeVarBraced = "${HOME}"
	// Tilde prefixes for the current and the previous working directory.
	currentDirTilde  = "~+"
	previousDirTilde = "~-"

	// maxBases bounds the working directories that cd and pushd targets can lead to.
	maxBases = 32
	// maxAttached bounds the attached path candidates taken from one word.
	maxAttached = 16
	// attachedBoundaries end an option name or prefix after which a path may start, as in `--key=PATH`, `host:PATH` or `@PATH`.
	attachedBoundaries = "=:,@"
	optionPrefixChar   = '-'
	// shortOptionLen is the length of `-X`, after which a short option's value may be attached.
	shortOptionLen = 2
)

// protectedTarget is a protected path in lowercase, since the common macOS file system is case-insensitive.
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
	bases   []string
	// tooManyBases means the directory changes lead to more than maxBases directories, so relative paths were not fully resolved.
	tooManyBases bool
}

// newProtectedMatcher resolves directory changes in order, each against every base collected before it, starting from cwd.
func newProtectedMatcher(p *policy.Policy, cwd string, dirChanges []string) *protectedMatcher {
	m := &protectedMatcher{home: strings.ToLower(p.Home.Dir), user: strings.ToLower(p.Home.User)}
	for _, pp := range p.ProtectedPaths {
		normalized := strings.ToLower(pp.Path)
		m.targets = append(m.targets, protectedTarget{
			entry:    pp,
			path:     normalized,
			segments: strings.Split(normalized, pathSep),
			forms:    m.forms(normalized),
		})
	}
	seen := map[string]bool{}
	add := func(dirs []string) bool {
		for _, dir := range dirs {
			if seen[dir] {
				continue
			}
			if len(m.bases) == maxBases {
				return false
			}
			seen[dir] = true
			m.bases = append(m.bases, dir)
		}
		return true
	}
	if cwd != "" {
		add(m.resolve(strings.ToLower(cwd), nil))
	}
	for _, target := range dirChanges {
		if !add(m.resolve(strings.ToLower(target), m.bases)) {
			m.tooManyBases = true
			break
		}
	}
	return m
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
		strings.ToLower(homeVarShort)+pathSep+rel, strings.ToLower(homeVarBraced)+pathSep+rel)
	if m.user != "" {
		forms = append(forms, policy.Tilde+m.user+pathSep+rel)
	}
	return forms
}

// denials reports each protected path once, preferring a word that names it on its own over one that reaches it only relative to a base, so the message points at the obvious word.
func (m *protectedMatcher) denials(words []shell.PathWord) []Explanation {
	seen := make([]bool, len(m.targets))
	var out []Explanation
	for _, relative := range []bool{false, true} {
		for _, word := range words {
			i, ok := m.match(word, relative)
			if !ok || seen[i] {
				continue
			}
			seen[i] = true
			out = append(out, m.denial(i, word.Source))
		}
	}
	return out
}

// textDenials runs only the text test on raw input that could not be parsed.
func (m *protectedMatcher) textDenials(raw string) []Explanation {
	text := strings.ToLower(raw)
	var out []Explanation
	for i, t := range m.targets {
		if textMatch(text, t) {
			out = append(out, m.denial(i, raw))
		}
	}
	return out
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
// Besides the whole text, the path test also runs on paths attached to an option or prefix inside the word.
func (m *protectedMatcher) match(word shell.PathWord, relative bool) (int, bool) {
	var bases []string
	if relative {
		bases = m.bases
	}
	attached := 0
	for _, text := range word.Texts {
		text = strings.ToLower(text)
		resolved := m.resolve(text, bases)
		for i, t := range m.targets {
			if (!relative && textMatch(text, t)) || pathMatch(resolved, t, word.UnquotedGlob) {
				return i, true
			}
		}
		candidates := attachedPaths(text, maxAttached-attached)
		attached += len(candidates)
		for _, candidate := range candidates {
			resolved := m.resolve(candidate, bases)
			for i, t := range m.targets {
				if pathMatch(resolved, t, word.UnquotedGlob) {
					return i, true
				}
			}
		}
	}
	return 0, false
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
func (m *protectedMatcher) cutTilde(text string) (string, bool) {
	rest, ok := strings.CutPrefix(text, policy.Tilde)
	if !ok {
		return "", false
	}
	if rest == "" || strings.HasPrefix(rest, pathSep) {
		return rest, true
	}
	if m.user == "" {
		return "", false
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

// segmentMatch follows the shell: a wildcard does not match a leading dot. An extended glob group is treated as matching anything, a leading dot included.
func segmentMatch(pattern, name string) bool {
	extGlob := strings.Contains(pattern, shell.ExtGlobMarker)
	if !extGlob && strings.HasPrefix(name, dotPrefix) && !strings.HasPrefix(pattern, dotPrefix) {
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
