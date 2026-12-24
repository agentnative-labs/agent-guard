package policy

import (
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/rules"
)

// Entry is an allow, deny or deny_always pattern, tokenized once at load time.
type Entry struct {
	Text   string
	Tokens []string
	Layer  Layer
}

func newEntry(text string, layer Layer) (Entry, error) {
	tokens := strings.Fields(text)
	if len(tokens) == 0 {
		return Entry{}, errors.New("empty allow/deny entry")
	}
	return Entry{Text: text, Tokens: tokens, Layer: layer}, nil
}

func (e Entry) IsWildcard() bool {
	return len(e.Tokens) == 1 && e.Tokens[0] == Wildcard
}

// Matches reports whether the entry is a token prefix of argv.
func (e Entry) Matches(argv []string) bool {
	if e.IsWildcard() {
		return true
	}
	return tokensPrefix(e.Tokens, argv)
}

// Extends reports whether argv is a proper token prefix of the entry, so appending words to argv could make it match.
// A wildcard already matches every argv and never extends one.
func (e Entry) Extends(argv []string) bool {
	if e.IsWildcard() || len(e.Tokens) <= len(argv) {
		return false
	}
	return tokensPrefix(argv, e.Tokens)
}

// tokensPrefix reports whether prefix is a token prefix of words.
func tokensPrefix(prefix, words []string) bool {
	if len(prefix) > len(words) {
		return false
	}
	for i, tok := range prefix {
		if words[i] != tok {
			return false
		}
	}
	return true
}

// RuleRef names the rule governing a command and remembers where it was set.
type RuleRef struct {
	Name  string
	Layer Layer
}

type ResolvedRole struct {
	Name                 string
	Allow                []Entry
	Deny                 []Entry
	Rules                map[string]RuleRef
	IgnoreProtectedPaths bool

	// ignoreSet records that a layer set IgnoreProtectedPaths on this role, so extends does not overwrite it.
	ignoreSet bool
}

// Unrestricted reports whether the role allows any command.
func (r *ResolvedRole) Unrestricted() bool {
	for _, e := range r.Allow {
		if e.IsWildcard() {
			return true
		}
	}
	return false
}

// Policy is the merge of all layers.
type Policy struct {
	DefaultRole    string
	DenyAlways     []Entry
	ProtectedPaths []ProtectedPath
	// Home is what ProtectedPaths were normalized with; matching expands `~` and $HOME with the same value.
	Home   Home
	Roles  map[string]*ResolvedRole
	Agents map[string]string
}

// RoleFor returns the role name for an agent; an unknown or empty agent gets the default role.
func (p *Policy) RoleFor(agent string) string {
	if role, ok := p.Agents[agent]; ok && agent != "" {
		return role
	}
	return p.DefaultRole
}

// Source is one policy layer: File for the built-in and global layers, Project for the project layers.
type Source struct {
	Layer   Layer
	File    File
	Project ProjectLayer
}

// Merge is MergeWithHome with an unknown home directory.
func Merge(sources ...Source) (*Policy, error) {
	return MergeWithHome(Home{}, sources...)
}

// MergeWithHome validates each source and merges them; sources must be ordered from lowest to highest layer.
func MergeWithHome(home Home, sources ...Source) (*Policy, error) {
	p := &Policy{
		Home:   home,
		Roles:  map[string]*ResolvedRole{},
		Agents: map[string]string{},
	}
	parents := map[string]string{}
	for i, s := range sources {
		if s.Layer.isProject() {
			if err := p.applyProject(s.Project, s.Layer, parents); err != nil {
				return nil, fmt.Errorf("%s: %w", s.Layer, err)
			}
			continue
		}
		if err := validateFile(s.File); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Layer, err)
		}
		if err := p.apply(s, parents); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Layer, err)
		}
		if err := validateProjectEntries(home, sources[:i+1]); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Layer, err)
		}
	}
	p.inherit(parents)
	if _, ok := p.Roles[p.DefaultRole]; !ok {
		return nil, fmt.Errorf("default_role %q is not a defined role", p.DefaultRole)
	}
	for agent, role := range p.Agents {
		if _, ok := p.Roles[role]; !ok {
			return nil, fmt.Errorf("agent %q maps to undefined role %q", agent, role)
		}
	}
	return p, nil
}

func (p *Policy) apply(s Source, parents map[string]string) error {
	if err := p.checkFileExtends(s.File.Roles); err != nil {
		return err
	}
	if s.File.DefaultRole != "" {
		p.DefaultRole = s.File.DefaultRole
	}
	for _, text := range s.File.DenyAlways {
		e, err := newEntry(text, s.Layer)
		if err != nil {
			return fmt.Errorf("deny_always: %w", err)
		}
		p.DenyAlways = append(p.DenyAlways, e)
	}
	for _, text := range s.File.ProtectedPaths {
		pp, err := newProtectedPath(text, s.Layer, p.Home)
		if err != nil {
			return fmt.Errorf("%s: %w", protectedKey, err)
		}
		p.ProtectedPaths = append(p.ProtectedPaths, pp)
	}
	for name, role := range s.File.Roles {
		resolved := p.Roles[name]
		if resolved == nil {
			resolved = &ResolvedRole{Name: name, Rules: map[string]RuleRef{}}
			p.Roles[name] = resolved
		}
		if err := extendRole(resolved, role, s.Layer); err != nil {
			return fmt.Errorf("role %q: %w", name, err)
		}
		if role.Extends != "" {
			parents[name] = role.Extends
		}
	}
	for agent, role := range s.File.Agents {
		p.Agents[agent] = role
	}
	return nil
}

// applyProject adds a project layer. Every role it names must be visible: defined by a lower layer or by its own define_roles.
func (p *Policy) applyProject(l ProjectLayer, layer Layer, parents map[string]string) error {
	local := map[string]string{}
	for name, def := range l.DefineRoles {
		if def.Extends != "" {
			local[name] = def.Extends
		}
	}
	for _, name := range slices.Sorted(maps.Keys(l.DefineRoles)) {
		if _, ok := p.Roles[name]; ok {
			return fmt.Errorf("define_roles: %q is already a defined role", name)
		}
		if err := checkParent(p, name, l.DefineRoles[name].Extends, l.DefineRoles); err != nil {
			return fmt.Errorf("define_roles: %w", err)
		}
		if err := checkExtendsCycle(local, name); err != nil {
			return fmt.Errorf("define_roles: %w", err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(l.DefineRoles)) {
		def := l.DefineRoles[name]
		role := &ResolvedRole{Name: name, Rules: map[string]RuleRef{}}
		if err := extendRole(role, Role{Allow: def.Allow, Deny: def.Deny}, layer); err != nil {
			return fmt.Errorf("define_roles: %q: %w", name, err)
		}
		p.Roles[name] = role
		if def.Extends != "" {
			parents[name] = def.Extends
		}
	}
	for _, name := range slices.Sorted(maps.Keys(l.Roles)) {
		resolved := p.Roles[name]
		if resolved == nil {
			return fmt.Errorf("roles: %q is not a defined role", name)
		}
		if err := extendRole(resolved, Role{Allow: l.Roles[name].Allow, Deny: l.Roles[name].Deny}, layer); err != nil {
			return fmt.Errorf("role %q: %w", name, err)
		}
	}
	for agent, role := range l.Agents {
		if _, ok := p.Roles[role]; !ok {
			return fmt.Errorf("agent %q maps to undefined role %q", agent, role)
		}
		p.Agents[agent] = role
	}
	return nil
}

// checkFileExtends validates the roles of a File layer that use extends.
func (p *Policy) checkFileExtends(roles map[string]Role) error {
	local := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(roles)) {
		parent := roles[name].Extends
		if parent == "" {
			continue
		}
		if _, exists := p.Roles[name]; exists {
			return fmt.Errorf("role %q already exists, an existing role cannot be re-parented with extends", name)
		}
		if err := checkParent(p, name, parent, roles); err != nil {
			return err
		}
		local[name] = parent
	}
	for _, name := range slices.Sorted(maps.Keys(local)) {
		if err := checkExtendsCycle(local, name); err != nil {
			return err
		}
	}
	return nil
}

// checkParent requires the parent to be defined by a lower layer or by the same layer (own).
func checkParent[V any](p *Policy, name, parent string, own map[string]V) error {
	if parent == "" {
		return nil
	}
	_, inLayer := own[parent]
	_, lower := p.Roles[parent]
	if !inLayer && !lower {
		return fmt.Errorf("%q extends undefined role %q", name, parent)
	}
	return nil
}

// checkExtendsCycle follows extends within one layer (local maps child to parent); lower layers cannot extend roles defined later, so cycles stay inside a layer.
func checkExtendsCycle(local map[string]string, start string) error {
	path := []string{start}
	seen := map[string]bool{start: true}
	for cur := start; ; {
		next, ok := local[cur]
		if !ok {
			return nil
		}
		path = append(path, next)
		if seen[next] {
			return fmt.Errorf("%q is part of an extends cycle: %s", start, strings.Join(path, " -> "))
		}
		seen[next] = true
		cur = next
	}
}

// inherit runs after all layers so a child gets its parent's final entries and rules, each keeping its own layer.
func (p *Policy) inherit(parents map[string]string) {
	done := map[string]bool{}
	var resolve func(name string)
	resolve = func(name string) {
		parentName, ok := parents[name]
		if done[name] || !ok {
			return
		}
		done[name] = true
		resolve(parentName)
		parent, child := p.Roles[parentName], p.Roles[name]
		child.Allow = append(slices.Clone(parent.Allow), child.Allow...)
		child.Deny = append(slices.Clone(parent.Deny), child.Deny...)
		rules := maps.Clone(parent.Rules)
		maps.Copy(rules, child.Rules)
		child.Rules = rules
		if !child.ignoreSet {
			child.IgnoreProtectedPaths = parent.IgnoreProtectedPaths
		}
	}
	for _, name := range slices.Sorted(maps.Keys(parents)) {
		resolve(name)
	}
}

// validateProjectEntries checks every `projects:` entry of the last source against the layers up to it, so no repository file can make the global policy invalid.
func validateProjectEntries(home Home, base []Source) error {
	projects := base[len(base)-1].File.Projects
	if len(projects) == 0 {
		return nil
	}
	stripped := slices.Clone(base)
	for i := range stripped {
		stripped[i].File.Projects = nil
	}
	for _, key := range slices.Sorted(maps.Keys(projects)) {
		if _, err := MergeWithHome(home, append(stripped, Source{Layer: LayerProjectEntry, Project: projects[key]})...); err != nil {
			return fmt.Errorf("projects entry %q: %w", key, err)
		}
	}
	return nil
}

// NormalizeProjectKey lowercases remote keys so they match the normalized origin URL; path keys keep their case and are cleaned lexically, symlinks are not resolved.
func NormalizeProjectKey(key string) string {
	if filepath.IsAbs(key) {
		return filepath.Clean(key)
	}
	return strings.ToLower(key)
}

func extendRole(dst *ResolvedRole, src Role, layer Layer) error {
	for _, text := range src.Allow {
		e, err := newEntry(text, layer)
		if err != nil {
			return fmt.Errorf("allow: %w", err)
		}
		dst.Allow = append(dst.Allow, e)
	}
	for _, text := range src.Deny {
		e, err := newEntry(text, layer)
		if err != nil {
			return fmt.Errorf("deny: %w", err)
		}
		dst.Deny = append(dst.Deny, e)
	}
	for command, rule := range src.Rules {
		dst.Rules[command] = RuleRef{Name: rule, Layer: layer}
	}
	if src.IgnoreProtectedPaths != nil {
		dst.IgnoreProtectedPaths, dst.ignoreSet = *src.IgnoreProtectedPaths, true
	}
	return nil
}

func validateFile(f File) error {
	if f.Version != SupportedVersion {
		return fmt.Errorf("unsupported version %d, expected %d", f.Version, SupportedVersion)
	}
	for _, text := range f.DenyAlways {
		if strings.TrimSpace(text) == "" {
			return errors.New("deny_always: empty allow/deny entry")
		}
	}
	for name, role := range f.Roles {
		if err := validateRole(role); err != nil {
			return fmt.Errorf("role %q: %w", name, err)
		}
	}
	seen := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(f.Projects)) {
		normalized := NormalizeProjectKey(key)
		if other, ok := seen[normalized]; ok {
			return fmt.Errorf("projects: %q and %q name the same project", other, key)
		}
		seen[normalized] = key
	}
	return nil
}

func validateRole(r Role) error {
	for _, text := range r.Allow {
		if strings.TrimSpace(text) == "" {
			return errors.New("allow: empty allow/deny entry")
		}
	}
	for _, text := range r.Deny {
		if strings.TrimSpace(text) == "" {
			return errors.New("deny: empty allow/deny entry")
		}
	}
	for command, rule := range r.Rules {
		if !rules.Registered(rule) {
			return fmt.Errorf("rules: %q names unregistered rule %q", command, rule)
		}
	}
	return nil
}
