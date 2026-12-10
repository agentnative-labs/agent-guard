package policy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/rules"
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
	if len(e.Tokens) > len(argv) {
		return false
	}
	for i, tok := range e.Tokens {
		if argv[i] != tok {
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
	Name  string
	Allow []Entry
	Deny  []Entry
	Rules map[string]RuleRef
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
	DefaultRole string
	DenyAlways  []Entry
	Roles       map[string]*ResolvedRole
	Agents      map[string]string
}

// RoleFor returns the role name for an agent; an unknown or empty agent gets the default role.
func (p *Policy) RoleFor(agent string) string {
	if role, ok := p.Agents[agent]; ok && agent != "" {
		return role
	}
	return p.DefaultRole
}

// Source is one policy file tagged with its layer.
type Source struct {
	Layer Layer
	File  File
}

// Merge validates each source and merges them; sources must be ordered from lowest to highest layer.
func Merge(sources ...Source) (*Policy, error) {
	p := &Policy{
		Roles:  map[string]*ResolvedRole{},
		Agents: map[string]string{},
	}
	for _, s := range sources {
		if err := validateFile(s.File); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Layer, err)
		}
		if err := p.apply(s); err != nil {
			return nil, fmt.Errorf("%s: %w", s.Layer, err)
		}
	}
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

func (p *Policy) apply(s Source) error {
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
	for name, role := range s.File.Roles {
		resolved := p.Roles[name]
		if resolved == nil {
			resolved = &ResolvedRole{Name: name, Rules: map[string]RuleRef{}}
			p.Roles[name] = resolved
		}
		if err := extendRole(resolved, role, s.Layer); err != nil {
			return fmt.Errorf("role %q: %w", name, err)
		}
	}
	for agent, role := range s.File.Agents {
		p.Agents[agent] = role
	}
	return nil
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
	for name, project := range f.Projects {
		for roleName, role := range project.Roles {
			if err := validateRole(role); err != nil {
				return fmt.Errorf("project %q role %q: %w", name, roleName, err)
			}
		}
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
