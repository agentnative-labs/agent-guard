// Package harness detects, wires and diagnoses the supported agent harnesses.
package harness

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Change says what installing or uninstalling does to one settings file.
type Change int

const (
	ChangeNone Change = iota
	ChangeAdd
	ChangeUpdate
	ChangeRemove
)

// Status is the outcome of one doctor check.
type Status string

const (
	StatusOK   Status = "ok"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
)

const nameSeparator = ","

// Detection reports whether a harness is present, by which signal, and where its settings live.
type Detection struct {
	Found        bool
	Signal       string
	SettingsPath string
}

// Plan is the computed change to one settings file; Apply performs it.
type Plan struct {
	Harness string
	Path    string
	// Target is the file that is written; it differs from Path when Path is a symbolic link.
	Target string
	Change Change
	// Old and New are the updated entry before and after; Removed lists entries that are deleted.
	Old     string
	New     string
	Removed []string
	Created bool
	// Item names what the plan adds or removes, for messages.
	Item string
	// DeletesFile removes Path instead of writing it; SkipsBackup writes without a backup.
	DeletesFile bool
	SkipsBackup bool
	// Note is shown after the change is applied.
	Note string
	// UsesAgent is set when the hook command carries the role identity; Agent is the name in use, empty for none.
	UsesAgent bool
	Agent     string

	content  []byte
	original []byte
	mode     os.FileMode
}

// Check is one line of doctor output.
type Check struct {
	Name   string
	Status Status
	Detail string
}

// Harness is one supported agent harness; later harnesses add one value to registry.
type Harness struct {
	Name          string
	Detect        func(Env) Detection
	Snippet       func(Env) (string, error)
	PlanInstall   func(Env) (Plan, error)
	PlanUninstall func(Env) (Plan, error)
	Diagnose      func(Env) []Check
	// WithAgent returns the harness with NAME baked into its hook command; nil when the harness has its own agent identity.
	WithAgent func(name string) Harness
}

var registry = []Harness{claude, codex, pi}

// A leading '-' would read as a flag and a leading '.' as a hidden or relative name.
var agentNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// ValidateAgentName rejects a role identity that is not a plain shell word.
func ValidateAgentName(name string) error {
	if !agentNamePattern.MatchString(name) {
		return fmt.Errorf("invalid agent name %q: start with a letter or digit, then use letters, digits, '_', '.' and '-'", name)
	}
	return nil
}

// All returns every supported harness.
func All() []Harness {
	return slices.Clone(registry)
}

// Names returns the supported harness names.
func Names() []string {
	names := make([]string, 0, len(registry))
	for _, h := range registry {
		names = append(names, h.Name)
	}
	return names
}

// Select returns the named harnesses, or all of them when names is empty.
func Select(names []string) ([]Harness, error) {
	if len(names) == 0 {
		return All(), nil
	}
	var out []Harness
	for _, name := range names {
		i := slices.IndexFunc(registry, func(h Harness) bool { return h.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("unknown harness %q, supported: %s", name, strings.Join(Names(), nameSeparator+" "))
		}
		if !slices.ContainsFunc(out, func(h Harness) bool { return h.Name == name }) {
			out = append(out, registry[i])
		}
	}
	return out, nil
}

// ParseNames splits a --harness value into names.
func ParseNames(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, nameSeparator)
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}
