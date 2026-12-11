package policy

// SupportedVersion is the only schema version this binary reads.
const SupportedVersion = 1

// Wildcard as a lone allow or deny entry matches any command.
const Wildcard = "*"

// File is the on-disk schema of one policy layer.
type File struct {
	Version     int      `yaml:"version"`
	DefaultRole string   `yaml:"default_role"`
	DenyAlways  []string `yaml:"deny_always"`
	// ProtectedPaths has no counterpart in ProjectLayer, so strict decoding keeps project layers from changing it.
	ProtectedPaths []string                `yaml:"protected_paths"`
	Roles          map[string]Role         `yaml:"roles"`
	Agents         map[string]string       `yaml:"agents"`
	Projects       map[string]ProjectLayer `yaml:"projects"`
}

// Role extends an existing role or, with Extends, defines a new one that inherits from another.
type Role struct {
	Extends string            `yaml:"extends"`
	Allow   []string          `yaml:"allow"`
	Deny    []string          `yaml:"deny"`
	Rules   map[string]string `yaml:"rules"`
	// IgnoreProtectedPaths is a pointer so an unset value can inherit from the parent role.
	IgnoreProtectedPaths *bool `yaml:"ignore_protected_paths"`
}

// ProjectLayer is the schema shared by a repository file and a `projects:` entry of the global policy.
type ProjectLayer struct {
	Roles       map[string]ProjectRole `yaml:"roles"`
	DefineRoles map[string]DefinedRole `yaml:"define_roles"`
	Agents      map[string]string      `yaml:"agents"`
}

// ProjectRole extends an existing role; project layers cannot set rules.
type ProjectRole struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

type DefinedRole struct {
	Extends string   `yaml:"extends"`
	Allow   []string `yaml:"allow"`
	Deny    []string `yaml:"deny"`
}

// ProjectFile is the on-disk schema of a repository policy file.
type ProjectFile struct {
	Version      int `yaml:"version"`
	ProjectLayer `yaml:",inline"`
}
