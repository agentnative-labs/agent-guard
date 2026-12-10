package policy

// SupportedVersion is the only schema version this binary reads.
const SupportedVersion = 1

// Wildcard as a lone allow or deny entry matches any command.
const Wildcard = "*"

// File is the on-disk schema of one policy layer.
type File struct {
	Version     int                `yaml:"version"`
	DefaultRole string             `yaml:"default_role"`
	DenyAlways  []string           `yaml:"deny_always"`
	Roles       map[string]Role    `yaml:"roles"`
	Agents      map[string]string  `yaml:"agents"`
	Projects    map[string]Project `yaml:"projects"`
}

type Role struct {
	Allow []string          `yaml:"allow"`
	Deny  []string          `yaml:"deny"`
	Rules map[string]string `yaml:"rules"`
}

// Project is declared so real policy files parse; it is not applied yet.
type Project struct {
	Roles map[string]Role `yaml:"roles"`
}
