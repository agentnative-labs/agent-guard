// Package trust stores which repository policy files the user approved, by project key and content hash.
package trust

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	FileName = "trust.json"
	Version  = 1

	tempPattern = ".trust-*.tmp"
	jsonIndent  = "  "
)

const (
	fileMode os.FileMode = 0o600
	dirMode  os.FileMode = 0o755
)

type Record struct {
	Project   string `json:"project"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	TrustedAt string `json:"trusted_at"`
}

type Store struct {
	Version int      `json:"version"`
	Records []Record `json:"records"`
}

// Path returns the trust store location inside the agent-guard config directory.
func Path(configDir string) string {
	return filepath.Join(configDir, FileName)
}

var errTrailingData = errors.New("unexpected data after the JSON document")

// Load reads the store strictly; a missing file is an empty store.
func Load(path string) (Store, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Store{Version: Version}, nil
	}
	if err != nil {
		return Store{}, err
	}
	var s Store
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Store{}, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Store{}, fmt.Errorf("%s: %w", path, errTrailingData)
	}
	if s.Version != Version {
		return Store{}, fmt.Errorf("%s: unsupported version %d, expected %d", path, s.Version, Version)
	}
	return s, nil
}

// Trusted reports whether any record approves this content for the project, from whichever clone or worktree it was trusted.
func (s Store) Trusted(project, sha256 string) bool {
	return slices.ContainsFunc(s.Records, func(r Record) bool {
		return r.Project == project && r.SHA256 == sha256
	})
}

// Add records a trust, replacing an earlier record for the same project and path.
func (s *Store) Add(project, path, sha256 string, at time.Time) {
	s.Records = slices.DeleteFunc(s.Records, func(r Record) bool {
		return r.Project == project && r.Path == path
	})
	s.Records = append(s.Records, Record{Project: project, Path: path, SHA256: sha256, TrustedAt: at.UTC().Format(time.RFC3339)})
}

// Remove drops every record of the project and returns how many there were.
func (s *Store) Remove(project string) int {
	before := len(s.Records)
	s.Records = slices.DeleteFunc(s.Records, func(r Record) bool { return r.Project == project })
	return before - len(s.Records)
}

// Save replaces the store atomically. Two overlapping saves can lose one update; trust is an interactive command, so that is accepted.
func Save(path string, s Store) error {
	s.Version = Version
	if s.Records == nil {
		s.Records = []Record{}
	}
	data, err := json.MarshalIndent(s, "", jsonIndent)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.Write(append(data, '\n'))
	cerr := tmp.Chmod(fileMode)
	serr := tmp.Sync()
	if clerr := tmp.Close(); werr != nil || cerr != nil || serr != nil || clerr != nil {
		return errors.Join(werr, cerr, serr, clerr)
	}
	return os.Rename(tmp.Name(), path)
}
