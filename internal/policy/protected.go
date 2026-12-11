package policy

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
)

const (
	// TildePrefix starts a protected path relative to the home directory.
	TildePrefix = "~/"
	// Tilde is the canonical root of a home-relative path when the home directory is unknown.
	Tilde = "~"

	pathRoot     = "/"
	userEnv      = "USER"
	protectedKey = "protected_paths"
)

// Home is the home directory and user name protected paths are resolved against; an empty Dir means unknown.
type Home struct {
	Dir  string
	User string
}

// CurrentHome reads the home directory and user name from the environment only, so it never touches the file system.
func CurrentHome() Home {
	h := Home{User: os.Getenv(userEnv)}
	if dir, err := os.UserHomeDir(); err == nil && path.IsAbs(dir) {
		h.Dir = path.Clean(dir)
	}
	return h
}

// ProtectedPath is a protected_paths entry: Text as written, Path normalized (absolute, or under Tilde when the home directory is unknown).
type ProtectedPath struct {
	Text  string
	Path  string
	Layer Layer
}

// CleanHomeRelative cleans p, which is Tilde or starts with TildePrefix, without letting `..` leave the home directory.
func CleanHomeRelative(p string) string {
	cleaned := path.Clean(pathRoot + strings.TrimPrefix(p, Tilde))
	if cleaned == pathRoot {
		return Tilde
	}
	return Tilde + cleaned
}

func newProtectedPath(text string, layer Layer, home Home) (ProtectedPath, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return ProtectedPath{}, errors.New("empty entry")
	}
	var normalized string
	switch {
	case strings.HasPrefix(trimmed, TildePrefix) && home.Dir != "":
		normalized = path.Clean(home.Dir + pathRoot + strings.TrimPrefix(trimmed, TildePrefix))
	case strings.HasPrefix(trimmed, TildePrefix):
		normalized = CleanHomeRelative(trimmed)
	case path.IsAbs(trimmed):
		normalized = path.Clean(trimmed)
	default:
		return ProtectedPath{}, fmt.Errorf("%q must be absolute or start with %s", text, TildePrefix)
	}
	switch {
	case normalized == pathRoot:
		return ProtectedPath{}, fmt.Errorf("%q is the root directory", text)
	case normalized == Tilde || (home.Dir != "" && strings.EqualFold(normalized, home.Dir)):
		return ProtectedPath{}, fmt.Errorf("%q is the home directory itself", text)
	}
	return ProtectedPath{Text: text, Path: normalized, Layer: layer}, nil
}
