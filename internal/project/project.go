// Package project identifies the project a working directory belongs to, without running git.
package project

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/fsread"
)

// maxGitFileSize bounds each git metadata file read on every hook call.
const maxGitFileSize = 1 << 20

const (
	gitEntryName   = ".git"
	gitConfigName  = "config"
	commonDirName  = "commondir"
	gitDirPrefix   = "gitdir:"
	remoteSection  = "remote"
	originRemote   = "origin"
	urlKey         = "url"
	schemeSep      = "://"
	scpHostSep     = ":"
	userInfoSep    = "@"
	pathSep        = "/"
	gitSuffix      = ".git"
	sectionOpen    = "["
	sectionClose   = "]"
	subsectionMark = `"`
	keyValueSep    = "="
	commentMarks   = "#;"
)

// Project is the identity of a working directory: its git root (or the directory itself) and the key project rules are looked up by.
type Project struct {
	Root   string
	Key    string
	HasGit bool
}

// Find resolves dir and walks up to its git root. Missing or malformed git metadata falls back to the path key; only an unresolvable dir is an error.
func Find(dir string) (Project, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Project{}, err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		// A directory that does not exist has no project files to apply, so the lexical path is its identity.
		if errors.Is(err, fs.ErrNotExist) {
			return Project{Root: abs, Key: abs}, nil
		}
		return Project{}, err
	}
	root, gitPath, info, ok := findGitRoot(resolved)
	if !ok {
		return Project{Root: resolved, Key: resolved}, nil
	}
	p := Project{Root: root, Key: root, HasGit: true}
	if key := NormalizeURL(originURL(gitPath, info)); key != "" {
		p.Key = key
	}
	return p, nil
}

func findGitRoot(dir string) (string, string, fs.FileInfo, bool) {
	for {
		gitPath := filepath.Join(dir, gitEntryName)
		if info, err := os.Lstat(gitPath); err == nil && (info.IsDir() || info.Mode().IsRegular()) {
			return dir, gitPath, info, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", "", nil, false
		}
		dir = parent
	}
}

// originURL returns the url of remote "origin", or "" when it cannot be determined.
func originURL(gitPath string, info fs.FileInfo) string {
	if info.IsDir() {
		return scanOrigin(filepath.Join(gitPath, gitConfigName))
	}
	gitDir, ok := readGitDir(gitPath)
	if !ok {
		return ""
	}
	// Worktrees keep the shared config in the common dir; submodules keep it in their own git dir.
	if data, err := readGitFile(filepath.Join(gitDir, commonDirName)); err == nil {
		common := strings.TrimSpace(string(data))
		if common == "" {
			return ""
		}
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
		return scanOrigin(filepath.Join(common, gitConfigName))
	}
	return scanOrigin(filepath.Join(gitDir, gitConfigName))
}

func readGitFile(path string) ([]byte, error) {
	return fsread.Read(path, maxGitFileSize, fsread.FollowLinks)
}

func readGitDir(gitFile string) (string, bool) {
	data, err := readGitFile(gitFile)
	if err != nil {
		return "", false
	}
	for line := range strings.Lines(string(data)) {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), gitDirPrefix)
		if !ok {
			continue
		}
		dir := strings.TrimSpace(rest)
		if dir == "" {
			return "", false
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(filepath.Dir(gitFile), dir)
		}
		return dir, true
	}
	return "", false
}

// scanOrigin is a minimal git config reader: include directives and url.*.insteadOf are not resolved.
func scanOrigin(configPath string) string {
	data, err := readGitFile(configPath)
	if err != nil {
		return ""
	}
	inOrigin := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.ContainsAny(line[:1], commentMarks) {
			continue
		}
		if strings.HasPrefix(line, sectionOpen) {
			inOrigin = isOriginHeader(line)
			continue
		}
		if !inOrigin {
			continue
		}
		key, value, ok := strings.Cut(line, keyValueSep)
		if ok && strings.EqualFold(strings.TrimSpace(key), urlKey) {
			return configValue(value)
		}
	}
	return ""
}

// isOriginHeader matches `[remote "origin"]` with any whitespace; section names are case-insensitive, subsections are not.
func isOriginHeader(line string) bool {
	inner, _, ok := strings.Cut(strings.TrimPrefix(line, sectionOpen), sectionClose)
	if !ok {
		return false
	}
	name, sub, ok := strings.Cut(inner, subsectionMark)
	if !ok || !strings.EqualFold(strings.TrimSpace(name), remoteSection) {
		return false
	}
	sub, rest, ok := strings.Cut(sub, subsectionMark)
	return ok && sub == originRemote && strings.TrimSpace(rest) == ""
}

func configValue(raw string) string {
	v := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(v, subsectionMark); ok {
		inner, _, _ := strings.Cut(rest, subsectionMark)
		return inner
	}
	if i := strings.IndexAny(v, commentMarks); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// NormalizeURL turns a remote URL into a lowercase `host/owner/repo` key, or "" when it has no host.
func NormalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var host, path string
	if strings.Contains(raw, schemeSep) {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		host, path = u.Hostname(), u.Path
	} else {
		// scp-like syntax: a colon before the first slash separates the host from the path.
		hostPart, rest, ok := strings.Cut(raw, scpHostSep)
		if !ok || strings.Contains(hostPart, pathSep) {
			return ""
		}
		if i := strings.LastIndex(hostPart, userInfoSep); i >= 0 {
			hostPart = hostPart[i+len(userInfoSep):]
		}
		host, path = hostPart, rest
	}
	path = strings.Trim(path, pathSep)
	path = strings.TrimRight(strings.TrimSuffix(path, gitSuffix), pathSep)
	if host == "" || path == "" {
		return ""
	}
	return strings.ToLower(host + pathSep + path)
}
