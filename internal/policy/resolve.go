package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/agentnative-labs/agent-guard/internal/fsread"
	"github.com/agentnative-labs/agent-guard/internal/project"
	"github.com/agentnative-labs/agent-guard/internal/trust"
)

const (
	ProjectFileName = ".agent-guard.yaml"
	// MaxProjectFileSize bounds what the hook reads from a repository on every call.
	MaxProjectFileSize = 1 << 20
)

// RepoStatus says whether the repository file was applied, and if not, why.
type RepoStatus int

const (
	RepoNone RepoStatus = iota + 1
	RepoTrusted
	RepoUntrusted
	RepoUnusable
)

var repoStatusNames = map[RepoStatus]string{
	RepoNone:      "none",
	RepoTrusted:   "trusted",
	RepoUntrusted: "untrusted",
	RepoUnusable:  "unusable",
}

func (s RepoStatus) String() string {
	return repoStatusNames[s]
}

const (
	reasonSymlink    = "is a symbolic link"
	reasonNotRegular = "is not a regular file"
	reasonTooLarge   = "is larger than %d bytes"
	reasonUnreadable = "cannot be read: %v"
)

// RepoFile is the repository policy file as read once: Data and SHA256 are set only when it is usable.
type RepoFile struct {
	Path   string
	Status RepoStatus
	Reason string
	Data   []byte
	SHA256 string
}

func (r RepoFile) Usable() bool {
	return r.Status == RepoTrusted || r.Status == RepoUntrusted
}

// ReadRepoFile reads the repository file at root. A usable file is reported untrusted; only Resolve consults the trust store.
// A file that cannot be read is unusable rather than an error, so a repository cannot block every command.
func ReadRepoFile(root string) RepoFile {
	r := RepoFile{Path: filepath.Join(root, ProjectFileName)}
	data, err := fsread.Read(r.Path, MaxProjectFileSize, fsread.NoFollowLinks)
	var pathErr *fs.PathError
	switch {
	case errors.Is(err, fsread.ErrNotFound):
		r.Status = RepoNone
		return r
	case errors.Is(err, fsread.ErrSymlink):
		return r.unusable(reasonSymlink)
	case errors.Is(err, fsread.ErrNotRegular):
		return r.unusable(reasonNotRegular)
	case errors.Is(err, fsread.ErrTooLarge):
		return r.unusable(fmt.Sprintf(reasonTooLarge, MaxProjectFileSize))
	case errors.As(err, &pathErr):
		// The path is printed next to the reason, so only the cause is kept.
		return r.unusable(fmt.Sprintf(reasonUnreadable, pathErr.Err))
	case err != nil:
		return r.unusable(fmt.Sprintf(reasonUnreadable, err))
	}
	sum := sha256.Sum256(data)
	r.Status, r.Data, r.SHA256 = RepoUntrusted, data, hex.EncodeToString(sum[:])
	return r
}

func (r RepoFile) unusable(reason string) RepoFile {
	r.Status, r.Reason = RepoUnusable, reason
	return r
}

// Resolved is the policy for one working directory and what it was built from.
type Resolved struct {
	Policy  *Policy
	Project project.Project
	Repo    RepoFile
	Path    string
	Created bool
	Missing bool
}

// Resolve loads the global policy and resolves the project of cwd on top of it.
func Resolve(cwd string) (Resolved, error) {
	return resolveWith(cwd, Load)
}

// ResolveExisting is Resolve without creating the starter policy, for commands that must not write.
func ResolveExisting(cwd string) (Resolved, error) {
	return resolveWith(cwd, LoadExisting)
}

func resolveWith(cwd string, load func() (Loaded, error)) (Resolved, error) {
	l, err := load()
	if err != nil {
		return Resolved{Path: l.Path, Created: l.Created}, err
	}
	return l.Resolve(cwd)
}

// TrustStorePath is the trust store next to the global policy.
func TrustStorePath() (string, error) {
	path, err := GlobalPath()
	if err != nil {
		return "", err
	}
	return trust.Path(filepath.Dir(path)), nil
}

// Resolve layers the trusted repository file and the global projects entry of cwd's project over the loaded policy.
func (l Loaded) Resolve(cwd string) (Resolved, error) {
	res := Resolved{Path: l.Path, Created: l.Created, Missing: l.Missing}
	proj, err := project.Find(cwd)
	if err != nil {
		return res, err
	}
	res.Project = proj
	res.Repo = ReadRepoFile(proj.Root)
	var repoLayer *ProjectLayer
	if res.Repo.Usable() {
		store, err := trust.Load(trust.Path(filepath.Dir(l.Path)))
		if err != nil {
			return res, err
		}
		if store.Trusted(proj.Key, res.Repo.SHA256) {
			res.Repo.Status = RepoTrusted
			pf, err := ParseProjectFile(res.Repo.Data)
			if err != nil {
				return res, fmt.Errorf("%s: %w", res.Repo.Path, err)
			}
			repoLayer = &pf.ProjectLayer
		}
	}
	if res.Policy, err = l.merge(proj.Key, repoLayer); err != nil {
		return res, err
	}
	return res, nil
}

// CheckRepoFile reports whether data would resolve without error once trusted for the project.
func (l Loaded) CheckRepoFile(key string, data []byte) error {
	pf, err := ParseProjectFile(data)
	if err != nil {
		return err
	}
	_, err = l.merge(key, &pf.ProjectLayer)
	return err
}

func (l Loaded) merge(key string, repoLayer *ProjectLayer) (*Policy, error) {
	var layers []Source
	if repoLayer != nil {
		layers = append(layers, Source{Layer: LayerRepoFile, Project: *repoLayer})
	}
	if entry, ok := l.projectEntry(key); ok {
		layers = append(layers, Source{Layer: LayerProjectEntry, Project: entry})
	}
	if len(layers) == 0 {
		return l.Policy, nil
	}
	// LoadFrom already validated every projects entry; without the maps Merge would redo that once per entry on every call.
	sources := make([]Source, len(l.base), len(l.base)+len(layers))
	copy(sources, l.base)
	for i := range sources {
		sources[i].File.Projects = nil
	}
	p, err := MergeWithHome(l.home, append(sources, layers...)...)
	if err != nil {
		return nil, fmt.Errorf("project %s: %w", key, err)
	}
	return p, nil
}

func (l Loaded) projectEntry(key string) (ProjectLayer, bool) {
	for _, s := range l.base {
		for k, entry := range s.File.Projects {
			if NormalizeProjectKey(k) == key {
				return entry, true
			}
		}
	}
	return ProjectLayer{}, false
}
