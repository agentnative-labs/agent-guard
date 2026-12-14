package policy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"go.yaml.in/yaml/v3"
)

const (
	xdgConfigHomeEnv = "XDG_CONFIG_HOME"
	configDirName    = "agent-guard"
	policyFileName   = "policy.yaml"
	defaultConfigDir = ".config"
	starterTempName  = ".policy-*.tmp"
)

const (
	configDirMode  os.FileMode = 0o755
	policyFileMode os.FileMode = 0o644
)

//go:embed builtin.yaml
var builtinYAML []byte

//go:embed starter.yaml
var starterYAML []byte

//go:embed project_starter.yaml
var projectStarterYAML []byte

var errMultipleDocuments = errors.New("a policy file must contain a single YAML document")

// Parse decodes one policy file strictly: unknown fields and more than one document are an error.
func Parse(data []byte) (File, error) {
	var f File
	if err := decodeStrict(data, &f); err != nil {
		return File{}, err
	}
	return f, nil
}

// ParseProjectFile decodes a repository policy file strictly and checks its version.
func ParseProjectFile(data []byte) (ProjectFile, error) {
	var f ProjectFile
	if err := decodeStrict(data, &f); err != nil {
		return ProjectFile{}, err
	}
	if f.Version != SupportedVersion {
		return ProjectFile{}, fmt.Errorf("unsupported version %d, expected %d", f.Version, SupportedVersion)
	}
	return f, nil
}

// ProjectStarter is the content `agent-guard init` writes.
func ProjectStarter() []byte {
	return slices.Clone(projectStarterYAML)
}

func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return err
		}
		return errMultipleDocuments
	}
	return nil
}

func Builtin() (File, error) {
	f, err := Parse(builtinYAML)
	if err != nil {
		return File{}, fmt.Errorf("built-in policy: %w", err)
	}
	return f, nil
}

// GlobalPath returns the global policy location, honoring XDG_CONFIG_HOME.
func GlobalPath() (string, error) {
	if dir := os.Getenv(xdgConfigHomeEnv); dir != "" {
		return filepath.Join(dir, configDirName, policyFileName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, defaultConfigDir, configDirName, policyFileName), nil
}

// Loaded is the built-in and global policy merged, plus where the global file lives and whether this load created it. It keeps the parsed files so projects can be resolved on top.
type Loaded struct {
	Policy  *Policy
	Path    string
	Created bool
	// Missing reports that no global file existed when loading, so only the built-in policy was merged.
	Missing bool

	base []Source
	home Home
}

// Load merges the built-in policy with the global file. A missing global file is created from the starter and is not an error; an unreadable or invalid one is.
func Load() (Loaded, error) {
	path, err := GlobalPath()
	if err != nil {
		return Loaded{}, err
	}
	return LoadFrom(path)
}

// LoadExisting is Load without side effects: a missing global file is not created and the built-in policy is used alone.
func LoadExisting() (Loaded, error) {
	path, err := GlobalPath()
	if err != nil {
		return Loaded{}, err
	}
	return load(path, CurrentHome(), false)
}

func LoadFrom(globalPath string) (Loaded, error) {
	return LoadFromWithHome(globalPath, CurrentHome())
}

// LoadFromWithHome is LoadFrom with the home directory protected paths are resolved against.
func LoadFromWithHome(globalPath string, home Home) (Loaded, error) {
	return load(globalPath, home, true)
}

func load(globalPath string, home Home, createMissing bool) (Loaded, error) {
	res := Loaded{Path: globalPath, home: home}
	builtin, err := Builtin()
	if err != nil {
		return res, err
	}
	sources := []Source{{Layer: LayerBuiltIn, File: builtin}}

	data, err := os.ReadFile(globalPath)
	switch {
	case err == nil:
		global, perr := Parse(data)
		if perr != nil {
			return res, fmt.Errorf("%s: %w", globalPath, perr)
		}
		sources = append(sources, Source{Layer: LayerGlobal, File: global})
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		res.Missing = true
		if createMissing {
			res.Created = createStarter(globalPath)
		}
	default:
		return res, err
	}

	p, err := MergeWithHome(home, sources...)
	if err != nil {
		return res, fmt.Errorf("%s: %w", globalPath, err)
	}
	res.Policy = p
	res.base = sources
	return res, nil
}

// EnsureStarter creates the starter at path when no file is there, without reading or validating anything; it reports whether this call created it.
func EnsureStarter(path string) bool {
	if _, err := os.Stat(path); err == nil {
		return false
	}
	return createStarter(path)
}

// createStarter publishes the starter with a hard link so a concurrent reader never sees a partial file and an existing file is never replaced. It reports whether this call created the file; failure is not an error because the starter decides nothing.
func createStarter(path string) bool {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, configDirMode); err != nil {
		return false
	}
	tmp, err := os.CreateTemp(dir, starterTempName)
	if err != nil {
		return false
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.Write(starterYAML)
	cerr := tmp.Chmod(policyFileMode)
	serr := tmp.Sync()
	if clerr := tmp.Close(); werr != nil || cerr != nil || serr != nil || clerr != nil {
		return false
	}
	return os.Link(tmp.Name(), path) == nil
}
