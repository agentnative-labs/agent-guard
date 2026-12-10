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

	"go.yaml.in/yaml/v3"
)

const (
	xdgConfigHomeEnv = "XDG_CONFIG_HOME"
	configDirName    = "agent-guard"
	policyFileName   = "policy.yaml"
	defaultConfigDir = ".config"
)

//go:embed builtin.yaml
var builtinYAML []byte

var errMultipleDocuments = errors.New("a policy file must contain a single YAML document")

// Parse decodes one policy file strictly: unknown fields and more than one document are an error.
func Parse(data []byte) (File, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return f, nil
		}
		return File{}, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return File{}, err
		}
		return File{}, errMultipleDocuments
	}
	return f, nil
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

// Load merges the built-in policy with the global file. A missing global file is fine; an unreadable or invalid one is an error.
func Load() (*Policy, error) {
	path, err := GlobalPath()
	if err != nil {
		return nil, err
	}
	return LoadFrom(path)
}

func LoadFrom(globalPath string) (*Policy, error) {
	builtin, err := Builtin()
	if err != nil {
		return nil, err
	}
	sources := []Source{{Layer: LayerBuiltIn, File: builtin}}

	data, err := os.ReadFile(globalPath)
	switch {
	case err == nil:
		global, perr := Parse(data)
		if perr != nil {
			return nil, fmt.Errorf("%s: %w", globalPath, perr)
		}
		sources = append(sources, Source{Layer: LayerGlobal, File: global})
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	p, err := Merge(sources...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", globalPath, err)
	}
	return p, nil
}
