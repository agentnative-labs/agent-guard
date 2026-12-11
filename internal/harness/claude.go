package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/semiherdogan/agent-guard/internal/fsread"
	"github.com/semiherdogan/agent-guard/internal/hook"
)

const (
	claudeBinary      = "claude"
	claudeVersionFlag = "--version"
	claudeConfigEnv   = "CLAUDE_CONFIG_DIR"
	claudeDirName     = ".claude"
	settingsFileName  = "settings.json"
	localDirName      = ".local"
	binDirName        = "bin"

	guardBinary    = "agent-guard"
	hookSubcommand = "hook"

	maxSettingsSize int64 = 8 << 20

	signalPath      = "claude on PATH"
	signalLocalBin  = "~/.local/bin/claude exists"
	signalConfigDir = "config directory exists"
	signalNone      = "none"
)

var claude = Harness{
	Name:          hook.HarnessClaude,
	Detect:        detectClaude,
	Snippet:       claudeSnippet,
	PlanInstall:   func(env Env) (Plan, error) { return planClaude(env, true) },
	PlanUninstall: func(env Env) (Plan, error) { return planClaude(env, false) },
	Diagnose:      diagnoseClaude,
}

func claudeConfigDir() (string, error) {
	if dir := os.Getenv(claudeConfigEnv); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, claudeDirName), nil
}

func claudeSettingsPath() (string, error) {
	dir, err := claudeConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, settingsFileName), nil
}

func detectClaude(env Env) Detection {
	det := Detection{Signal: signalNone}
	path, err := claudeSettingsPath()
	if err != nil {
		return det
	}
	det.SettingsPath = path
	dir := filepath.Dir(path)
	switch {
	case lookPathOK(env, claudeBinary):
		det.Found, det.Signal = true, signalPath
	case localBinExists():
		det.Found, det.Signal = true, signalLocalBin
	case isDir(dir):
		det.Found, det.Signal = true, signalConfigDir
	}
	return det
}

func lookPathOK(env Env, name string) bool {
	_, err := env.LookPath(name)
	return err == nil
}

func localBinExists() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(home, localDirName, binDirName, claudeBinary))
	return err == nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// hookCommand is the command string to install: the bare name when agent-guard on PATH is the running executable, otherwise its absolute path.
func hookCommand(env Env) (string, error) {
	exe, err := env.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return "", err
	}
	program := shellQuote(exe)
	if found, err := env.LookPath(guardBinary); err == nil && sameFile(found, exe) {
		program = guardBinary
	}
	return fmt.Sprintf("%s %s %s", program, hookSubcommand, hook.HarnessClaude), nil
}

func sameFile(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// settingsFile is a settings file as found on disk.
type settingsFile struct {
	Path   string
	Target string
	Exists bool
	Mode   os.FileMode
	Data   []byte
}

func readSettings(path string) (settingsFile, error) {
	s := settingsFile{Path: path, Target: path, Mode: fileMode}
	data, err := fsread.Read(path, maxSettingsSize, fsread.FollowLinks)
	if errors.Is(err, fsread.ErrNotFound) {
		if _, lerr := os.Lstat(path); lerr == nil {
			return s, fmt.Errorf("%s: dangling symbolic link", path)
		}
		return s, nil
	}
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	// Only a link in the final component redirects the write; a link in a parent directory resolves by itself.
	target := path
	if link, lerr := os.Lstat(path); lerr == nil && link.Mode()&os.ModeSymlink != 0 {
		if target, err = filepath.EvalSymlinks(path); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
	}
	info, err := os.Stat(target)
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	s.Target, s.Exists, s.Mode, s.Data = target, true, info.Mode().Perm(), data
	return s, nil
}
