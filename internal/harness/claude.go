package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/fsread"
	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	claudeBinary      = "claude"
	claudeVersionFlag = "--version"
	claudeConfigEnv   = "CLAUDE_CONFIG_DIR"
	claudeDirName     = ".claude"
	settingsFileName  = "settings.json"
	localDirName      = ".local"
	binDirName        = "bin"

	claudeDisplay = "Claude Code"

	guardBinary    = "agent-guard"
	hookSubcommand = "hook"
	agentFlagWord  = "--" + hook.AgentFlag

	// The hook command is `<guard> || { printf '%s\n' <message> >&2; exit 2; }; exec <program> hook <harness> [--agent NAME]`.
	execSeparator     = "; exec "
	guardPathPrefix   = "[ -x "
	guardPathSuffix   = " ]"
	guardBarePrefix   = "command -v "
	guardBareSuffix   = " >/dev/null 2>&1"
	guardBare         = guardBarePrefix + guardBinary + guardBareSuffix
	guardOr           = " || { "
	guardFailureEnd   = " >&2; exit %d; }"
	printLine         = `printf '%s\n'`
	legacyEcho        = "echo"
	wordSeparator     = " "
	onPathSuffix      = " on PATH"
	missingMessageFmt = "agent-guard fallback, printed only if the binary is missing: %s not found, so shell commands are blocked. Tell the user to reinstall agent-guard or remove its hook from the %s settings."

	maxSettingsSize int64 = 8 << 20

	signalPath      = "claude on PATH"
	signalLocalBin  = "~/.local/bin/claude exists"
	signalConfigDir = "config directory exists"
	signalNone      = "none"
)

// messageCommands print the missing-binary message; echo is what older versions wrote.
var messageCommands = []string{printLine, legacyEcho}

var claudeHooks = hookFile{
	harness: hook.HarnessClaude,
	display: claudeDisplay,
	path:    claudeSettingsPath,
	event:   keyPreToolUse,
	matcher: matcherBash,
	fields: []field{
		{keyTimeout, hookTimeoutSeconds},
		{keyOnFailure, onFailureBlock},
	},
}

var claude = Harness{
	Name:          hook.HarnessClaude,
	Detect:        detectClaude,
	Snippet:       claudeHooks.snippet,
	PlanInstall:   func(env Env) (Plan, error) { return claudeHooks.plan(env, true) },
	PlanUninstall: func(env Env) (Plan, error) { return claudeHooks.plan(env, false) },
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

// programLocation is the bare name when agent-guard on PATH is the running executable, otherwise the absolute path of the executable.
func programLocation(env Env) (location string, bare bool, err error) {
	exe, err := env.Executable()
	if err != nil {
		return "", false, err
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return "", false, err
	}
	if found, err := env.LookPath(guardBinary); err == nil && sameFile(found, exe) {
		return guardBinary, true, nil
	}
	return exe, false, nil
}

// hookCommand is the command string to install: a shell wrapper that tells the model when the binary is missing, then execs the program.
func (f hookFile) hookCommand(env Env) (string, error) {
	location, bare, err := programLocation(env)
	if err != nil {
		return "", err
	}
	program := shellQuote(location)
	guard := guardPathPrefix + program + guardPathSuffix
	if bare {
		guard = guardBare
		location = guardBinary + onPathSuffix
	}
	message := singleQuoted(fmt.Sprintf(missingMessageFmt, location, f.display))
	tail := strings.Join([]string{program, hookSubcommand, f.harness}, wordSeparator)
	if f.agent != "" {
		tail += wordSeparator + agentFlagWord + wordSeparator + f.agent
	}
	return guard + guardOr + printLine + wordSeparator + message + fmt.Sprintf(guardFailureEnd, hook.ExitBlock) + execSeparator + tail, nil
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
