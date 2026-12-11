package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/semiherdogan/agent-guard/internal/hook"
)

const (
	checkSettings  = "settings file"
	checkEntry     = "hook entry"
	checkOnFailure = "onFailure"
	checkCommand   = "command"
	checkVersion   = "claude version"
	checkPolicy    = "policy"
	checkSample    = "sample decision"

	sampleCommand    = "true"
	sampleDirPattern = "agent-guard-doctor-*"
	pathSeparator    = "/"
	homePrefix       = "~/"
	execBits         = 0o111
	installHint      = "run agent-guard install"
)

// onFailure exists since this Claude Code version.
var minOnFailureVersion = [3]int{2, 1, 295}

var versionPattern = regexp.MustCompile(`^\s*(\d+)\.(\d+)\.(\d+)`)

func diagnoseClaude(env Env) []Check {
	var checks []Check
	add := func(name string, status Status, format string, a ...any) {
		checks = append(checks, Check{Name: name, Status: status, Detail: fmt.Sprintf(format, a...)})
	}

	entry := diagnoseSettings(env, add)
	if entry != nil {
		diagnoseEntry(env, *entry, add)
	}
	diagnoseVersion(env, add)
	if err := env.LoadPolicy(); err != nil {
		add(checkPolicy, StatusFail, "%v", err)
	} else {
		add(checkPolicy, StatusOK, "global policy loads and validates")
	}
	if entry != nil {
		diagnoseSample(env, *entry, add)
	}
	return checks
}

type addCheck func(name string, status Status, format string, a ...any)

// diagnoseSettings runs checks 1 and 2 and returns the single Bash own entry to examine further, or nil.
func diagnoseSettings(env Env, add addCheck) *ownEntry {
	path, err := claudeSettingsPath()
	if err != nil {
		add(checkSettings, StatusFail, "%v", err)
		return nil
	}
	file, err := readSettings(path)
	switch {
	case err != nil:
		add(checkSettings, StatusFail, "%v", err)
		return nil
	case !file.Exists:
		add(checkSettings, StatusFail, "%s does not exist; %s", path, installHint)
		return nil
	}
	if !json.Valid(file.Data) {
		add(checkSettings, StatusFail, "%s is not valid JSON", path)
		return nil
	}
	if err := checkDuplicateKeys(file.Data); err != nil {
		add(checkSettings, StatusFail, "%s: %v", path, err)
		return nil
	}
	entries, err := ownEntries(file.Data, ownProgramNames(env))
	if err != nil {
		add(checkSettings, StatusFail, "%s: %v", path, err)
		return nil
	}
	add(checkSettings, StatusOK, "%s is valid JSON", path)

	bash := slices.DeleteFunc(entries, func(e ownEntry) bool { return e.Matcher != matcherBash })
	switch len(bash) {
	case 0:
		add(checkEntry, StatusFail, "no agent-guard hook under a %s matcher; %s", matcherBash, installHint)
		return nil
	case 1:
		add(checkEntry, StatusOK, "one agent-guard hook under a %s matcher", matcherBash)
	default:
		add(checkEntry, StatusWarn, "%d agent-guard hooks under %s matchers; %s to collapse them", len(bash), matcherBash, installHint)
	}
	return &bash[0]
}

func diagnoseEntry(env Env, entry ownEntry, add addCheck) {
	if got := entry.Raw.Get(keyOnFailure).String(); got == onFailureBlock {
		add(checkOnFailure, StatusOK, "%s is %q", keyOnFailure, onFailureBlock)
	} else {
		add(checkOnFailure, StatusWarn, "%s is not %q, so a broken guard would let commands through; %s", keyOnFailure, onFailureBlock, installHint)
	}

	words, _ := splitWords(entry.Command)
	if resolved, err := resolveProgram(env, words[0]); err != nil {
		add(checkCommand, StatusFail, "%v", err)
	} else {
		add(checkCommand, StatusOK, "%s", resolved)
	}
}

func resolveProgram(env Env, program string) (string, error) {
	if !strings.Contains(program, pathSeparator) {
		found, err := env.LookPath(program)
		if err != nil {
			return "", fmt.Errorf("%s not found on PATH", program)
		}
		return found, nil
	}
	program = expandHome(program)
	info, err := os.Stat(program)
	switch {
	case err != nil:
		return "", fmt.Errorf("%s does not exist", program)
	case info.IsDir() || info.Mode().Perm()&execBits == 0:
		return "", fmt.Errorf("%s is not executable", program)
	}
	return program, nil
}

// expandHome expands a leading ~/ the way sh does, which the word splitter leaves alone.
func expandHome(path string) string {
	rest, ok := strings.CutPrefix(path, homePrefix)
	if !ok {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, rest)
}

func diagnoseVersion(env Env, add addCheck) {
	out, err := env.ClaudeVersion()
	if err != nil {
		add(checkVersion, StatusWarn, "could not run %s %s: %v", claudeBinary, claudeVersionFlag, err)
		return
	}
	m := versionPattern.FindStringSubmatch(out)
	if m == nil {
		add(checkVersion, StatusWarn, "could not parse a version from %q", strings.TrimSpace(out))
		return
	}
	var version [3]int
	for i := range version {
		// The pattern guarantees digits; an overflow only makes the version look implausible.
		version[i], _ = strconv.Atoi(m[i+1])
	}
	label := strings.Join(m[1:], ".")
	if slices.Compare(version[:], minOnFailureVersion[:]) < 0 {
		add(checkVersion, StatusWarn, "%s is older than %d.%d.%d, which introduced %s; it is not supported there", label, minOnFailureVersion[0], minOnFailureVersion[1], minOnFailureVersion[2], keyOnFailure)
		return
	}
	add(checkVersion, StatusOK, "%s", label)
}

func diagnoseSample(env Env, entry ownEntry, add addCheck) {
	dir, err := os.MkdirTemp("", sampleDirPattern)
	if err != nil {
		add(checkSample, StatusFail, "%v", err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	payload, err := hook.ClaudeSamplePayload(dir, sampleCommand)
	if err != nil {
		add(checkSample, StatusFail, "%v", err)
		return
	}

	res := env.RunHook(entry.Command, payload, dir)
	stderr := strings.TrimSpace(res.Stderr)
	switch {
	case res.TimedOut:
		add(checkSample, StatusFail, "the hook timed out")
	case res.Err != nil:
		add(checkSample, StatusFail, "the hook could not start: %v", res.Err)
	case res.ExitCode == hook.ExitAllow:
		add(checkSample, StatusOK, "allowed %q", sampleCommand)
	case res.ExitCode == hook.ExitBlock && strings.HasPrefix(res.Stderr, hook.BlockedPrefix):
		add(checkSample, StatusOK, "blocked %q by policy", sampleCommand)
	default:
		add(checkSample, StatusFail, "exit %d: %s", res.ExitCode, stderr)
	}
}
