package harness

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/agentnative-labs/agent-guard/internal/hook"
)

const (
	checkSettings  = "settings file"
	checkEntry     = "hook entry"
	checkOnFailure = "onFailure"
	checkCommand   = "command"
	checkHookForm  = "hook command form"
	checkVersion   = "claude version"
	checkPolicy    = "policy"
	checkSample    = "sample decision"

	sampleCommand    = "true"
	sampleDirPattern = "agent-guard-doctor-*"
	pathSeparator    = "/"
	homePrefix       = "~/"
	execBits         = 0o111
	installHint      = "run agent-guard install"

	detailDenyWithoutReason = "the hook returned a deny decision without a reason"
)

// onFailure exists since this Claude Code version.
var minOnFailureVersion = [3]int{2, 1, 295}

var versionPattern = regexp.MustCompile(`^\s*(\d+)\.(\d+)\.(\d+)`)

type addCheck func(name string, status Status, format string, a ...any)

// checkList collects doctor output in order.
type checkList []Check

func (c *checkList) add(name string, status Status, format string, a ...any) {
	*c = append(*c, Check{Name: name, Status: status, Detail: fmt.Sprintf(format, a...)})
}

func diagnoseClaude(env Env) []Check {
	var checks checkList
	entry := claudeHooks.diagnoseFile(env, checks.add)
	if entry != nil {
		diagnoseOnFailure(*entry, checks.add)
		diagnoseCommand(env, *entry, checks.add)
	}
	diagnoseVersion(env, checks.add)
	diagnosePolicy(env, checks.add)
	if entry != nil {
		diagnoseSample(env, entry.Command, hook.ClaudeSamplePayload, judgeClaude, checks.add)
	}
	return checks
}

// diagnoseFile checks that the hooks file is valid and returns the single own entry under the expected matcher to examine further, or nil.
func (f hookFile) diagnoseFile(env Env, add addCheck) *ownEntry {
	file, err := f.readValid()
	switch {
	case err != nil:
		add(checkSettings, StatusFail, "%v", err)
		return nil
	case !file.Exists:
		add(checkSettings, StatusFail, "%s does not exist; %s", file.Path, installHint)
		return nil
	}
	entries, err := f.ownEntries(file.Data, ownProgramNames(env))
	if err != nil {
		add(checkSettings, StatusFail, "%s: %v", file.Path, err)
		return nil
	}
	add(checkSettings, StatusOK, "%s is valid JSON", file.Path)

	matching := slices.DeleteFunc(entries, func(e ownEntry) bool { return e.Matcher != f.matcher })
	switch len(matching) {
	case 0:
		add(checkEntry, StatusFail, "no agent-guard hook under a %s matcher; %s", f.matcher, installHint)
		return nil
	case 1:
		add(checkEntry, StatusOK, "one agent-guard hook under a %s matcher", f.matcher)
	default:
		add(checkEntry, StatusWarn, "%d agent-guard hooks under %s matchers; %s to collapse them", len(matching), f.matcher, installHint)
	}
	return &matching[0]
}

func diagnoseOnFailure(entry ownEntry, add addCheck) {
	if got := entry.Raw.Get(keyOnFailure).String(); got == onFailureBlock {
		add(checkOnFailure, StatusOK, "%s is %q", keyOnFailure, onFailureBlock)
	} else {
		add(checkOnFailure, StatusWarn, "%s is not %q, so a broken guard would let commands through; %s", keyOnFailure, onFailureBlock, installHint)
	}
}

func diagnoseCommand(env Env, entry ownEntry, add addCheck) {
	if _, wrapped := splitWrapper(entry.Command); !wrapped {
		add(checkHookForm, StatusWarn, "the entry is from an older version; %s install updates it", guardBinary)
	}

	words, _ := splitWords(plainCommand(entry.Command))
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

func diagnosePolicy(env Env, add addCheck) {
	if err := env.LoadPolicy(); err != nil {
		add(checkPolicy, StatusFail, "%v", err)
	} else {
		add(checkPolicy, StatusOK, "global policy loads and validates")
	}
}

// samplePayload builds a harness payload for command run in cwd.
type samplePayload func(cwd, command string) ([]byte, error)

// sampleJudge reads the outcome of a sample run that finished, by the harness's hook output protocol.
type sampleJudge func(res HookResult) (Status, string)

// diagnoseSample runs command once with a harness payload for a harmless shell command in an empty temp directory.
func diagnoseSample(env Env, command string, payloadOf samplePayload, judge sampleJudge, add addCheck) {
	dir, err := os.MkdirTemp("", sampleDirPattern)
	if err != nil {
		add(checkSample, StatusFail, "%v", err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	payload, err := payloadOf(dir, sampleCommand)
	if err != nil {
		add(checkSample, StatusFail, "%v", err)
		return
	}

	res := env.RunHook(command, payload, dir)
	switch {
	case res.TimedOut:
		add(checkSample, StatusFail, "the hook timed out")
	case res.Err != nil:
		add(checkSample, StatusFail, "the hook could not start: %v", res.Err)
	default:
		status, detail := judge(res)
		add(checkSample, status, "%s", detail)
	}
}

// judgeExitCode is the Codex, pi and generic protocol: exit 0 allows, exit 2 blocks with the reason on stderr.
func judgeExitCode(res HookResult) (Status, string) {
	switch {
	case res.ExitCode == hook.ExitAllow:
		return StatusOK, sampleAllowed()
	case res.ExitCode == hook.ExitBlock && strings.HasPrefix(res.Stderr, hook.BlockedPrefix):
		return StatusOK, sampleBlocked()
	default:
		return StatusFail, sampleExitFailure(res)
	}
}

// judgeClaude is the Claude Code protocol: exit 0 with no output allows, exit 0 with a JSON deny blocks.
func judgeClaude(res HookResult) (Status, string) {
	if res.ExitCode != hook.ExitAllow {
		return StatusFail, sampleExitFailure(res)
	}
	if res.Stdout == "" {
		return StatusOK, sampleAllowed()
	}
	reason, ok := hook.ClaudeDenyReason(res.Stdout)
	switch {
	case !ok:
		return StatusFail, fmt.Sprintf("exit %d with output that is not a hook decision: %s", res.ExitCode, strings.TrimSpace(res.Stdout))
	case strings.HasPrefix(reason, hook.BlockedPrefix):
		return StatusOK, sampleBlocked()
	case reason == "":
		return StatusFail, detailDenyWithoutReason
	default:
		return StatusFail, reason
	}
}

func sampleAllowed() string { return fmt.Sprintf("allowed %q", sampleCommand) }

func sampleBlocked() string { return fmt.Sprintf("blocked %q by policy", sampleCommand) }

func sampleExitFailure(res HookResult) string {
	return fmt.Sprintf("exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
}
