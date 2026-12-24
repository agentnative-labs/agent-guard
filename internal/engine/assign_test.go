package engine

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

// Independent of reservedLoopNames so that a dropped or misspelled entry fails a test.
var wantReservedLoopNames = []string{
	"path", "cdpath", "fpath", "module_path", "histchars", "dirstack", "argv", "_",
	"options", "commands", "functions", "dis_functions", "aliases", "dis_aliases", "galiases", "dis_galiases",
	"saliases", "dis_saliases", "nameddirs", "mapfile", "manpath", "mailpath",
	"http_proxy", "https_proxy", "ftp_proxy", "all_proxy",
}

func TestReservedLoopNamesExact(t *testing.T) {
	want := map[string]bool{}
	for _, name := range wantReservedLoopNames {
		want[name] = true
	}
	got := map[string]bool{}
	for _, name := range reservedLoopNames {
		got[name] = true
		if !want[name] {
			t.Errorf("reservedLoopNames has unexpected name %q", name)
		}
	}
	for _, name := range wantReservedLoopNames {
		if !got[name] {
			t.Errorf("reservedLoopNames lacks expected name %q", name)
		}
	}
	if len(reservedLoopNames) != len(wantReservedLoopNames) {
		t.Errorf("reservedLoopNames has %d entries, want %d (duplicates or extras)", len(reservedLoopNames), len(wantReservedLoopNames))
	}
}

func TestUnsafeLoopVariable(t *testing.T) {
	for _, name := range []string{"LANG", "LANGUAGE", "TZ", "NO_COLOR", "TERM", "COLUMNS", "LINES", "LC_ALL", "f", "file", "dir_name", "_x", "f2", "a_1_b", "x__"} {
		if got, unsafe := unsafeLoopVariable([]string{name}); unsafe {
			t.Errorf("%q must be accepted, got %q", name, got)
		}
	}
	denied := append([]string{"PATH", "HOME", "IFS", "Path", "fooBar", "", "1f", "9", "f-x", "é"}, wantReservedLoopNames...)
	for _, name := range denied {
		if got, unsafe := unsafeLoopVariable([]string{name}); !unsafe || got != name {
			t.Errorf("%q must be rejected, got %q, %v", name, got, unsafe)
		}
	}
	if got, unsafe := unsafeLoopVariable([]string{"f", "PATH", "g"}); !unsafe || got != "PATH" {
		t.Errorf("one unsafe name among several must be rejected, got %q, %v", got, unsafe)
	}
	// The other kinds keep the safe list only.
	if _, unsafe := unsafeAssign([]string{"f"}); !unsafe {
		t.Error("unsafeAssign must still reject an ordinary lowercase name")
	}
}

func TestReasonAssignmentLoop(t *testing.T) {
	cause, _ := reasonAssignment(shell.AssignLoop, "PATH")
	const tail = "; a loop variable must be an ordinary lowercase name such as f or file, because uppercase names and names the shell gives meaning to can change how later commands run"
	want := `the loop sets the shell variable "PATH"` + tail
	if cause != want {
		t.Errorf("cause = %q, want %q", cause, want)
	}
	empty, _ := reasonAssignment(shell.AssignLoop, "")
	if !strings.HasPrefix(empty, "the loop sets a shell variable whose name cannot be checked;") || !strings.HasSuffix(empty, tail) {
		t.Errorf("empty name: %q", empty)
	}
}
