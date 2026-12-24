package engine

import (
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/shell"
)

func TestReasonAssignmentUnknownKindIsGeneric(t *testing.T) {
	cause, _ := reasonAssignment(shell.AssignmentKind("other"), "V")
	want := `the command sets the shell variable "V", which later commands in the same line would see; write values literally instead of using a shell variable`
	if cause != want {
		t.Errorf("cause = %q, want %q", cause, want)
	}
	standalone, _ := reasonAssignment(shell.AssignStandalone, "V")
	if cause == standalone || strings.Contains(cause, "the assignment sets") {
		t.Errorf("default must not reuse the standalone text: %q", cause)
	}
	if cause, _ := reasonAssignment(shell.AssignmentKind("other"), ""); !strings.Contains(cause, "sets a shell variable,") {
		t.Errorf("empty name: %q", cause)
	}
}
