package hook

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

const panicHarness = "panicking"

func TestRunRecoversFromAdapterPanic(t *testing.T) {
	adapters[panicHarness] = func(io.Reader, io.Writer, io.Writer) int { panic("boom") }
	t.Cleanup(func() { delete(adapters, panicHarness) })

	var out, errOut bytes.Buffer
	code := Run([]string{panicHarness}, strings.NewReader(""), &out, &errOut)
	if code != ExitBlock || out.Len() != 0 || !strings.HasPrefix(errOut.String(), "agent-guard: guard failure, command blocked: ") {
		t.Errorf("exit %d stdout %q stderr %q", code, out.String(), errOut.String())
	}
}
