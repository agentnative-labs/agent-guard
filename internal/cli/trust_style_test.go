package cli_test

import (
	"strings"
	"testing"

	"github.com/semiherdogan/agent-guard/internal/cli"
)

const (
	sgrMuted  = "\x1b[2m"
	sgrBold   = "\x1b[1m"
	sgrGreen  = "\x1b[32m"
	sgrYellow = "\x1b[33m"
	sgrRed    = "\x1b[31m"
	sgrReset  = "\x1b[0m"
)

var bidiOverride = string(rune(0x202E))

func muted(s string) string { return sgrMuted + s + sgrReset }

func TestCommentsAreSafeToDim(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{"empty", "", true},
		{"comments and keys", "# top\nversion: 1\n  # indented\nroles: {}\n", true},
		{"single line double quoted with escaped quote", "a: \"x \\\" y\"\n# c\n", true},
		{"single line single quoted with doubled quote", "a: 'it''s'\n# c\n", true},
		{"anchored single line quoted", "a: &x \"v\"\n# c\n", true},
		{"literal block", "a: |\n  one\n  # not a comment\n", false},
		{"folded block", "a: >\n  one\n  # not a comment\n", false},
		{"literal block in sequence", "a:\n  - |\n    x\n", false},
		{"multi-line double quoted", "a: \"one\n# not a comment\n  two\"\n", false},
		{"multi-line single quoted", "a: 'one\n# not a comment\n  two'\n", false},
		{"multi-line quoted key", "? \"one\n  two\"\n: v\n", false},
		{"double quote ends with escaped quote then continues", "a: \"one \\\"\n  two\"\n", false},
		{"single quote ends with doubled quote then continues", "a: 'one ''\n  two'\n", false},
		{"second document has a block scalar", "a: 1\n---\nb: |\n  x\n", false},
		{"unparsable", "a: [unclosed\n# c\n", false},
		{"unparsable tab indentation", "a:\n\t- b\n", false},
	}
	for _, tt := range tests {
		if got := cli.CommentsAreSafeToDim(tt.yaml); got != tt.want {
			t.Errorf("%s: got %v, want %v for %q", tt.name, got, tt.want, tt.yaml)
		}
	}
}

// trustListing runs trust with answer n and returns the colored and the plain output.
func trustListing(t *testing.T, content string) (on, off string) {
	t.Helper()
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	root := demoProject(t, content)
	cli.SetColor(t, true)
	code, on, errOut := runIn("n\n", "trust", root)
	if code != cli.ExitFailed {
		t.Fatalf("exit %d stderr %q out %q", code, errOut, on)
	}
	cli.SetColor(t, false)
	_, off, _ = runIn("n\n", "trust", root)
	if stripSGR(on) != off {
		t.Errorf("stripped %q differs from plain %q", stripSGR(on), off)
	}
	return on, off
}

// wantLines checks each content line is shown muted or plain after the gutter.
func wantLines(t *testing.T, on, content string, mutedLines map[string]bool) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		if line == "" {
			continue
		}
		shown := sgrReset + " " + line + "\n"
		if mutedLines[line] {
			shown = sgrReset + " " + muted(line) + "\n"
		}
		if !strings.Contains(on, shown) {
			t.Errorf("line %q not shown as %q in %q", line, shown, on)
		}
	}
}

func TestTrustListingMutesCommentsOnly(t *testing.T) {
	const content = "# header comment\nversion: 1\n  # indented comment\nroles:\n  readonly:\n    allow: [\"./tool\"] # trailing\n"
	on, _ := trustListing(t, content)
	wantLines(t, on, content, map[string]bool{
		"# header comment":     true,
		"  # indented comment": true,
	})
}

func TestTrustListingDoesNotMuteContentHashLines(t *testing.T) {
	tests := map[string]string{
		"literal block": "version: 1\nroles:\n  readonly:\n    allow:\n      - |\n        ./tool\n        # inside block\n",
		"folded block":  "version: 1\nroles:\n  readonly:\n    allow:\n      - >\n        ./tool\n        # inside fold\n",
		"double quoted": "version: 1\nroles:\n  readonly:\n    allow:\n      - \"./tool\n# inside double\n        x\"\n",
		"single quoted": "version: 1\nroles:\n  readonly:\n    allow:\n      - './tool\n# inside single\n        x'\n",
	}
	for name, content := range tests {
		on, _ := trustListing(t, content)
		if strings.Contains(on, sgrMuted+"#") || strings.Contains(on, sgrMuted+"        #") {
			t.Errorf("%s: a content line was muted: %q", name, on)
		}
		wantLines(t, on, content, nil)
	}
}

func TestTrustListingKeepsEscapedControlsUnderColor(t *testing.T) {
	content := "version: 1\n# note " + bidiOverride + "[0m end\nroles: {}\n"
	on, off := trustListing(t, content)
	const shown = `# note \` + `u202E[0m end`
	if !strings.Contains(off, shown) {
		t.Fatalf("plain listing does not show the escape: %q", off)
	}
	if got, want := strings.Count(on, escape), strings.Count(on, escape+"["); got != want {
		t.Errorf("stray escape characters in %q", on)
	}
	if !strings.Contains(on, muted(shown)+"\n") {
		t.Errorf("escaped comment is not one muted span: %q", on)
	}
}

// YAML itself rejects a raw escape character, so such a file never reaches the listing.
func TestTrustRefusesRawEscapeCharacter(t *testing.T) {
	setup(t, policyYAML)
	cli.SetStdinIsTerminal(t, true)
	cli.SetColor(t, true)
	code, out, _ := runIn("n\n", "trust", demoProject(t, "version: 1\n# \x1b[31m\n"))
	if code != cli.ExitError || out != "" {
		t.Errorf("exit %d out %q", code, out)
	}
}

func TestTrustHeaderStyle(t *testing.T) {
	on, _ := trustListing(t, toolRepoFile)
	for _, key := range []string{"project:", "file:", "sha256:"} {
		if !strings.Contains(on, muted(key)) {
			t.Errorf("key %q not muted in %q", key, on)
		}
	}
	if !strings.Contains(on, muted("project:")+" "+sgrBold+demoKey+sgrReset+"\n") {
		t.Errorf("value not emphasized: %q", on)
	}
	if !strings.Contains(on, sgrBold+"Trust this file? [y/N] "+sgrReset) {
		t.Errorf("prompt not emphasized: %q", on)
	}
}
