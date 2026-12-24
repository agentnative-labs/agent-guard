package ui_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agentnative-labs/agent-guard/internal/ui"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestStylesColorOnAndOff(t *testing.T) {
	var buf bytes.Buffer
	on, off := ui.New(&buf, true), ui.New(&buf, false)
	helpers := map[string]func(*ui.Printer) ui.Style{
		"success": func(p *ui.Printer) ui.Style { return p.Success },
		"warning": func(p *ui.Printer) ui.Style { return p.Warning },
		"failure": func(p *ui.Printer) ui.Style { return p.Failure },
		"emph":    func(p *ui.Printer) ui.Style { return p.Emph },
		"muted":   func(p *ui.Printer) ui.Style { return p.Muted },
		"heading": func(p *ui.Printer) ui.Style { return p.Heading },
	}
	seen := map[string]bool{}
	for name, h := range helpers {
		styled := h(on)("text")
		if !strings.Contains(styled, "\x1b[") || sgr.ReplaceAllString(styled, "") != "text" {
			t.Errorf("%s on: %q", name, styled)
		}
		if seen[styled] {
			t.Errorf("%s shares its style with another helper: %q", name, styled)
		}
		seen[styled] = true
		if plain := h(off)("text"); plain != "text" {
			t.Errorf("%s off: %q", name, plain)
		}
	}
	if got := on.Success(""); got != "" {
		t.Errorf("empty text must stay empty: %q", got)
	}
}

func TestPrinterWrites(t *testing.T) {
	var buf bytes.Buffer
	p := ui.New(&buf, false)
	p.Printf("a%d", 1)
	p.Blank()
	if buf.String() != "a1\n" {
		t.Errorf("got %q", buf.String())
	}
}

func TestColorEnabled(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	env := func(terminal bool, vars map[string]string) ui.Env {
		return ui.Env{
			IsTerminal: func(*os.File) bool { return terminal },
			Getenv:     func(k string) string { return vars[k] },
		}
	}
	tests := []struct {
		name string
		w    io.Writer
		env  ui.Env
		want bool
	}{
		{"terminal file", file, env(true, nil), true},
		{"terminal file with empty NO_COLOR", file, env(true, map[string]string{"NO_COLOR": ""}), true},
		{"terminal file with xterm", file, env(true, map[string]string{"TERM": "xterm-256color"}), true},
		{"non-file writer", &bytes.Buffer{}, env(true, nil), false},
		{"file that is not a terminal", file, env(false, nil), false},
		{"NO_COLOR set", file, env(true, map[string]string{"NO_COLOR": "1"}), false},
		{"dumb terminal", file, env(true, map[string]string{"TERM": "dumb"}), false},
	}
	for _, tt := range tests {
		if got := ui.ColorEnabled(tt.w, tt.env); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestDefaultEnvIsUsable(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()

	const probe = "AGENT_GUARD_UI_TEST_PROBE"
	t.Setenv(probe, "value")
	env := ui.DefaultEnv()
	if env.IsTerminal(file) {
		t.Error("a regular file is not a terminal")
	}
	if got := env.Getenv(probe); got != "value" {
		t.Errorf("Getenv must read the process environment, got %q", got)
	}
	if ui.ColorEnabled(file, env) {
		t.Error("color must be off for a file that is not a terminal")
	}
}

func TestTableAlignsByPlainWidth(t *testing.T) {
	render := func(color bool) string {
		var buf bytes.Buffer
		p := ui.New(&buf, color)
		tbl := p.Table("  ")
		tbl.Row(ui.Cell{Text: "a", Style: p.Success}, ui.Cell{Text: "one"}, ui.Cell{Text: "x"})
		tbl.Row(ui.Cell{Text: "longer", Style: p.Muted}, ui.Cell{Text: "2"}, ui.Cell{Text: "y"})
		tbl.Flush()
		return buf.String()
	}
	want := "  a       one  x\n  longer  2    y\n"
	if got := render(false); got != want {
		t.Errorf("plain:\n%q\nwant\n%q", got, want)
	}
	colored := render(true)
	if !strings.Contains(colored, "\x1b[") || sgr.ReplaceAllString(colored, "") != want {
		t.Errorf("colored: %q", colored)
	}
}
