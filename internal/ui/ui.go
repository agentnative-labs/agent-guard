// Package ui styles the human-facing terminal output of the CLI.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const (
	envNoColor = "NO_COLOR"
	envTerm    = "TERM"
	termDumb   = "dumb"

	sgrStart = "\x1b["
	sgrEnd   = "m"
	sgrSep   = ";"

	codeReset  = "0"
	codeBold   = "1"
	codeDim    = "2"
	codeRed    = "31"
	codeGreen  = "32"
	codeYellow = "33"
	codeCyan   = "36"

	columnGap = "  "
)

// Env is what the color decision reads from the host; tests replace its fields.
type Env struct {
	IsTerminal func(*os.File) bool
	Getenv     func(string) string
}

// DefaultEnv reads the real process environment and terminal state.
func DefaultEnv() Env {
	return Env{
		IsTerminal: func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) },
		Getenv:     os.Getenv,
	}
}

// ColorEnabled reports whether w is a terminal that should get escape sequences.
func ColorEnabled(w io.Writer, env Env) bool {
	f, ok := w.(*os.File)
	if !ok || !env.IsTerminal(f) {
		return false
	}
	return env.Getenv(envNoColor) == "" && env.Getenv(envTerm) != termDumb
}

// Printer writes to one writer and styles text by meaning, never by color.
type Printer struct {
	w     io.Writer
	color bool
}

// New returns a Printer for w with color forced to the given value.
func New(w io.Writer, color bool) *Printer {
	return &Printer{w: w, color: color}
}

// Printf writes formatted text without styling it.
func (p *Printer) Printf(format string, a ...any) {
	_, _ = fmt.Fprintf(p.w, format, a...)
}

// Blank writes an empty line.
func (p *Printer) Blank() {
	p.Printf("\n")
}

func (p *Printer) style(s string, codes ...string) string {
	if !p.color || s == "" {
		return s
	}
	return sgrStart + strings.Join(codes, sgrSep) + sgrEnd + s + sgrStart + codeReset + sgrEnd
}

// Success styles a good outcome.
func (p *Printer) Success(s string) string { return p.style(s, codeGreen) }

// Warning styles something that needs attention but did not fail.
func (p *Printer) Warning(s string) string { return p.style(s, codeYellow) }

// Failure styles a bad outcome.
func (p *Printer) Failure(s string) string { return p.style(s, codeRed) }

// Emph styles text the user must notice, such as a prompt.
func (p *Printer) Emph(s string) string { return p.style(s, codeBold) }

// Muted styles secondary text.
func (p *Printer) Muted(s string) string { return p.style(s, codeDim) }

// Heading styles the title of a section.
func (p *Printer) Heading(s string) string { return p.style(s, codeBold, codeCyan) }

// Style turns plain text into styled text; Printer methods have this shape.
type Style func(string) string

// Cell is one table cell; a nil Style leaves the text plain.
type Cell struct {
	Text  string
	Style Style
}

// Table aligns columns by the width of the plain text, so escape sequences never skew the layout.
type Table struct {
	p      *Printer
	indent string
	rows   [][]Cell
}

// Table starts a table whose rows are written with the given indent when flushed.
func (p *Printer) Table(indent string) *Table {
	return &Table{p: p, indent: indent}
}

// Row adds one row.
func (t *Table) Row(cells ...Cell) {
	t.rows = append(t.rows, cells)
}

// Flush writes every row; the last column is not padded.
func (t *Table) Flush() {
	var widths []int
	for _, row := range t.rows {
		for i, c := range row {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], utf8.RuneCountInString(c.Text))
		}
	}
	for _, row := range t.rows {
		var b strings.Builder
		b.WriteString(t.indent)
		for i, c := range row {
			text := c.Text
			if c.Style != nil {
				text = c.Style(text)
			}
			b.WriteString(text)
			if i < len(row)-1 {
				b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c.Text)))
				b.WriteString(columnGap)
			}
		}
		t.p.Printf("%s\n", b.String())
	}
	t.rows = nil
}
