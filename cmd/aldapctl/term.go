package main

import (
	"io"

	"aldap/internal/term"
)

// This file: what reaches the terminal of the operator. Every print of
// aldapctl goes through putf and putln, which show a value with characters
// that are not printed quoted (TestTerminal_EveryPrint).

// text is a value that has lines of its own.
type text = term.Text

// putf prints as fmt.Fprintf does, with every value fit for a terminal.
func putf(w io.Writer, format string, args ...any) { term.Printf(w, format, args...) }

// putln prints line and a line break.
func putln(w io.Writer, line text) { term.Println(w, line) }
