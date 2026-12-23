package main

// This file: aldapctl licenses, the licenses of aldapctl and of the
// admin console (SPEC §33.2). Both lists come from internal/licenses,
// which the page of the licenses of the console shows too; the texts are
// in the binary, so the command needs no daemon.

import (
	"fmt"
	"io"
	"runtime"
	"strings"

	"aldap/internal/licenses"
)

// stdName names the Go standard library in the lists.
const stdName = "Go standard library"

func partName(p licenses.Part) string {
	if p.Std() {
		return stdName
	}
	return p.Name()
}

// writeParts prints one list: the names and licenses, or with text every
// license text and NOTICE in full.
func writeParts(w io.Writer, title string, parts []licenses.Part, text bool) {
	fmt.Fprintf(w, "\n%s\n%s\n", title, strings.Repeat("=", len(title)))
	if !text {
		tw := table(w)
		for _, p := range parts {
			fmt.Fprintf(tw, "  %s\t%s\n", partName(p), p.License)
		}
		_ = tw.Flush() //nolint:errcheck // a failed write shows on the terminal
		return
	}
	for _, p := range parts {
		head := partName(p) + " (" + p.License + ")"
		fmt.Fprintf(w, "\n%s\n%s\n\n%s", head, strings.Repeat("-", len(head)), p.Text())
		if n := p.Notice(); n != "" {
			fmt.Fprintf(w, "\nNOTICE of %s:\n\n%s", partName(p), n)
		}
	}
}

func cmdLicenses(s *session, _ []string) error {
	w := s.out()
	own := licenses.Own.Text()
	fmt.Fprintf(w, "Insigno: %s License, %s\n", licenses.Own.License, licenses.Copyright(own))
	if s.o.text {
		fmt.Fprintf(w, "\n%s", own)
	}
	writeParts(w, "Third-party parts of aldapctl ("+runtime.GOOS+")", licenses.Ctl(runtime.GOOS), s.o.text)
	writeParts(w, "Third-party parts of the admin console and the user page (aldap-web)", licenses.Web(), s.o.text)
	if !s.o.text {
		fmt.Fprintln(w, "\naldapctl licenses --text prints the full texts.")
	}
	return nil
}
