package main

import (
	"os"
	"strings"
	"testing"
)

// tuiModules are the modules the TUI brought, removed with it (SPEC
// §33.1).
var tuiModules = []string{
	"github.com/charmbracelet/",
	"github.com/atotto/clipboard",
	"github.com/aymanbagabas/go-osc52",
	"github.com/clipperhouse/displaywidth",
	"github.com/clipperhouse/stringish",
	"github.com/clipperhouse/uax29",
	"github.com/erikgeiser/coninput",
	"github.com/lucasb-eyer/go-colorful",
	"github.com/mattn/go-localereader",
	"github.com/mattn/go-runewidth",
	"github.com/muesli/ansi",
	"github.com/muesli/cancelreader",
	"github.com/muesli/termenv",
	"github.com/rivo/uniseg",
	"github.com/xo/terminfo",
}

// TestNoTUIModules is TESTING.md 260: go.mod and THIRD_PARTY_LICENSES.md
// name none of the modules of the TUI; the secret prompt takes
// golang.org/x/term, which the list of licenses names.
func TestNoTUIModules(t *testing.T) {
	for _, f := range []string{"../../go.mod", "../../THIRD_PARTY_LICENSES.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tuiModules {
			if strings.Contains(string(b), m) {
				t.Errorf("%s names %s", f, m)
			}
		}
		if !strings.Contains(string(b), "golang.org/x/term") {
			t.Errorf("%s does not name golang.org/x/term", f)
		}
	}
}
