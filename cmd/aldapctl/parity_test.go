package main

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/web/admin"
	"aldap/internal/webapi"
)

// parityRow is one row of the matrix of docs/parity.md (SPEC §29.9).
type parityRow struct {
	line   int
	action string
	// level is the cell «Level»: the level of protection of the action
	// in the console (SPEC §33.3), «—» for an action without a call of
	// the console in the core.
	level string
	// cols are the names of the API, the console and the CLI; nil is
	// «—», the client has no such action.
	cols      [parityCols][]string
	exception string
}

const (
	colAPI = iota
	colConsole
	colCLI
	parityCols
)

var parityColNames = [parityCols]string{"API", "Admin panel", "CLI"}

var parityName = regexp.MustCompile("`([^`]+)`")

// parseParity reads the rows of every table of the matrix.
func parseParity(text string) ([]parityRow, error) {
	var rows []parityRow
	for i, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), " | ")
		if len(cells) != parityCols+3 {
			return nil, fmt.Errorf("line %d: %d cells, want %d", i+1, len(cells), parityCols+3)
		}
		for j := range cells {
			cells[j] = strings.TrimSpace(cells[j])
		}
		if cells[0] == "Action" {
			continue
		}
		r := parityRow{line: i + 1, action: cells[0], level: cells[1], exception: cells[parityCols+2]}
		cells = append(cells[:1], cells[2:]...)
		if r.exception == "—" {
			r.exception = ""
		}
		for c := range parityCols {
			cell := cells[c+1]
			if cell == "—" {
				continue
			}
			for _, m := range parityName.FindAllStringSubmatch(cell, -1) {
				r.cols[c] = append(r.cols[c], m[1])
			}
			if len(r.cols[c]) == 0 || strings.Count(cell, "`") != 2*len(r.cols[c]) {
				return nil, fmt.Errorf("line %d: %s %q: names in backticks or —", i+1, parityColNames[c], cell)
			}
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("no rows")
	}
	return rows, nil
}

// parityCode is what the code has: the names each column may use and
// must cover.
type parityCode struct {
	names    [parityCols]map[string]bool
	required [parityCols]map[string]bool
	// levels are the levels of the calls of the console in the core.
	levels map[string]int
}

// codeParity collects the routes of the API, of the web API and of the
// console and the commands of the CLI.
func codeParity(t *testing.T) parityCode {
	t.Helper()
	var pc parityCode
	for c := range parityCols {
		pc.names[c], pc.required[c] = map[string]bool{}, map[string]bool{}
	}
	pc.levels = map[string]int{}
	add := func(c int, name string, required bool) {
		pc.names[c][name] = true
		if required {
			pc.required[c][name] = true
		}
	}
	for _, r := range api.Routes() {
		add(colAPI, r.Method+" "+r.Path, true)
	}
	for _, r := range webapi.Routes() {
		add(colAPI, r.Method+" "+r.Path, true)
		if r.App == webapi.AppAdmin {
			pc.levels[r.Method+" "+r.Path] = r.Level()
		}
	}
	h, err := admin.New(admin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range h.Patterns() {
		add(colConsole, p, true)
	}
	for _, c := range commands {
		add(colCLI, c.name, true)
	}
	return pc
}

// checkParity returns the errors of the matrix against the code and the
// gaps a row names, which are reported.
func checkParity(rows []parityRow, pc parityCode) (errs, gaps []string) {
	seen := [parityCols]map[string]bool{}
	for c := range parityCols {
		seen[c] = map[string]bool{}
	}
	for _, r := range rows {
		for c := range parityCols {
			for _, n := range r.cols[c] {
				if !pc.names[c][n] {
					errs = append(errs, fmt.Sprintf("line %d (%s): %s `%s` is not in the code", r.line, r.action, parityColNames[c], n))
				}
				seen[c][n] = true
			}
		}
		if want := rowLevel(r, pc.levels); r.level != want {
			errs = append(errs, fmt.Sprintf("line %d (%s): level %s, the code has %s", r.line, r.action, r.level, want))
		}
		for _, c := range []int{colConsole, colCLI} {
			if r.cols[c] == nil && r.exception == "" {
				errs = append(errs, fmt.Sprintf("line %d (%s): the %s has no such action and the row gives no exception", r.line, r.action, parityColNames[c]))
			}
		}
		if strings.HasPrefix(r.exception, "Gap") {
			gaps = append(gaps, fmt.Sprintf("line %d (%s): %s", r.line, r.action, r.exception))
		}
	}
	for c := range parityCols {
		var missing []string
		for n := range pc.required[c] {
			if !seen[c][n] {
				missing = append(missing, n)
			}
		}
		slices.Sort(missing)
		for _, n := range missing {
			errs = append(errs, fmt.Sprintf("%s `%s` has no row in docs/parity.md", parityColNames[c], n))
		}
	}
	return errs, gaps
}

// rowLevel is the level of the action of a row: the highest level of the
// calls of the console it names (SPEC §33.3), «—» without one.
func rowLevel(r parityRow, levels map[string]int) string {
	best := -1
	for _, n := range r.cols[colAPI] {
		if l, ok := levels[n]; ok && l > best {
			best = l
		}
	}
	if best < 0 {
		return "—"
	}
	return strconv.Itoa(best)
}

// TestParityMatrix is TESTING.md 186 and 262: every route of the API and
// of the console and every command of the CLI is in docs/parity.md;
// every name of the matrix is in the code; a row without the console or
// the CLI gives the reason. The gaps are reported.
func TestParityMatrix(t *testing.T) {
	b, err := os.ReadFile("../../docs/parity.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parseParity(string(b))
	if err != nil {
		t.Fatal(err)
	}
	errs, gaps := checkParity(rows, codeParity(t))
	for _, e := range errs {
		t.Error(e)
	}
	for _, g := range gaps {
		t.Log("gap: " + g)
	}
}

// TestParityMatrix_Fixtures is TESTING.md 187: an action added to the
// console only, without a row, fails the check; so does a row that names
// what the code lacks and a row without the CLI and without a reason.
func TestParityMatrix_Fixtures(t *testing.T) {
	b, err := os.ReadFile("../../docs/parity.md")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := parseParity(string(b))
	if err != nil {
		t.Fatal(err)
	}
	has := func(errs []string, want string) bool {
		return slices.ContainsFunc(errs, func(e string) bool { return strings.Contains(e, want) })
	}

	pc := codeParity(t)
	pc.names[colConsole]["POST /users/fixture"] = true
	pc.required[colConsole]["POST /users/fixture"] = true
	if errs, _ := checkParity(rows, pc); !has(errs, "Admin panel `POST /users/fixture` has no row") {
		t.Errorf("an action of the admin panel only passes: %v", errs)
	}

	pc = codeParity(t)
	delete(pc.names[colCLI], "settings set")
	delete(pc.required[colCLI], "settings set")
	if errs, _ := checkParity(rows, pc); !has(errs, "CLI `settings set` is not in the code") {
		t.Errorf("a row naming a command the CLI lacks passes: %v", errs)
	}

	extra := "| Fixture action | — | `GET /v1/settings` | `GET /settings` | — | — |\n"
	more, err := parseParity(string(b) + extra)
	if err != nil {
		t.Fatal(err)
	}
	if errs, _ := checkParity(more, codeParity(t)); !has(errs, "(Fixture action): the CLI has no such action and the row gives no exception") {
		t.Errorf("a row without the CLI and without a reason passes: %v", errs)
	}

	for name, text := range map[string]string{
		"no backticks":   "| A | — | GET /v1/status | — | — | x |\n",
		"missing column": "| A | — | `GET /v1/status` | — | x |\n",
		// The column of the TUI is gone (SPEC §33.1): a row with it
		// does not parse.
		"column of the TUI": "| A | — | `GET /v1/status` | `GET /{$}` | `status` | `Status` | — |\n",
		// A row without the level does not parse (SPEC §33.3).
		"no level": "| A | `GET /v1/status` | `GET /{$}` | `status` | — |\n",
	} {
		if _, err := parseParity(text); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if errs, _ := checkParity(rows, codeParity(t)); len(errs) != 0 {
		t.Errorf("the matrix itself: %v", errs)
	}
}
