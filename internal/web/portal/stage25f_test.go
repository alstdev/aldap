package portal

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/webtest"
)

// reVersion is a version number as the panel shows it.
var reVersion = regexp.MustCompile(`\bv?\d+\.\d+\.\d+\b`)

// TestFooter_Terms: the bottom line of the user page links the terms of
// use only when an https address is set, with rel="noopener
// noreferrer", and no page names a version (SPEC §22.1, TESTING 161).
func TestFooter_Terms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, terms string
		linked      bool
	}{
		{"set", testTerms, true},
		{"with a path, a query and a fragment", "https://example.org/legal/terms?v=2#use", true},
		{"none", "", false},
		{"plain http", "http://example.org/terms", false},
		{"script address", "javascript:alert(1)", false},
	}
	for _, tc := range cases {
		e := newEnv(t)
		e.core.info.TermsURL = tc.terms
		pages := map[string]resp{
			"sign-in":   e.get(pathSignIn),
			"link":      e.get(pathLink),
			"not found": e.get("/nowhere"),
			"licenses":  e.get(pathLicenses),
		}
		e.signIn()
		pages["account"] = e.get(pathHome)
		for name, r := range pages {
			if name != "not found" && r.Code != http.StatusOK {
				t.Fatalf("%s/%s: status %d", tc.name, name, r.Code)
			}
			for _, text := range webtest.VisibleText(r.body) {
				if v := reVersion.FindString(text); v != "" {
					t.Errorf("%s/%s: the page names a version (%q)", tc.name, name, v)
				}
			}
			has := strings.Contains(r.body, e.text("portal.terms"))
			if name == "licenses" {
				// The page of the licenses has no bottom line.
				if has {
					t.Errorf("%s/licenses: a link to the terms", tc.name)
				}
				continue
			}
			if has != tc.linked {
				t.Errorf("%s/%s: link to the terms %v, want %v", tc.name, name, has, tc.linked)
			}
			if tc.linked && !strings.Contains(r.body, `<a href="`+strings.ReplaceAll(tc.terms, "&", "&amp;")+`" rel="noopener noreferrer">`) {
				t.Errorf("%s/%s: the link is not the address with rel=\"noopener noreferrer\"", tc.name, name)
			}
		}
		want := `<footer class="foot"><a href="https://example.org/terms" rel="noopener noreferrer">` + e.text("portal.terms") +
			`</a><a href="/licenses">` + e.text("licenses.title") + `</a></footer>`
		if tc.terms == testTerms && !strings.Contains(pages["sign-in"].body, want) {
			t.Errorf("sign-in: bottom line is not %q", want)
		}
	}
}
