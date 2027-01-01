package admin

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestBrand_Header is TESTING.md 433 and 436 for the console: the
// lettering in two lines stands in the header of every page, the mark only
// after the sign-in, and the icons of the tab are the files of the console.
func TestBrand_Header(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	header := regexp.MustCompile(`(?s)<header .*?</header>`)
	check := func(path string, r resp, mark bool) {
		t.Helper()
		h := header.FindString(r.body)
		if n := strings.Count(r.body, `<svg class="logo logo-console" role="img" aria-label="Insigno ALDAP" `); n != 1 || !strings.Contains(h, `class="logo logo-console"`) {
			t.Errorf("%s: %d letterings: %s", path, n, h)
		}
		if got := strings.Contains(h, `<svg class="mark" aria-hidden="true" `); got != mark || strings.Count(r.body, `class="mark"`) != strings.Count(h, `class="mark"`) {
			t.Errorf("%s: the mark is there: %v", path, got)
		}
		if got := strings.Contains(h, e.text("brand.admin")); got == mark {
			t.Errorf("%s: the line beside the lettering is there: %v", path, got)
		}
	}
	for _, path := range []string{pathSignIn, pathConnect, "/nowhere"} {
		check(path, e.get(path), false)
	}
	page := e.get(pathSignIn)
	links := regexp.MustCompile(`<link rel="(?:icon|apple-touch-icon)" href="([^"]*)"`).FindAllStringSubmatch(page.body, -1)
	if len(links) != 3 || strings.Contains(page.body, "data:,") {
		t.Fatalf("the icons of the page: %v", links)
	}
	for _, l := range links {
		if r := e.get(l[1]); r.Code != http.StatusOK || !strings.HasPrefix(r.Header().Get("Content-Type"), "image/") {
			t.Errorf("%s: %d %s", l[1], r.Code, r.Header().Get("Content-Type"))
		} else if strings.HasSuffix(l[1], ".svg") && (!strings.Contains(r.body, "#1d1d1f") || strings.Contains(r.body, "#2457d6")) {
			t.Errorf("%s is not the icon of the admin panel: %s", l[1], r.body)
		}
	}
	e.core.role = core.RoleAdmin
	e.signIn()
	for _, path := range []string{pathHome, pathUsers, pathSettings, pathLicenses} {
		r := e.get(path)
		check(path, r, true)
		if foot := r.body[strings.LastIndex(r.body, "<footer"):]; !strings.Contains(foot, "<span>Insigno ALDAP "+strings.TrimPrefix(testVersion, "v")+"</span>") {
			t.Errorf("%s: the lower line: %s", path, foot)
		}
	}
}
