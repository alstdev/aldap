package portal

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

var (
	reHeader = regexp.MustCompile(`(?s)<header .*?</header>`)
	reLogo   = regexp.MustCompile(`<svg class="logo" role="img" aria-label="Insigno" `)
	reMark   = regexp.MustCompile(`<svg class="mark" aria-hidden="true" `)
	reCard   = regexp.MustCompile(`(?s)<main class="column column-card">\n<div class="card-name">\n<h1><svg class="logo" [^>]*>.*?</svg></h1>\n<p class="card-sub">([^<]*)</p>\n</div>`)
)

// TestBrand_Header is TESTING.md 432: where the lettering, the mark and
// the name of the organization stand on the pages (SPEC §41.2). Both
// styles have the same markup (TestLook_OneMarkup).
func TestBrand_Header(t *testing.T) {
	t.Parallel()
	const (
		step     = "step"      // a step of the sign-in: the lettering begins the card
		outside  = "outside"   // any other page before the sign-in
		signedIn = "signed in" // the mark and the lettering
	)
	for _, org := range []string{"Example Org", ""} {
		e := newEnv(t)
		check := func(path string, r resp, want string) {
			t.Helper()
			what := path + ", " + want + ", organization «" + org + "»"
			header := reHeader.FindString(r.body)
			if header == "" {
				t.Fatalf("%s: %d, no header", what, r.Code)
			}
			if got := len(reMark.FindAllString(r.body, -1)); got != map[string]int{signedIn: 1}[want] || got != len(reMark.FindAllString(header, -1)) {
				t.Errorf("%s: %d marks", what, got)
			}
			if got := len(reLogo.FindAllString(r.body, -1)); got != 1 {
				t.Errorf("%s: %d letterings", what, got)
			}
			card := reCard.FindStringSubmatch(r.body)
			switch {
			case want == step && (card == nil || card[1] != e.text("portal.sub.vault") || reLogo.MatchString(header) || strings.Count(r.body, "<h1") != 1):
				t.Errorf("%s: the card begins with %q", what, card)
			case want != step && (card != nil || !reLogo.MatchString(header) || strings.Contains(r.body, "card-sub")):
				t.Errorf("%s: the lettering is not in the header, or the page has the line of the sign-in", what)
			}
			if got := strings.Contains(header, `<span class="org">`); got != (org != "") || org != "" && !strings.Contains(header, `<span class="org">`+org+`</span>`) {
				t.Errorf("%s: the header %s", what, header)
			}
			// A link without a name leads nobody anywhere.
			if got := strings.Contains(header, `class="top-org"`); got != (want != step || org != "") {
				t.Errorf("%s: the link of the header is there: %v", what, got)
			}
		}
		e.setInfo(func(i *core.PortalInfo) { i.OrgName = org })
		check(pathSignIn, e.get(pathSignIn), step)
		for _, path := range []string{pathLink, pathAppLink, "/nowhere"} {
			check(path, e.get(path), outside)
		}
		e.core.account.TOTP = true
		e.post(pathSignIn, signInForm(testUser, testPassword))
		check(pathCode, e.get(pathCode), step)
		// The session exists and waits for the code: a page of a failure
		// does not look like one after the sign-in.
		check("/nowhere", e.get("/nowhere"), outside)
		e.act(pathCode, otpForm(testCode))
		withApps(e)
		ownEntry(e)
		for _, path := range []string{pathHome, pathChange, pathDetails, pathKeyNew, pathAppPasswordNew + "?profile=chat", pathAppPasswordNew + "?profile=mail",
			pathAppPasswordRevoke + "?profile=chat"} {
			check(path, e.get(path), signedIn)
		}
		withRequests(e, requestOne, requestTwo)
		check(pathApprove, e.get(pathApprove), signedIn)

		notice := noticeEnv(t, "en")
		notice.setInfo(func(i *core.PortalInfo) { i.OrgName = org })
		check(pathNotice, notice.get(pathNotice), outside)
	}
}

// TestBrand_Icons is TESTING.md 436 for the user page: the files of the
// icons are open without a sign-in, do not follow the look, and the page
// has the policy it had.
func TestBrand_Icons(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	reIcon := regexp.MustCompile(`<link rel="(?:icon|apple-touch-icon)" href="([^"]*)"`)
	bodies := map[string]string{}
	for _, look := range []core.PortalInfo{{}, {Style: "glass", Color: "copper", Background: "deep"}} {
		e.setInfo(func(i *core.PortalInfo) { i.Style, i.Color, i.Background = look.Style, look.Color, look.Background })
		r := e.get(pathSignIn)
		if got := r.Header().Get("Content-Security-Policy"); got != web.ContentSecurityPolicy || strings.Contains(got, "manifest-src") {
			t.Errorf("the policy of the page: %s", got)
		}
		links := reIcon.FindAllStringSubmatch(r.body, -1)
		if len(links) != 3 || strings.Contains(r.body, "data:,") {
			t.Fatalf("the icons of the page: %v", links)
		}
		for _, l := range links {
			icon := e.get(l[1])
			if icon.Code != http.StatusOK || !strings.HasPrefix(icon.Header().Get("Content-Type"), "image/") || icon.body == "" {
				t.Errorf("%s: %d %s", l[1], icon.Code, icon.Header().Get("Content-Type"))
			}
			if was, ok := bodies[l[1]]; ok && was != icon.body {
				t.Errorf("%s follows the look", l[1])
			}
			bodies[l[1]] = icon.body
		}
	}
	if len(bodies) != 3 {
		t.Errorf("the addresses of the icons follow the look: %d", len(bodies))
	}
}
