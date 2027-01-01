package admin

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestOverview_Twice: the overview names the keys the admin panel decides
// although the configuration file gives them too, and only then has the card.
func TestOverview_Twice(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.hasNot(e.get(pathHome), "overview.twice.title")
		e.core.set(func(f *fakeCore) { f.overview.Twice = []string{"vault.policy.min_length", "profile.a<b>.title"} })
		r := e.get(pathHome)
		e.has(r, "overview.twice.title")
		if !strings.Contains(r.body, "vault.policy.min_length") || !strings.Contains(r.body, "profile.a&lt;b&gt;.title") {
			t.Errorf("%s: the card does not name the keys", lang)
		}
	}
}

// TestOverview_WebContainers covers TESTING.md 474 for the console: the
// card tells for each web container whether its outgoing connections are
// limited; without an answer of the core there is no card.
func TestOverview_WebContainers(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.signIn()
		e.hasNot(e.get(pathHome), "overview.egress.title")
		for _, c := range []struct {
			state       string
			has, hasNot []string
		}{
			{"tcp_udp", []string{"overview.egress.title", "overview.egress.all"}, []string{"overview.egress.tcp", "overview.egress.none", "overview.egress.none_note"}},
			{"tcp", []string{"overview.egress.tcp", "overview.egress.tcp_note"}, []string{"overview.egress.none", "overview.egress.none_note"}},
			{"none", []string{"overview.egress.none", "overview.egress.none_note"}, []string{"overview.egress.all", "overview.egress.tcp_note"}},
			{"a word of a later version", nil, []string{"overview.egress.title"}},
		} {
			e.core.set(func(f *fakeCore) {
				f.overview.WebContainers = []core.WebContainer{{Name: "page-<b>1", App: "portal", Egress: c.state}}
			})
			r := e.get(pathHome)
			if r.Code != http.StatusOK {
				t.Fatalf("%s %s: status %d", lang, c.state, r.Code)
			}
			e.has(r, c.has...)
			e.hasNot(r, c.hasNot...)
			if c.has != nil && (!strings.Contains(r.body, "page-&lt;b&gt;1") || !strings.Contains(r.body, e.text("signins.app.portal"))) {
				t.Errorf("%s %s: the card does not name the container", lang, c.state)
			}
		}
	}
}
