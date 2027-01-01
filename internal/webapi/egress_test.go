package webapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/secret"
)

// TestWebContainers_Told covers TESTING.md 474 for the core: it keeps what
// each web client told last, drops a word it does not know and what comes
// without a valid token, and forgets nothing when a call tells nothing.
func TestWebContainers_Told(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	call := func(token, path, state string) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, http.NoBody)
		r.RemoteAddr = webSource
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set(HeaderClientAddr, browserIP)
		if state != "" {
			r.Header.Set(HeaderEgress, state)
		}
		w := httptest.NewRecorder()
		e.s.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if got := e.s.WebContainers(); got != nil {
		t.Errorf("before a call: %+v", got)
	}
	const info = portalPrefix + "info"
	for _, step := range []struct {
		token, path, state string
		want               []api.WebContainer
	}{
		{"wrong-token-0123456789abcdef-0123456789", info, "tcp", nil},
		{portalToken, info, "everything", nil},
		{portalToken, info, "tcp_udp", []api.WebContainer{{Name: "page", App: "portal", Egress: "tcp_udp"}}},
		{portalToken, info, "", []api.WebContainer{{Name: "page", App: "portal", Egress: "tcp_udp"}}},
		{portalToken, info, "tcp\x1b[2K", []api.WebContainer{{Name: "page", App: "portal", Egress: "tcp_udp"}}},
		{portalToken, info, "none", []api.WebContainer{{Name: "page", App: "portal", Egress: "none"}}},
		{adminToken, adminPrefix + "info", "tcp", []api.WebContainer{{Name: "panel", App: "admin", Egress: "tcp"}, {Name: "page", App: "portal", Egress: "none"}}},
	} {
		call(step.token, step.path, step.state)
		if got := e.s.WebContainers(); !slices.Equal(got, step.want) {
			t.Errorf("after %q: %+v, want %+v", step.state, got, step.want)
		}
	}
	// A web client taken out of the configuration leaves the list.
	e.web.Clients = e.web.Clients[:1]
	if err := e.s.Configure(e.web, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	if got := e.s.WebContainers(); len(got) != 1 || got[0].App != AppAdmin {
		t.Errorf("after a reload without the page: %+v", got)
	}
}

// TestOverview_Twice: the keys set in two places are for the role admin.
func TestOverview_Twice(t *testing.T) {
	t.Parallel()
	p := &fakePanel{twice: []string{"vault.policy.min_length"}}
	e, dir := dirEnv(t, withPanel(p))
	for role, want := range map[string]int{config.RoleAdmin: 1, config.RoleOperator: 0, config.RoleViewer: 0} {
		dir.admins["k-alice"].role = role
		var ov Overview
		if r := e.as(e.sessionOf(dir.admins["k-alice"]), "GET", "overview", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &ov) != nil || len(ov.Twice) != want {
			t.Errorf("%s: %d %+v", role, r.status, ov.Twice)
		}
	}
}

// TestOverview_WebContainers: the list is for the role admin.
func TestOverview_WebContainers(t *testing.T) {
	t.Parallel()
	p := &fakePanel{containers: []api.WebContainer{{Name: "page", App: "portal", Egress: "none"}}}
	e, dir := dirEnv(t, withPanel(p))
	for _, c := range []struct {
		role string
		want int
	}{{config.RoleAdmin, 1}, {config.RoleOperator, 0}} {
		dir.admins["k-alice"].role = c.role
		var ov Overview
		if r := e.as(e.sessionOf(dir.admins["k-alice"]), "GET", "overview", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &ov) != nil || len(ov.WebContainers) != c.want {
			t.Errorf("%s: %d %+v", c.role, r.status, ov.WebContainers)
		}
	}
}
