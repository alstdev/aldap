package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// TestClient_BreachedCalls: the state of the lists of breached passwords,
// «Download now», the settings of the lists by link and the state in the
// overview go to their addresses and decode every field.
func TestClient_BreachedCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	const status = `{"off":false,"entries":141033,"refresh":"168h0m0s","max_entries":100000,"file":{"entries":12,"size":240},` +
		`"sources":[{"index":1,"host":"lists.example.org","last_success":"2026-12-18T03:00:00Z","last_attempt":"2026-12-18T03:00:00Z","entries":141021,"size":48234496},` +
		`{"index":2,"host":"mirror.example.org","last_attempt":"2026-12-18T03:00:00Z","entries":0,"size":0,"error":"tls"}],"updating":true,"stale":true}`
	wantStatus := BreachedStatus{Entries: 141033, Refresh: "168h0m0s", MaxEntries: 100000, File: &BreachedFile{Entries: 12, Size: 240},
		Sources: []BreachedSource{
			{Index: 1, Host: "lists.example.org", LastSuccess: &at, LastAttempt: &at, Entries: 141021, Size: 48234496},
			{Index: 2, Host: "mirror.example.org", LastAttempt: &at, Error: "tls"},
		}, Updating: true, Stale: true}
	const link = `{"configured_s":1800,"stored_s":null,"effective_s":1800,"min_s":300,"max_s":86400}`
	const breachedSettings = `"breached":{"file":true,"off":false,"configured_urls":["https://lists.example.org/…"],"configured_refresh_s":604800,` +
		`"configured_max_entries":0,"urls":["https://lists.example.org/…","https://mirror.example.org/…"],"refresh_s":86400,"max_entries":100000,` +
		`"max_urls":16,"min_refresh_s":3600,"max_refresh_s":31536000}`
	wantPolicy := &PolicySettings{Configured: Policy{MinLength: 15}, Effective: Policy{MinLength: 15}, Warnings: []string{},
		Stored: PolicyOverride{BreachedURLs: &[]string{"https://lists.example.org/…", "https://mirror.example.org/…"}, BreachedRefresh: ptrTo(int64(86400)),
			BreachedMaxEntries: ptrTo(100000)},
		Breached: BreachedSettings{File: true, ConfiguredURLs: []string{"https://lists.example.org/…"}, ConfiguredRefreshS: 604800,
			URLs: []string{"https://lists.example.org/…", "https://mirror.example.org/…"}, RefreshS: 86400, MaxEntries: 100000,
			MaxURLs: 16, MinRefreshS: 3600, MaxRefreshS: 31536000}}
	const policy = `"policy":{"configured":{"min_length":15},"effective":{"min_length":15},"warnings":[],` +
		`"stored":{"breached_urls":["https://lists.example.org/…","https://mirror.example.org/…"],"breached_refresh_s":86400,"breached_max_entries":100000},` +
		breachedSettings + `}`
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"state", http.MethodGet, "/v1/web/admin/breached", "", status,
			func(c *Client) (any, error) { return c.AdminBreached(ctx, browser) }, wantStatus},
		{"no lists", http.MethodGet, "/v1/web/admin/breached", "", `{"off":true,"entries":0,"refresh":"168h0m0s","max_entries":0,"sources":[],"updating":false,"stale":false}`,
			func(c *Client) (any, error) { return c.AdminBreached(ctx, browser) },
			BreachedStatus{Off: true, Refresh: "168h0m0s", Sources: []BreachedSource{}}},
		{"download now", http.MethodPost, "/v1/web/admin/breached/update", "", status,
			func(c *Client) (any, error) { return nil, c.AdminBreachedUpdate(ctx, browser) }, nil},
		{"settings", http.MethodGet, "/v1/web/admin/settings", "", `{"mode":"vault","editable":["policy"],` + policy + `,"link":` + link + `}`,
			func(c *Client) (any, error) { return c.AdminSettings(ctx, browser) },
			Settings{Mode: ModeVault, Editable: []string{GroupPolicy}, Policy: wantPolicy,
				Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}},
		{"settings change", http.MethodPut, "/v1/web/admin/settings",
			`{"policy":{"breached_urls":["https://lists.example.org/…","https://new.example.org/list.txt"],"breached_refresh_s":7200,"breached_max_entries":0}}`,
			`{"mode":"vault","editable":["policy"],` + policy + `,"link":` + link + `}`,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Policy: &PolicyOverride{
					BreachedURLs:    &[]string{"https://lists.example.org/…", "https://new.example.org/list.txt"},
					BreachedRefresh: ptrTo(int64(7200)), BreachedMaxEntries: ptrTo(0)}})
			},
			Settings{Mode: ModeVault, Editable: []string{GroupPolicy}, Policy: wantPolicy,
				Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}},
		{"settings back to the file", http.MethodPut, "/v1/web/admin/settings", `{"policy":{}}`, `{"mode":"vault","editable":[],"link":` + link + `}`,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Policy: &PolicyOverride{}})
			},
			Settings{Mode: ModeVault, Editable: []string{}, Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}},
		{"overview", http.MethodGet, "/v1/web/admin/overview", "",
			`{"mode":"vault","version":"v1","upstreams":[],"replicas":[],"store":{"mode":"vault","configured":true,"state":"unlocked","blocks":0,"admins":0},` +
				`"blocks":0,"locks":0,"lock_accounts":0,"lock_addresses":0,"users":0,"guard_percent":20,"apps":[],"events":[],"warnings":[],` +
				`"key_exchange":{"post_quantum":0,"classic":0},"copy_on_refusal":false,"breached":` + status + `}`,
			func(c *Client) (any, error) { return c.AdminOverview(ctx, browser) },
			Overview{Mode: ModeVault, Version: "v1", Upstreams: []Upstream{}, Replicas: []Replica{}, Store: Store{Mode: ModeVault, Configured: true, State: "unlocked"},
				GuardPercent: 20, Apps: []App{}, Events: []Event{}, Warnings: []SettingWarning{}, Breached: &wantStatus}},
	}
	for _, tc := range cases {
		var method, path, body, session, token string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.EscapedPath(), string(raw)
			session, token = r.Header.Get("X-Aldap-Session"), r.Header.Get("X-Aldap-Csrf")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.answer)
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != tc.path || body != tc.body {
			t.Errorf("%s: %s %s %s", tc.name, method, path, body)
		}
		if session != browser.Session || token != browser.CSRF {
			t.Errorf("%s: the call carries session %q and token %q", tc.name, session, token)
		}
		if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_BreachedRefusals: the refusals of the lists reach the
// console as the errors it tells apart.
func TestClient_BreachedRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		answer string
		want   error
	}{
		{http.StatusNotFound, `{"error":"no link in breached_urls","code":"not_found"}`, ErrNotFound},
		{http.StatusForbidden, `{"error":"[web.admin] console_read_only = true","code":"not_allowed"}`, ErrNotAllowed},
		{http.StatusForbidden, `{"error":"forbidden","code":"forbidden"}`, ErrForbidden},
		{http.StatusConflict, `{"error":"own passwords needed","code":"not_vault"}`, ErrConflict},
		{http.StatusServiceUnavailable, `{"error":"the admin panel is not available","code":"unavailable"}`, ErrUnavailable},
	} {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.answer)
		})
		if err := c.AdminBreachedUpdate(ctx, browser); !errors.Is(err, tc.want) {
			t.Errorf("download now, %s: %v", tc.answer, err)
		}
		if _, err := c.AdminBreached(ctx, browser); !errors.Is(err, tc.want) {
			t.Errorf("state, %s: %v", tc.answer, err)
		}
	}
}
