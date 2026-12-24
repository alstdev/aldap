package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// fakeSettings keeps the stored values the way the controller does: a
// request is the full set, every value is checked first.
type fakeSettings struct {
	mu     sync.Mutex
	stored SettingsRequest
	err    error
}

func (f *fakeSettings) Settings() (Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Settings{}, f.err
	}
	out := Settings{Mode: "vault", Link: LinkSettings{ConfiguredS: 86400, EffectiveS: 86400, MinS: 3600, MaxS: 604800}}
	if f.stored.LinkTTLS != nil {
		out.Link.StoredS, out.Link.EffectiveS = f.stored.LinkTTLS, *f.stored.LinkTTLS
	}
	if f.stored.Policy != nil {
		out.Policy = &PolicySettings{Stored: *f.stored.Policy}
	}
	return out, nil
}

func (f *fakeSettings) SetSettings(req SettingsRequest, _, _ string) (Settings, []string, error) {
	f.mu.Lock()
	if f.err != nil {
		f.mu.Unlock()
		return Settings{}, nil, f.err
	}
	if req.LinkTTLS != nil && (*req.LinkTTLS < 3600 || *req.LinkTTLS > 604800) {
		f.mu.Unlock()
		return Settings{}, nil, fmt.Errorf("%w: link_ttl_s must be 3600-604800", ErrBadRequest)
	}
	var keys []string
	if (req.LinkTTLS == nil) != (f.stored.LinkTTLS == nil) || (req.LinkTTLS != nil && *req.LinkTTLS != *f.stored.LinkTTLS) {
		keys = append(keys, "vault.link.ttl")
	}
	if (req.Policy == nil) != (f.stored.Policy == nil) {
		keys = append(keys, "vault.policy.min_length")
	}
	f.stored = req
	f.mu.Unlock()
	out, err := f.Settings()
	return out, keys, err
}

// TestSettings_GetPut: /v1/settings reads and replaces the stored values
// of the Settings page; a change names the keys in settings_changed
// (never a value), and an unchanged request emits nothing (scenario 188).
func TestSettings_GetPut(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeSettings{}
	e.s.o.Settings = f
	w := e.do("GET", "/v1/settings", tokAdmin, "")
	if got := decode[Settings](t, w); w.Code != http.StatusOK || got.Link.EffectiveS != 86400 || got.Link.StoredS != nil {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	w = e.do("PUT", "/v1/settings", tokAdmin, `{"link_ttl_s":7200,"policy":{"min_length":14}}`)
	got := decode[Settings](t, w)
	if w.Code != http.StatusOK || got.Link.EffectiveS != 7200 || got.Policy == nil || *got.Policy.Stored.MinLength != 14 {
		t.Fatalf("put: %d %s", w.Code, w.Body.String())
	}
	recs := e.records(events.SettingsChanged)
	if len(recs) != 1 {
		t.Fatalf("settings_changed: %d, want 1", len(recs))
	}
	keys, _ := recs[0].Data["keys"].([]string)
	if !slices.Equal(keys, []string{"vault.link.ttl", "vault.policy.min_length"}) || recs[0].Data["by"] != "t-"+ScopeAdmin {
		t.Fatalf("settings_changed data: %v", recs[0].Data)
	}
	if strings.Contains(string(recs[0].JSON()), "7200") {
		t.Fatalf("a value in the event: %s", recs[0].JSON())
	}
	// The same set again changes nothing and emits nothing.
	if w := e.do("PUT", "/v1/settings", tokAdmin, `{"link_ttl_s":7200,"policy":{"min_length":14}}`); w.Code != http.StatusOK {
		t.Fatalf("repeat: %d %s", w.Code, w.Body.String())
	}
	if n := len(e.records(events.SettingsChanged)); n != 1 {
		t.Fatalf("settings_changed after a repeat: %d, want 1", n)
	}
	// An absent value goes back to the configuration.
	w = e.do("PUT", "/v1/settings", tokAdmin, `{}`)
	if got := decode[Settings](t, w); w.Code != http.StatusOK || got.Link.StoredS != nil || got.Policy != nil {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	schematest.Check(t, e.bus.Since(0, 0)...)
}

// TestSettings_Refusals: the scope admin only; an unknown key, a value
// out of range, a locked store and a missing store are refused, and a
// refusal changes nothing.
func TestSettings_Refusals(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeSettings{}
	e.s.o.Settings = f
	for _, method := range []string{"GET", "PUT"} {
		for _, tok := range []string{tokLocksW, tokLocksR, tokStatus} {
			if w := e.do(method, "/v1/settings", tok, `{}`); w.Code != http.StatusForbidden {
				t.Errorf("%s with %s: %d", method, tok, w.Code)
			}
		}
		if w := e.do(method, "/v1/settings", "", `{}`); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d", method, w.Code)
		}
	}
	for name, body := range map[string]string{
		"unknown key":  `{"link_ttl":7200}`,
		"out of range": `{"link_ttl_s":60}`,
		"not JSON":     `link_ttl_s=7200`,
	} {
		if w := e.do("PUT", "/v1/settings", tokAdmin, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad_request") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if f.stored.LinkTTLS != nil || len(e.records(events.SettingsChanged)) != 0 {
		t.Fatalf("a refused request changed the settings: %+v", f.stored)
	}
	f.err = ErrStoreLocked
	if w := e.do("PUT", "/v1/settings", tokAdmin, `{}`); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "store_locked") {
		t.Errorf("locked: %d %s", w.Code, w.Body.String())
	}
	f.err = ErrNotVault
	if w := e.do("PUT", "/v1/settings", tokAdmin, `{"policy":{}}`); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "not_vault") {
		t.Errorf("proxy: %d %s", w.Code, w.Body.String())
	}
	e.s.o.Settings = nil
	if w := e.do("GET", "/v1/settings", tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no_store") {
		t.Errorf("no settings: %d %s", w.Code, w.Body.String())
	}
}
