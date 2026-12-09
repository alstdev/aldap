package main

import (
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
)

// The daemon profile takes CN=Users for Enterprise Admins only: Administrator
// is shown, the service accounts next to it are not.
const (
	srcAdminsFilter = "(memberOf=CN=Enterprise Admins,CN=Users,DC=test,DC=aldap)"
	srcSources      = `
[[profile.app.sources]]
base = "CN=Users,DC=test,DC=aldap"
filter = "` + srcAdminsFilter + `"
`
)

// TestCacheFingerprint_Sources: any change of sources yields another cache.
func TestCacheFingerprint_Sources(t *testing.T) {
	u := config.DefaultUpstream()
	u.Servers = []string{"ldaps://dc1"}
	prof := func(src ...config.ProfileSource) *config.Profile {
		p := config.DefaultProfile()
		p.Mode, p.Upstream, p.Bases = "proxy", "ad", []string{"OU=Office,DC=test,DC=aldap"}
		p.Cache.Mode = "ttl"
		p.Sources = src
		return p
	}
	users := config.ProfileSource{Base: "CN=Users,DC=test,DC=aldap", Filter: srcAdminsFilter}
	fps := map[string]string{
		"none":         cacheFingerprint(prof(), u),
		"filtered":     cacheFingerprint(prof(users), u),
		"other filter": cacheFingerprint(prof(config.ProfileSource{Base: users.Base, Filter: "(sAMAccountName=svc-admin)"}), u),
		"no filter":    cacheFingerprint(prof(config.ProfileSource{Base: users.Base}), u),
		"other base":   cacheFingerprint(prof(config.ProfileSource{Base: "CN=Builtin,DC=test,DC=aldap", Filter: users.Filter}), u),
	}
	seen := map[string]string{}
	for name, fp := range fps {
		if fp == "" {
			t.Fatalf("%s: empty fingerprint", name)
		}
		if other, dup := seen[fp]; dup {
			t.Errorf("%s and %s share a fingerprint", name, other)
		}
		seen[fp] = name
	}
	if cacheFingerprint(prof(users), u) != fps["filtered"] {
		t.Error("fingerprint not stable")
	}
	var s cacheSet
	log := slog.New(slog.DiscardHandler)
	first := s.get("p", prof(users), u, nil, events.Discard, log)
	s.commit([]*servedProfile{{name: "p", cache: first}})
	if again := s.get("p", prof(users), u, nil, events.Discard, log); again != first {
		t.Error("unchanged sources got a new cache")
	}
	if again := s.get("p", prof(config.ProfileSource{Base: users.Base}), u, nil, events.Discard, log); again == first {
		t.Error("sources change kept the cache")
	}
}

// TestSources_ProfilesViewHidesFilter: /v1/profiles (and aldapctl, the TUI)
// show a source's subtree and that it is filtered, never the filter text.
func TestSources_ProfilesViewHidesFilter(t *testing.T) {
	r := startDaemonApp(t, "", srcSources)
	ctl := newController(r.path, true, daemonOptions{Secrets: secret.Default}, r.d)
	b, err := json.Marshal(ctl.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "Enterprise Admins") || strings.Contains(string(b), "memberOf") || strings.Contains(string(b), `"filter"`) {
		t.Errorf("profiles view exposes the filter: %s", b)
	}
	var views []struct {
		Name    string           `json:"name"`
		Sources []api.SourceInfo `json:"sources"`
	}
	if err := json.Unmarshal(b, &views); err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		switch v.Name {
		case "app":
			if len(v.Sources) != 1 || v.Sources[0].Base != "CN=Users,DC=test,DC=aldap" || !v.Sources[0].Filtered {
				t.Errorf("app sources = %+v", v.Sources)
			}
		case "plain":
			if v.Sources != nil {
				t.Errorf("plain sources = %+v", v.Sources)
			}
		}
	}
}

// TestProfileBases_Sources: check --online reads every source base like a
// base (base object, no attributes), once, in first-seen order.
func TestProfileBases_Sources(t *testing.T) {
	cfg := config.Default()
	mk := func(up string, bases []string, src ...config.ProfileSource) *config.Profile {
		p := config.DefaultProfile()
		p.Mode, p.Upstream, p.Bases, p.Sources = "proxy", up, bases, src
		return p
	}
	cfg.Profiles = map[string]*config.Profile{
		"a": mk("ad", []string{"OU=Office,DC=test,DC=aldap"}, config.ProfileSource{Base: "CN=Users,DC=test,DC=aldap", Filter: srcAdminsFilter}),
		"b": mk("ad", nil, config.ProfileSource{Base: "OU=Office,DC=test,DC=aldap"}, config.ProfileSource{Base: "OU=Branch,DC=test,DC=aldap", Filter: "(sn=a*)"}),
		"c": mk("other", []string{"OU=Elsewhere,DC=test,DC=aldap"}),
	}
	got := strings.Join(profileBases(cfg, "ad"), ";")
	if got != "OU=Office,DC=test,DC=aldap;CN=Users,DC=test,DC=aldap;OU=Branch,DC=test,DC=aldap" {
		t.Errorf("profileBases = %s", got)
	}
}
