//go:build integration

package main

import (
	"context"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func srcUIDs(t *testing.T, c *ldap.Conn) []string {
	t.Helper()
	res := search(t, c, tUsersDN, "(objectClass=*)", "uid")
	var out []string
	for _, e := range res.Entries {
		if v := e.GetAttributeValue("uid"); v != "" {
			out = append(out, strings.ToLower(v))
		}
	}
	sort.Strings(out)
	return out
}

func checkAdminsOnly(t *testing.T, r *running, label string) {
	t.Helper()
	got := strings.Join(srcUIDs(t, r.clientConn(t)), ",")
	if !strings.Contains(got, "administrator") || !strings.Contains(got, "alice.adams") || strings.Contains(got, "svc-") {
		t.Errorf("%s: users = %s", label, got)
	}
}

// TestSources_ReloadRefusedKeepsRunning: a reload whose sources are invalid
// fails and the running selection stays in force (ТЗ 2.6.7); a valid one
// applies the new filter and drops the TTL cache of the profile.
func TestSources_ReloadRefusedKeepsRunning(t *testing.T) {
	r := startDaemonVirola(t, "", ttlConfig("1h", false)+srcSources)
	checkAdminsOnly(t, r, "start")
	running := r.d
	for _, bad := range []struct{ name, from, to, key string }{
		{"filter does not parse", srcAdminsFilter, "(memberOf=", "profile.virola.sources[0].filter"},
		{"filtered source under a base", `base = "CN=Users,DC=test,DC=aldap"`, `base = "CN=Svc,OU=Office,DC=test,DC=aldap"`, "profile.virola.sources[0].base"},
		{"source without base", `base = "CN=Users,DC=test,DC=aldap"`, ``, "profile.virola.sources[0].base"},
		{"unknown key", `filter = "`, `filtr = "`, "filtr"},
	} {
		b, err := os.ReadFile(r.path)
		if err != nil {
			t.Fatal(err)
		}
		body := strings.Replace(string(b), bad.from, bad.to, 1)
		if body == string(b) {
			t.Fatalf("%s: edit did not apply", bad.name)
		}
		if err := os.WriteFile(r.path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		o := r.d.opts
		o.State = r.d.state
		next, err := reload(context.Background(), r.d, r.path, true, o)
		if err == nil {
			next.stop()
			t.Fatalf("%s: reload accepted", bad.name)
		}
		if !strings.Contains(err.Error(), bad.key) {
			t.Errorf("%s: error %v does not name %s", bad.name, err, bad.key)
		}
		if err := os.WriteFile(r.path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if r.d != running {
			t.Fatalf("%s: running daemon replaced", bad.name)
		}
		checkAdminsOnly(t, r, bad.name)
	}

	// A valid change: the new filter applies at once, nothing is served
	// from the cache filled under the old one.
	before := r.clientSearches()
	r.reloadWith(t, func(s string) string {
		return strings.Replace(s, srcAdminsFilter, "(sAMAccountName=svc-admin)", 1)
	})
	got := strings.Join(srcUIDs(t, r.clientConn(t)), ",")
	if strings.Contains(got, "administrator") || !strings.Contains(got, "svc-admin") || strings.Contains(got, "svc-aldap") {
		t.Errorf("after reload: users = %s", got)
	}
	if r.clientSearches() == before {
		t.Error("answer after a sources change came from the old cache")
	}
	if !strings.Contains(r.logs.String(), "profile changed, cache invalidated") {
		t.Error("no invalidation log")
	}
}
