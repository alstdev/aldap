package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// TestClientBindLog_Addresses: the refused binds of a technical login are
// kept per address for a day, the latest first, and never without a bound
// (SPEC §42.7).
func TestClientBindLog_Addresses(t *testing.T) {
	start := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	l := newClientBindLog(start)
	l.ClientBind("wiki", "192.0.2.1", false, 0, start)
	l.ClientBind("wiki", "192.0.2.2", false, 0, start.Add(time.Hour))
	l.ClientBind("wiki", "192.0.2.2", false, 0, start.Add(2*time.Hour))
	l.ClientBind("wiki", "192.0.2.3", true, 24, start.Add(3*time.Hour))
	l.ClientBind("chat", "192.0.2.4", false, 0, start)
	last, n, by := l.get("wiki", start.Add(4*time.Hour))
	if !last.Equal(start.Add(3*time.Hour)) || n != 3 {
		t.Errorf("last %s, refused %d", last, n)
	}
	if len(by) != 2 || by[0].Address != "192.0.2.2" || by[0].Failures != 2 || !by[0].Last.Equal(start.Add(2*time.Hour)) || by[1].Address != "192.0.2.1" || by[1].Failures != 1 {
		t.Errorf("by address: %+v", by)
	}
	if _, n, by := l.get("wiki", start.Add(24*time.Hour+30*time.Minute)); n != 2 || len(by) != 1 {
		t.Errorf("a day later: %d %+v", n, by)
	}
	for i := range 3 * maxLoginAddrs {
		l.ClientBind("wiki", fmt.Sprintf("198.51.100.%d", i), false, 0, start.Add(4*time.Hour+time.Duration(i)*time.Second))
	}
	if _, _, by := l.get("wiki", start.Add(5*time.Hour)); len(by) != maxLoginAddrs || by[0].Address != fmt.Sprintf("198.51.100.%d", 3*maxLoginAddrs-1) {
		t.Errorf("%d addresses kept, want the latest %d", len(by), maxLoginAddrs)
	}
}

// TestCheck_ShortClientPassword: aldap check names a technical login with
// a short password, without the password; a long one, a hash and a file
// that cannot be read are left alone.
func TestCheck_ShortClientPassword(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Profiles: map[string]*config.Profile{}}
	add := func(name, pw string) *config.Profile {
		p := &config.Profile{}
		p.ClientBind.DN = "cn=" + name + ",ou=apps,dc=aldap"
		p.ClientBind.PasswordFile = filepath.Join(dir, name)
		if pw != "" {
			if err := os.WriteFile(p.ClientBind.PasswordFile, []byte(pw), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfg.Profiles[name] = p
		return p
	}
	add("long", strings.Repeat("x7Q", 7))
	add("missing", "")
	add("short", "Tulip-88")
	add("nobody", "Tulip-88").ClientBind.DN = ""
	got := shortClientPasswords(cfg, secret.Default)
	if len(got) != 1 || got[0].Path != "profile.short.client_bind.password" || !strings.Contains(got[0].Msg, "8 characters") || strings.Contains(got[0].Msg, "Tulip") {
		t.Errorf("%+v", got)
	}
}
