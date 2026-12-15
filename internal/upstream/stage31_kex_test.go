package upstream

import (
	"testing"

	"aldap/internal/config"
)

// TestNoCurvePreferences_Upstream covers TESTING.md 191 for the built
// client configuration of every server: Go's default key exchange list.
func TestNoCurvePreferences_Upstream(t *testing.T) {
	cfg := config.DefaultUpstream()
	cfg.Servers = []string{"ldaps://dc1.example.org", "ldap://dc2.example.org"}
	cfg.TLSServerName = "dc.example.org"
	tc, err := buildTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := &dialer{cfg: cfg, tls: tc}
	for _, raw := range cfg.Servers {
		su, err := ParseServerURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if c := d.tlsConfigFor(su); c.CurvePreferences != nil {
			t.Errorf("%s: CurvePreferences = %v", raw, c.CurvePreferences)
		}
	}
}
