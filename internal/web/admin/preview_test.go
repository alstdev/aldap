package admin

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestPreview serves the panel with the sample data of the mockups, for
// looking at the pages in a browser and for the checklist of
// docs/web.md:
//
//	ALDAP_WEB_PREVIEW=127.0.0.1:8443 go test ./internal/web/admin -run TestPreview -timeout 0
//
// The pages are served over HTTPS with a certificate made for the run,
// on a loopback address only; the browser has to accept it. Sign in as
// j.smith with the password and the 2FA code of fake_test.go.
// ALDAP_WEB_PREVIEW_MODE sets the mode (vault, proxy or standalone).
func TestPreview(t *testing.T) {
	addr := os.Getenv("ALDAP_WEB_PREVIEW")
	if addr == "" {
		t.Skip("set ALDAP_WEB_PREVIEW=127.0.0.1:PORT to serve the preview")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("ALDAP_WEB_PREVIEW must be a loopback address with a port, got %q", addr)
	}
	fc, now := newFakeCore(), testNow
	switch m := os.Getenv("ALDAP_WEB_PREVIEW_MODE"); m {
	case core.ModeProxy:
		fc.mode = m
		fc.overview.WithPassword = nil
	case core.ModeStandalone:
		fc.standalone()
		fc.confirmed(252 * time.Second)
		fc.dir.changes = sampleCardChanges()
		now = dirNow
	}
	for i, base := range []string{"dc=chat,dc=example,dc=org", "dc=wiki,dc=example,dc=org", "dc=crm,dc=example,dc=org"} {
		fc.apps[i].Transport, fc.apps[i].Upstream, fc.apps[i].VirtualBase, fc.apps[i].Cache = "ldaps", "ad", base, "replica"
	}
	fc.overview.Replicas[0].Held = true
	fc.held["chat"] = core.HeldSnapshot{Profile: "chat", ID: "example", Before: 1248, After: 936, Lost: 312, Percent: 25,
		Changes: []core.HeldChange{{Account: "s.lee", DN: "CN=s.lee,OU=Office,DC=example,DC=org", Change: "disabled"},
			{Account: "i.shevchenko", DN: "CN=i.shevchenko,OU=Office,DC=example,DC=org", Change: "removed"}}}
	// Every account of the list has a card, and the first sensitive
	// action asks for a 2FA code.
	for _, u := range fc.users.Users {
		if _, ok := fc.cards[u.DN]; !ok {
			fc.cards[u.DN] = core.UserCard{User: u}
		}
	}
	if b := fc.cards[dnBlocked]; len(fc.blocks) > 0 {
		b.Block = &fc.blocks[0]
		fc.cards[dnBlocked] = b
	}
	fc.stale = true
	fc.realKeys(60)
	h, err := New(Options{Core: fc, Now: func() time.Time { return now }, Version: testVersion})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.TLS.Cert, cfg.TLS.Key = webtest.Certificate(t, host)
	cfg.Listen, cfg.AllowedHosts, cfg.BaseURL = addr, []string{addr}, "https://"+addr
	srv, err := web.NewServer(web.Options{Config: cfg, App: h, Fail: h.Fail, CSP: web.ConsoleContentSecurityPolicy})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := srv.Listen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("preview on https://%s", addr)
	if err := srv.Serve(context.Background(), ln); err != nil {
		t.Fatal(err)
	}
}
