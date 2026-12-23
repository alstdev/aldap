package portal

import (
	"context"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestPreview serves the user page with the sample data of the mockups,
// for looking at the pages in a browser and for the checklist of
// docs/web.md:
//
//	ALDAP_WEB_PREVIEW=127.0.0.1:8444 go test ./internal/web/portal -run TestPreview -timeout 0
//
// The pages are served over HTTPS with a certificate made for the run,
// on a loopback address only; the browser has to accept it. Sign in as
// j.smith with the password of fake_test.go; the code of a password link
// is there too. ALDAP_WEB_PREVIEW_STATE=transition shows the transition
// period: the sign-in leads to the «New password» page;
// ALDAP_WEB_PREVIEW_STATE=standalone shows the own entry of the mockups
// (SSH keys and details) behind the 2FA code of fake_test.go;
// ALDAP_WEB_PREVIEW_STATE=directory shows the sign-in with the work
// password and a code on one screen, and =window, without a code, leads
// to the connection of the app; =approvals shows two requests to confirm a
// sign-in, behind the 2FA code; =ahead shows two applications whose
// sign-in the person opens; =systems shows the systems that show the
// requests, and a request answered in one of them; =install offers to
// install the page.
func TestPreview(t *testing.T) {
	addr := os.Getenv("ALDAP_WEB_PREVIEW")
	if addr == "" {
		t.Skip("set ALDAP_WEB_PREVIEW=127.0.0.1:PORT to serve the preview")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		t.Fatalf("ALDAP_WEB_PREVIEW must be a loopback address with a port, got %q", addr)
	}
	fc := newFakeCore()
	// The browser signs with a key of its own, which the preview does not
	// check: only a form without a signature is refused.
	fc.browserSigns = func(p core.ActionProof) error {
		if p.Signature == "" {
			return coreError(http.StatusForbidden, "action_unsigned")
		}
		return nil
	}
	switch os.Getenv("ALDAP_WEB_PREVIEW_STATE") {
	case "transition":
		fc.info.Transition, fc.step = true, core.StepSetPassword
	case "standalone":
		ownEntryOf(fc)
	case "directory":
		fc.info.DirectoryCode, fc.info.OwnPasswords = true, false
		fc.account.DirectoryPassword, fc.account.TOTP = true, true
	case "approvals":
		withRequests(&env{core: fc}, requestOne, requestTwo)
	case "ahead":
		withWindows(&env{core: fc})
	case "systems":
		withSystems(&env{core: fc})
	case "install":
		fc.info.Install = true
	case "window":
		fc.info.DirectoryCode, fc.info.OwnPasswords, fc.info.SelfEnroll = true, false, true
		fc.account.DirectoryPassword = true
	}
	h, err := New(Options{Core: fc, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.TLS.Cert, cfg.TLS.Key = webtest.Certificate(t, host)
	cfg.Listen, cfg.AllowedHosts, cfg.BaseURL = addr, []string{addr}, "https://"+addr
	srv, err := web.NewServer(web.Options{Config: cfg, App: h, Fail: h.Fail})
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
