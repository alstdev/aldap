//go:build integration

package main

// Stage 36c: the link for connecting 2FA to an account that signs in with
// the password of the directory (SPEC §35.4): who gets one, its steps on
// the user page, the reset, and nothing of the password kept.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

const (
	bobUPN  = "bob.brown@test.aldap"
	bobPass = "bob.brown-pass"
)

// startAppLinks starts a daemon whose profile "app" checks a code before
// the password of the directory; only the members of Directors have a
// role in the console.
func startAppLinks(t *testing.T, mode string) *pageRun {
	t.Helper()
	return &pageRun{panelRun: startPanelProfile(t, mode, pageGroups, pageClient(t)+"base_url = \"https://portal.example.org\"\n", codeApp)}
}

// appLink creates the link of an account and returns its code.
func (p *pageRun) appLink(t *testing.T, account string) string {
	t.Helper()
	l, err := p.ctl.UserTOTPLink(context.Background(), account, "helpdesk")
	if err != nil {
		t.Fatalf("link for %s: %v", account, err)
	}
	if l.Purpose != vault.PurposeTOTP || l.URL != "https://portal.example.org/connect-app#"+l.Code {
		t.Fatalf("link: %+v", l)
	}
	return l.Code
}

// linkCheck, linkStart and linkConfirm are the steps of the link; linkStart
// also reports how many binds of people the directory saw.
func (p *pageRun) linkCheck(t *testing.T, name, link string) (int, string) {
	t.Helper()
	return p.page(t, http.MethodPost, "totp-link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: name, Link: link}, nil)
}

func (p *pageRun) linkStart(t *testing.T, name, link, password string) (status int, body string, secret []byte, binds int64) {
	t.Helper()
	before := p.r.dc.Calls().UserBinds()
	var en webapi.Enrolment
	status, body = p.page(t, http.MethodPost, "totp-link/start", webapi.PortalLogin{},
		webapi.TOTPLinkStartRequest{Username: name, Link: link, Password: password}, &en)
	if en.Secret != "" {
		var err error
		if secret, err = totp.DecodeSecret(en.Secret); err != nil {
			t.Fatal(err)
		}
	}
	return status, body, secret, p.r.dc.Calls().UserBinds() - before
}

func (p *pageRun) linkConfirm(t *testing.T, name, link, code string) (int, string) {
	t.Helper()
	return p.page(t, http.MethodPost, "totp-link/confirm", webapi.PortalLogin{}, webapi.TOTPLinkConfirmRequest{Username: name, Link: link, Code: code}, nil)
}

// later passes the time a refused form of the page counts for, so the
// next refusals of a test do not add up to a lock of the page.
func (p *pageRun) later() { p.b.clk.add(11 * time.Minute) }

// connect takes the whole link of an account.
func (p *pageRun) connect(t *testing.T, name, password string) []byte {
	t.Helper()
	link := p.appLink(t, name)
	status, body, secret, _ := p.linkStart(t, name, link, password)
	want(t, "start of "+name, status, body, http.StatusOK, "")
	status, body = p.linkConfirm(t, name, link, p.stepCode(secret, -1))
	want(t, "confirm of "+name, status, body, http.StatusNoContent, "")
	return secret
}

// TestStage36c_Link is TESTING.md 304: the name, the code of the link and
// the password of the directory connect 2FA, once.
func TestStage36c_Link(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startAppLinks(t, mode)
			link := p.appLink(t, "bob.brown")

			// Every wrong pair answers the same, and the directory sees no
			// password of it.
			_, wrong := p.linkCheck(t, "bob.brown", "AAAA-BBBB-CCCC")
			for _, s := range []struct{ what, name, link string }{
				{"unknown name", "nobody", link},
				{"link of another account", "dan.davis", link},
				{"account with a role", "alice.adams", link},
			} {
				status, body, _, binds := p.linkStart(t, s.name, s.link, bobPass)
				want(t, s.what, status, body, http.StatusForbidden, "invalid_link")
				if body != wrong || binds != 0 {
					t.Errorf("%s: %q, want %q; %d binds", s.what, body, wrong, binds)
				}
			}

			p.later()

			status, body := p.linkCheck(t, bobUPN, link)
			want(t, "check", status, body, http.StatusOK, "")
			status, body = p.linkConfirm(t, "bob.brown", link, "123456")
			want(t, "confirm before the password", status, body, http.StatusConflict, "link_step")
			status, body, _, binds := p.linkStart(t, "bob.brown", link, "not-the-password")
			want(t, "wrong password", status, body, http.StatusForbidden, "invalid_credentials")
			if binds != 1 {
				t.Errorf("wrong password: %d binds, want 1", binds)
			}
			status, body = p.linkConfirm(t, "bob.brown", link, "123456")
			want(t, "confirm after a wrong password", status, body, http.StatusConflict, "link_step")
			status, body, secret, binds := p.linkStart(t, "bob.brown", link, bobPass)
			want(t, "right password", status, body, http.StatusOK, "")
			if binds != 1 || len(secret) == 0 {
				t.Errorf("right password: %d binds, secret of %d bytes", binds, len(secret))
			}
			status, body = p.linkConfirm(t, "bob.brown", link, p.badCode(secret))
			want(t, "wrong code", status, body, http.StatusForbidden, "invalid_code")
			if n, err := p.sent(t, bobUPN, bobPass+"@"+p.stepCode(secret, 0)); ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
				t.Errorf("a bind before the first code: %v, %d binds", err, n)
			}
			status, body = p.linkConfirm(t, "bob.brown", link, p.stepCode(secret, -1))
			want(t, "right code", status, body, http.StatusNoContent, "")

			// The link is used up, the code opens the application.
			status, body = p.linkCheck(t, "bob.brown", link)
			want(t, "used link", status, body, http.StatusForbidden, "invalid_link")
			if n, err := p.sent(t, bobUPN, bobPass+"@"+p.stepCode(secret, 0)); err != nil || n != 1 {
				t.Errorf("a bind with the code: %v, %d binds", err, n)
			}
			enrolled := func(e events.Record) bool {
				return e.Data["origin"] == vault.OriginUserLink && e.Data["by"] == "helpdesk"
			}
			waitFor(t, func() bool { return len(p.events(events.TOTPEnrolled, enrolled)) == 1 })
			for _, kind := range []string{events.PasswordLinkCreated, events.PasswordLinkUsed} {
				if n := len(p.events(kind, func(e events.Record) bool { return e.Data["purpose"] == vault.PurposeTOTP })); n != 1 {
					t.Errorf("%s: %d events, want 1", kind, n)
				}
			}
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// TestStage36c_Purpose: a link works only for its purpose, and a new one
// replaces only a link of the same purpose (TESTING.md 304).
func TestStage36c_Purpose(t *testing.T) {
	p := startAppLinks(t, "vault")
	link := p.appLink(t, "bob.brown")
	pw, err := p.r.d.state.vault.pw.CreateLink(p.r.ownAccount(t, "bob.brown"), vault.PurposePassword, "helpdesk")
	if err != nil {
		t.Fatal(err)
	}
	status, body := p.linkCheck(t, "bob.brown", pw.Code)
	want(t, "a password link connects no 2FA", status, body, http.StatusForbidden, "invalid_link")
	status, body = p.page(t, http.MethodPost, "link/check", webapi.PortalLogin{}, webapi.LinkCheckRequest{Username: "bob.brown", Link: link}, nil)
	want(t, "a link for 2FA sets no password", status, body, http.StatusForbidden, "invalid_link")
	status, body = p.call2(t, "link/check", webapi.LinkRequest{Username: "bob.brown", Link: link})
	want(t, "a link for 2FA opens no admin panel", status, body, http.StatusForbidden, "invalid_link")
	p.later()
	status, body = p.linkCheck(t, "bob.brown", link)
	want(t, "the link after the others", status, body, http.StatusOK, "")
	next := p.appLink(t, "bob.brown")
	status, body = p.linkCheck(t, "bob.brown", link)
	want(t, "the replaced link", status, body, http.StatusForbidden, "invalid_link")
	status, body = p.linkCheck(t, "bob.brown", next)
	want(t, "the new link", status, body, http.StatusOK, "")
	if err := p.ctl.UserTOTPLinkRevoke(context.Background(), "bob.brown", "helpdesk"); err != nil {
		t.Fatal(err)
	}
	if err := p.ctl.UserTOTPLinkRevoke(context.Background(), "bob.brown", "helpdesk"); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("second revoke: %v", err)
	}
	if u, err := p.ctl.User(context.Background(), "bob.brown"); err != nil || u.TOTPLink != nil || u.Link == nil {
		t.Errorf("the account after the revoke: %+v, %v", u, err)
	}
}

// call2 calls the console without a session.
func (p *pageRun) call2(t *testing.T, path string, body any) (int, string) {
	t.Helper()
	status, raw := p.call(t, http.MethodPost, "/v1/web/admin/"+path, webCall{body: body})
	return status, string(raw)
}

// TestStage36c_Lock: refused passwords of the page count towards the lock
// of the directory together with the binds, and a locked account answers
// like a wrong password without a bind (SPEC §38.1).
func TestStage36c_Lock(t *testing.T) {
	p := startAppLinks(t, "proxy")
	link := ""
	for i := range p.r.d.cfg.Ratelimit.AccountDirectory.MaxFailures {
		// The page counts its refused forms apart, and the link expires.
		p.later()
		link = p.appLink(t, "bob.brown")
		status, body, _, binds := p.linkStart(t, "bob.brown", link, "not-the-password")
		want(t, "wrong password", status, body, http.StatusForbidden, "invalid_credentials")
		if binds != 1 {
			t.Fatalf("attempt %d: %d binds", i, binds)
		}
	}
	p.later()
	status, body, secret, binds := p.linkStart(t, "bob.brown", link, bobPass)
	want(t, "locked", status, body, http.StatusForbidden, "invalid_credentials")
	if binds != 0 || secret != nil {
		t.Errorf("locked: %d binds, secret %v", binds, secret != nil)
	}
	if n, err := p.r.dc.Calls().UserBinds(), p.r.plainBind(t, bobUPN, bobPass); err == nil || p.r.dc.Calls().UserBinds() != n {
		t.Errorf("a bind to another application of the locked account: %v", err)
	}
}

// TestStage36c_DirectoryDown: a directory that does not answer is said so,
// counts nothing, and the link stays valid.
func TestStage36c_DirectoryDown(t *testing.T) {
	p := startAppLinks(t, "proxy")
	link := p.appLink(t, "bob.brown")
	p.r.dc.Kill()
	status, body, _, _ := p.linkStart(t, "bob.brown", link, bobPass)
	want(t, "directory down", status, body, http.StatusServiceUnavailable, "directory_unavailable")
	if err := p.r.dc.Restart(); err != nil {
		t.Fatal(err)
	}
	waitUpTo(t, directoryBack, func() bool {
		status, _, secret, _ := p.linkStart(t, "bob.brown", link, bobPass)
		return status == http.StatusOK && secret != nil
	})
}

// TestStage36c_WhoGetsALink: the refusals of the link by the state of the
// account, and no link where nobody connects 2FA that way.
func TestStage36c_WhoGetsALink(t *testing.T) {
	ctx := context.Background()
	p := startAppLinks(t, "proxy")
	secret := p.connect(t, "bob.brown", bobPass)
	for _, s := range []struct {
		name string
		want error
	}{
		{"nobody", api.ErrNotFound},
		{"alice.adams", api.ErrForbidden}, // a role in the console
		{"bob.brown", api.ErrExists},      // connected already
	} {
		if _, err := p.ctl.UserTOTPLink(ctx, s.name, "helpdesk"); !errors.Is(err, s.want) {
			t.Errorf("%s: %v, want %v", s.name, err, s.want)
		}
	}
	card, err := p.ctl.UserCard(ctx, "bob.brown")
	if err != nil || !card.TOTPByLink || !card.TOTP || card.OwnPassword {
		t.Errorf("card: %+v, %v", card, err)
	}
	if card, err = p.ctl.UserCard(ctx, "alice.adams"); err != nil || card.TOTPByLink {
		t.Errorf("card of an account with a role: %v, %v", card.TOTPByLink, err)
	}

	// Reset (TESTING.md 306): the codes stop at once and only a new link
	// connects the app again.
	em := p.rescue(t)
	status, body := p.do(t, http.MethodDelete, "users/bob.brown/totp", em, nil, nil)
	want(t, "reset", status, body, http.StatusNoContent, "")
	n, err := p.sent(t, bobUPN, bobPass+"@"+p.stepCode(secret, 1))
	if ldapCode(err) != ldap.LDAPResultInvalidCredentials || n != 0 {
		t.Errorf("a code after the reset: %v, %d binds", err, n)
	}
	p.r.wantEvent(t, events.BindFail, string(upstream.ReasonTOTPNotEnrolled))
	waitFor(t, func() bool {
		return len(p.events(events.TOTPReset, func(e events.Record) bool { return e.Data["origin"] == vault.OriginUserLink })) == 1
	})
	var l api.UserLink
	status, body = p.do(t, http.MethodPost, "users/bob.brown/totp-link", em, nil, &l)
	want(t, "a link in the admin panel", status, body, http.StatusOK, "")
	p.wantAction(t, "totp_link_create bob.brown "+tRescueUser+" admin")
	status, body = p.linkCheck(t, "bob.brown", l.Code)
	want(t, "the link of the admin panel", status, body, http.StatusOK, "")
	status, body = p.do(t, http.MethodDelete, "users/bob.brown/totp-link", em, nil, nil)
	want(t, "revoke in the admin panel", status, body, http.StatusNoContent, "")
	p.connect(t, "bob.brown", bobPass)
}

// TestStage36c_NoCodes: without a profile that checks a code before the
// password of the directory the proxy mode has neither the links nor the
// calls about accounts, as before.
func TestStage36c_NoCodes(t *testing.T) {
	p := startPanelProfile(t, "proxy", pageGroups, "", replicaApp)
	ctx := context.Background()
	if _, err := p.ctl.UserTOTPLink(ctx, "bob.brown", "helpdesk"); !errors.Is(err, api.ErrNotVault) {
		t.Errorf("link: %v", err)
	}
	if _, err := p.ctl.Users(ctx); !errors.Is(err, api.ErrNotVault) {
		t.Errorf("users: %v", err)
	}
	if err := p.ctl.UserTOTPReset(ctx, "bob.brown", "helpdesk"); !errors.Is(err, api.ErrNotVault) {
		t.Errorf("reset: %v", err)
	}
	if card, err := p.ctl.UserCard(ctx, "bob.brown"); err != nil && !errors.Is(err, api.ErrNotFound) || card.TOTPByLink {
		t.Errorf("card: %v, %v", card.TOTPByLink, err)
	}
}

// ownProfile is a profile with own passwords next to "app".
func ownProfile(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`[profile.own]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
upstream = "ad"
auth = "local"
virtual_base = "ou=own,dc=aldap"
bases = ["OU=Office,DC=test,DC=aldap"]
rdn_attr = "sAMAccountName"
cache.mode = "replica"
[profile.own.user_bind]
[profile.own.attrs]
allow = ["sAMAccountName", "mail", "objectClass"]
`, freePort(t))
}

// TestStage36c_OwnPassword: in vault an account of the profile that also
// has an own password for another application connects 2FA on the user
// page after signing in, so it gets no link and an old one stops.
func TestStage36c_OwnPassword(t *testing.T) {
	p := &pageRun{panelRun: startPanelProfile(t, "vault", pageGroups, pageClient(t)+"base_url = \"https://portal.example.org\"\n"+ownProfile(t), codeApp)}
	waitFor(t, func() bool { return copySynced(p.ctl, "own") })
	link := p.appLink(t, "bob.brown")
	p.r.setOwnPassword(t, "bob.brown", kateOwn)
	status, body, _, binds := p.linkStart(t, "bob.brown", link, bobPass)
	want(t, "the old link", status, body, http.StatusForbidden, "invalid_link")
	if binds != 0 {
		t.Errorf("%d binds", binds)
	}
	if _, err := p.ctl.UserTOTPLink(context.Background(), "bob.brown", "helpdesk"); !errors.Is(err, api.ErrBadRequest) {
		t.Errorf("a new link: %v", err)
	}
	p.pageSignIn(t, "bob.brown", kateOwn)
}

// TestDirectoryPasswordNeverStored_Link is TESTING.md 303 for the link:
// neither the files of the store nor the output hold the password of the
// directory, the code of the link or the secret.
func TestDirectoryPasswordNeverStored_Link(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			p := startAppLinks(t, mode)
			link := p.appLink(t, "bob.brown")
			for _, pw := range []string{"not-the-password", bobPass} {
				_, _, _, _ = p.linkStart(t, "bob.brown", link, pw)
			}
			_, _, secret, _ := p.linkStart(t, "bob.brown", link, bobPass)
			status, body := p.linkConfirm(t, "bob.brown", link, p.stepCode(secret, 0))
			want(t, "confirm", status, body, http.StatusNoContent, "")
			dir := p.r.d.state.vault.st.Dir()
			p.stopWeb()
			p.r.d.stop()
			p.r.d.state.close()
			never := []string{bobPass, "not-the-password", link, strings.ReplaceAll(link, "-", ""), string(secret), totp.EncodeSecret(secret)}
			files := 0
			if err := filepath.WalkDir(dir, func(path string, f fs.DirEntry, err error) error {
				if err != nil || f.IsDir() {
					return err
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				files++
				for _, m := range never {
					if bytes.Contains(raw, []byte(m)) {
						t.Errorf("%s holds %q", f.Name(), m)
					}
				}
				return nil
			}); err != nil || files == 0 {
				t.Fatalf("files of the store: %d, %v", files, err)
			}
			for _, m := range never {
				if strings.Contains(p.r.logs.String(), m) {
					t.Errorf("the output holds %q", m)
				}
			}
		})
	}
}
