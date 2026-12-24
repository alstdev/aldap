//go:build integration

package main

// Integration tests of the own sessions of the user page (SPEC.md §42.14):
// the password that opened the session and a code confirm the end of
// another one, and the User-Agent of a browser is kept nowhere.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// wholeAgent is a header a browser sends; the web container never does.
const wholeAgent = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

// endOthers ends the other sessions of l and reports the binds it cost.
func (p *pageRun) endOthers(t *testing.T, l webapi.PortalLogin, password, code string) (status int, body string, binds int64) {
	t.Helper()
	before := p.r.dc.Calls().UserBinds()
	status, body = p.page(t, http.MethodPost, "sessions/end", l,
		webapi.PortalSessionsEnd{SessionsEnd: webapi.SessionsEnd{Others: true}, Current: password, Code: code}, nil)
	return status, body, p.r.dc.Calls().UserBinds() - before
}

// TestStage38b_OwnSessions is TESTING.md 466 and 467 on the daemon.
func TestStage38b_OwnSessions(t *testing.T) {
	t.Run("password of the directory", func(t *testing.T) {
		p := startCodePage(t, "proxy", "")
		secret := p.connect(t, "bob.brown", bobPass)
		open := func() webapi.PortalLogin {
			p.b.clk.add(totp.Period)
			status, body, l, _ := p.codeLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0))
			want(t, "sign-in", status, body, http.StatusOK, "")
			return l
		}
		desk, phone := open(), open()
		list := p.account(t, desk).Sessions
		if len(list) != 2 || !list[0].Current || list[0].Address != tBrowserAddr || list[1].ID == "" {
			t.Fatalf("sessions: %+v", list)
		}
		p.b.clk.add(totp.Period)
		good := p.stepCode(secret, 0)
		for _, c := range []struct {
			what, password, code string
			binds                int64
		}{
			{"wrong code", bobPass, p.badCode(secret), 0}, // it never reaches the directory
			{"wrong password", "not-the-password", good, 1},
		} {
			status, body, binds := p.endOthers(t, desk, c.password, c.code)
			want(t, c.what, status, body, http.StatusForbidden, "invalid_credentials")
			if binds != c.binds || !p.alive(t, phone) {
				t.Errorf("%s: %d binds, want %d, or the session ended", c.what, binds, c.binds)
			}
		}
		status, body, binds := p.endOthers(t, desk, bobPass, good)
		want(t, "end", status, body, http.StatusNoContent, "")
		if binds != 1 || p.alive(t, phone) || !p.alive(t, desk) {
			t.Errorf("end: %d binds; phone %v, desk %v", binds, p.alive(t, phone), p.alive(t, desk))
		}
		// The form again: nothing to end, so the directory is not asked.
		status, body, binds = p.endOthers(t, desk, bobPass, good)
		want(t, "end again", status, body, http.StatusNoContent, "")
		if binds != 0 {
			t.Errorf("end again: %d binds", binds)
		}
		rec := p.wantEvent(t, events.WebSessionEnded, "bob.brown", func(e events.Record) bool { return e.Reason == webapi.EndByUser })
		if rec.Level != events.LevelLow || rec.Data["count"] != float64(1) {
			t.Errorf("event: %+v", rec)
		}
	})

	t.Run("own password", func(t *testing.T) {
		p := startPage(t, "")
		p.r.setOwnPassword(t, "kate.king", kateOwn)
		desk := p.pageSignIn(t, "kate.king", kateOwn)
		var phone webapi.PortalLogin
		status, answer := p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, addr: "198.51.100.77", agent: wholeAgent,
			body: webapi.PortalLoginRequest{Username: "kate.king", Password: kateOwn}})
		want(t, "sign-in with a whole header", status, string(answer), http.StatusOK, "")
		if err := json.Unmarshal(answer, &phone); err != nil {
			t.Fatal(err)
		}
		list := p.account(t, desk).Sessions
		if len(list) != 2 || list[1].Address != "198.51.100.77" || list[1].Browser != "other" || list[1].System != "other" {
			t.Fatalf("sessions: %+v", list)
		}
		one := webapi.PortalSessionsEnd{SessionsEnd: webapi.SessionsEnd{Session: list[1].ID}, Current: "not-the-password"}
		status, raw := p.page(t, http.MethodPost, "sessions/end", desk, one, nil)
		want(t, "wrong password", status, raw, http.StatusForbidden, "invalid_credentials")
		if !p.alive(t, phone) {
			t.Fatal("a wrong password ended the session")
		}
		p.wantEvent(t, events.WebLoginFail, "kate.king", nil)
		one.Current = kateOwn
		status, raw = p.page(t, http.MethodPost, "sessions/end", desk, one, nil)
		want(t, "end", status, raw, http.StatusNoContent, "")
		if p.alive(t, phone) || !p.alive(t, desk) {
			t.Error("the sessions after the end of one")
		}
		p.wantEvent(t, events.WebSessionEnded, "kate.king", nil)
		for where, text := range map[string]string{"log": p.r.logs.String(), "store": storeDump(t, p.r.d.state.vault.st)} {
			for _, s := range []string{"Gecko", "Mozilla/5.0", list[1].ID} {
				if strings.Contains(text, s) {
					t.Errorf("the %s holds %q", where, s)
				}
			}
		}
	})
}
