//go:build integration

package main

// Integration tests of the trusted browsers in the mode «learn» (SPEC.md
// §39.2, §39.10, TESTING.md 360-363).

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/browsers"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/privacy"
	"aldap/internal/webapi"
)

// browserEvents lists the events about browsers of an account as
// «event reason place».
func (p *pageRun) browserEvents(account string) []string {
	list := p.events("", func(e events.Record) bool {
		return e.Account == account && (e.Event == events.BrowserLearned || e.Event == events.BrowserRemoved)
	})
	out := make([]string, 0, len(list))
	for _, e := range list {
		place, _ := e.Data["place"].(string)
		out = append(out, strings.TrimSpace(e.Event+" "+e.Reason)+" "+place)
	}
	return out
}

// browsersOf reads the browsers of an account by the place.
func (p *pageRun) browsersOf(t *testing.T, account string) map[string][]browsers.Browser {
	t.Helper()
	m, err := p.r.d.state.vault.browsers.List(p.r.ownAccount(t, account).Key)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// readNotice acknowledges the notice in a session that stops at it.
func (p *pageRun) readNotice(t *testing.T, l webapi.PortalLogin, version int) webapi.PortalSession {
	t.Helper()
	if l.Step != webapi.StepNotice {
		t.Fatalf("the sign-in does not stop at the notice: %+v", l.PortalSession)
	}
	var s webapi.PortalSession
	status, body := p.page(t, http.MethodPost, "notice", l, webapi.NoticeAckRequest{Version: version}, &s)
	want(t, "read the notice", status, body, http.StatusOK, "")
	return s
}

// nextPass runs the pass of deletion now.
func (p *pageRun) nextPass(ctx context.Context) {
	v := p.r.d.state.vault
	v.passMu.Lock()
	v.passAt = time.Time{}
	v.passMu.Unlock()
	v.plannedTick(ctx)
}

// TestStage37b_Learn is TESTING.md 360 to 363 on one server: nothing is
// recorded before the person has read the notice; then the sign-in with
// the password and the code records the browser with its days, over the
// limit nothing is recorded, a browser without sign-ins goes with an
// event, the copy of data names the browsers and the anonymisation removes
// them. The key never reaches the events and the log.
func TestStage37b_Learn(t *testing.T) {
	const terms = "[trusted_browsers]\nmax_per_account = 2\nidle = \"720h\"\n" + dataTerms
	p := startCodePage(t, "proxy", terms)
	ctx := context.Background()
	// The clock starts in the past: the copy of the directory, read now,
	// is current after the term of a browser too.
	p.b.clk.add(-60 * day)
	secret := p.connect(t, "bob.brown", bobPass)
	signIn := func(k browserKey) webapi.PortalLogin {
		t.Helper()
		p.later()
		status, body, l := p.keyLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0), k.text)
		want(t, "sign-in", status, body, http.StatusOK, "")
		return l
	}
	portal := func() []browsers.Browser { t.Helper(); return p.browsersOf(t, "bob.brown")[browsers.PlacePortal] }

	// Before the notice is published nothing is recorded.
	if l := signIn(consoleKey); l.Trusted != nil || len(portal()) != 0 {
		t.Fatalf("before the notice: %+v", l.PortalSession)
	}
	sess := p.rescue(t)
	var st api.PrivacyNotice
	status, raw := p.do(t, http.MethodGet, "privacy/notice", sess, nil, &st)
	want(t, "notice", status, raw, http.StatusOK, "")
	p.publishNotice(t, sess, 1)
	l := signIn(consoleKey)
	if s := p.readNotice(t, l, 1); s.Trusted != nil || len(portal()) != 0 {
		t.Fatalf("the sign-in the notice was read in: %+v", s)
	}

	// Informed: the browser and the day.
	l = signIn(consoleKey)
	if l.Trusted == nil || l.Trusted.Key != consoleKey.id || !l.Trusted.Until.Equal(p.b.clk.now().Add(30*day)) {
		t.Fatalf("the sign-in after the notice: %+v", l.PortalSession)
	}
	first := p.b.clk.now()
	p.b.clk.add(2 * day)
	signIn(consoleKey)
	got := portal()
	if len(got) != 1 || !got[0].Added.Equal(first) || len(got[0].Days) != 2 || !got[0].Used.Equal(p.b.clk.now()) {
		t.Fatalf("after two sign-ins: %+v", got)
	}

	// Over the limit the person signs in as before.
	second, third := makeBrowserKey(), makeBrowserKey()
	signIn(second)
	if l := signIn(third); l.Trusted != nil || l.Step != "" || len(portal()) != 2 {
		t.Fatalf("over the limit: %+v, %d browsers", l.PortalSession, len(portal()))
	}

	// The copy of data.
	ctl := p.ctl
	req, err := p.r.d.state.vault.priv.CreateRequest(privacy.NewRequest{Key: p.r.ownAccount(t, "bob.brown").Key, Account: "bob.brown", Type: privacy.ReqCopy, Source: privacy.SourcePage, Lang: privacy.LangEN})
	if err != nil {
		t.Fatal(err)
	}
	actor := privacy.WithActor(ctx, privacy.Actor{By: "a.admin", Role: "admin"})
	if _, err := ctl.FormCopy(actor, req.ID, privacy.LangEN, "a.admin"); err != nil {
		t.Fatal(err)
	}
	file, err := p.r.d.state.vault.priv.TakeCopy(p.r.ownAccount(t, "bob.brown").Key, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Your browsers", "is forgotten after 30 days"} {
		if !strings.Contains(string(file), s) {
			t.Errorf("the copy lacks %q", s)
		}
	}

	// A browser without sign-ins for 30 days goes; the other one stays.
	p.b.clk.add(29 * day)
	signIn(second)
	p.b.clk.add(2 * day)
	p.r.syncCopy(t)
	p.nextPass(ctx)
	if got := portal(); len(got) != 1 || got[0].ID != second.id {
		t.Fatalf("after the term: %+v", got)
	}
	wantEvents := []string{"browser_learned portal", "browser_learned portal", "browser_removed idle portal"}
	eventually(t, "events of the browsers", func() bool { return slices.Equal(p.browserEvents("bob.brown"), wantEvents) })
	if l := signIn(third); l.Trusted == nil {
		t.Error("no room for a browser after another one was forgotten")
	}

	// The anonymisation removes the browsers.
	v := p.r.d.state.vault
	key := p.r.ownAccount(t, "bob.brown").Key
	if err := (eraser{v: v}).Anonymise(ctx, privacy.Planned{ID: key, Account: "bob.brown"}); err != nil {
		t.Fatal(err)
	}
	if m, err := v.browsers.List(key); err != nil || len(m[browsers.PlacePortal]) != 0 {
		t.Errorf("browsers of an anonymised account: %+v, %v", m, err)
	}
	schematest.Check(t, p.events("", nil)...)
	out, err := json.Marshal(p.events("", nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []browserKey{consoleKey, second, third} {
		for _, s := range []string{k.id, k.text} {
			if strings.Contains(p.r.logs.String(), s) || strings.Contains(string(out), s) {
				t.Error("the key of a browser in the output")
			}
		}
	}
}

// TestStage37b_Vault: in vault, as in proxy, nothing is recorded before
// the person has read the notice (TESTING.md 362).
func TestStage37b_Vault(t *testing.T) {
	p := startDirectoryPage(t, "", dataTerms)
	secret := p.connect(t, "bob.brown", bobPass)
	signIn := func() webapi.PortalLogin {
		t.Helper()
		p.later()
		status, body, l := p.keyLogin(t, "bob.brown", bobPass, p.stepCode(secret, 0), consoleKey.text)
		want(t, "sign-in", status, body, http.StatusOK, "")
		return l
	}
	if l := signIn(); l.Trusted != nil {
		t.Error("recorded before the notice is published")
	}
	p.publishNotice(t, p.rescue(t), 1)
	p.readNotice(t, signIn(), 1)
	if m := p.browsersOf(t, "bob.brown"); len(m[browsers.PlacePortal]) != 0 {
		t.Errorf("recorded before the notice was read: %+v", m)
	}
	if l := signIn(); l.Trusted == nil || len(p.browsersOf(t, "bob.brown")[browsers.PlacePortal]) != 1 {
		t.Errorf("not recorded after the notice was read: %+v", l.PortalSession)
	}
}

// TestStage37b_Console: the console records the browser of an
// administrator of the directory, never of the emergency administrator;
// both modes and the term follow the configuration in force, and the
// notice does not go out of date when the mode changes (TESTING.md 362).
func TestStage37b_Console(t *testing.T) {
	p := startCodePage(t, "proxy", dataTerms)
	p.serveReloads(t)
	sess := p.rescue(t)
	if sess.Trusted != nil {
		t.Error("the browser of the emergency administrator is recorded")
	}
	p.publishNotice(t, sess, 1)
	p.connect2FA(t, "alice.adams")
	info := func() (console, portal int) {
		t.Helper()
		var a webapi.AdminInfo
		status, raw := p.do(t, http.MethodGet, "info", webapi.Login{}, nil, &a)
		want(t, "info of the admin panel", status, raw, http.StatusOK, "")
		var u webapi.PortalInfo
		status, raw = p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &u)
		want(t, "info of the user page", status, raw, http.StatusOK, "")
		return a.BrowserDays, u.BrowserDays
	}
	if console, portal := info(); console != 90 || portal != 90 {
		t.Errorf("days: %d in the admin panel, %d on the user page", console, portal)
	}
	status, l := p.signIn(t, "alice.adams", "alice.adams-pass")
	if status != http.StatusOK || l.Trusted == nil || l.Trusted.Key != consoleKey.id {
		t.Fatalf("sign-in of an administrator: %d, %+v", status, l.Trusted)
	}
	if got := p.browsersOf(t, "alice.adams")[browsers.PlaceConsole]; len(got) != 1 {
		t.Fatalf("browsers of the administrator: %+v", got)
	}
	ev := p.wantEvent(t, events.BrowserLearned, "alice.adams", nil)
	schematest.Check(t, ev)

	stale := func() bool {
		t.Helper()
		var st api.PrivacyNotice
		status, raw := p.do(t, http.MethodGet, "privacy/notice", p.rescue(t), nil, &st)
		want(t, "notice", status, raw, http.StatusOK, "")
		return st.Stale
	}
	p.reloadFile(t, func(s string) string { return s + "\n[trusted_browsers]\nportal = \"off\"\nconsole = \"off\"\n" })
	if console, portal := info(); console != 0 || portal != 0 {
		t.Errorf("days in the mode off: %d in the admin panel, %d on the user page", console, portal)
	}
	if stale() {
		t.Error("the mode marks the notice out of date")
	}
	if status, l := p.signIn(t, "alice.adams", "alice.adams-pass"); status != http.StatusOK || l.Trusted != nil {
		t.Errorf("sign-in in the mode off: %d, %+v", status, l.Trusted)
	}
	p.reloadFile(t, func(s string) string {
		return strings.Replace(s, "portal = \"off\"\nconsole = \"off\"\n", "idle = \"4320h\"\n", 1)
	})
	if console, _ := info(); console != 180 {
		t.Errorf("days after another term: %d", console)
	}
	if !stale() {
		t.Error("another term does not mark the notice out of date")
	}
}
