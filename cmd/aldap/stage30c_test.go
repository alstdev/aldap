package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

// entriesOf returns the log of actions with personal data of an account
// as the console reads it, every page.
func entriesOf(t *testing.T, r *running, account string) []privacy.LogEntry {
	t.Helper()
	ctx := privacy.WithActor(context.Background(), privacy.Actor{By: "test", Role: "api"})
	l, err := r.controller().UserLog(ctx, account, 0, 1000)
	if err != nil {
		t.Fatalf("log of %s: %v", account, err)
	}
	return l.Entries
}

// countEntries counts the entries of an action by an actor ("" for any).
func countEntries(entries []privacy.LogEntry, action, by string) int {
	n := 0
	for _, e := range entries {
		if e.Action == action && (by == "" || e.By == by) {
			n++
		}
	}
	return n
}

// TestStage30c_Standalone is TESTING 135, 138, 140–142, 163–167 and 234
// on a real core: the card of a user writes a view to the log, once in
// ten minutes; the creation and a change come from the history of the
// own directory; the person sends a request on the user page, the
// administrator refuses it with an answer, the person reads the answer
// and the banner goes away; a written request is registered, and a
// change made while it is open is attributed to it; the reminders come
// once each.
func TestStage30c_Standalone(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startOwnPanelWith(t, fmt.Sprintf(`
[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"

[[web.client]]
name = "page"
role = "portal"
token_file = %q
`, tokenFile))
	// A letter of today registered after noon counts from noon
	// (privacy.CreateRequest) and would take in the change made before
	// it: the test runs in the morning of its clock, whatever the time of
	// the run.
	now := p.clk.now()
	morning := time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, now.Location())
	if !morning.After(now) {
		morning = morning.AddDate(0, 0, 1)
	}
	p.clk.add(morning.Sub(now))
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
		"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	tree := p.must("directory", p.do(http.MethodGet, "/directory", nil), http.StatusOK)
	unit := unitOf(t, tree.body, "people")
	created := p.must("user", p.post("/directory/user/new", url.Values{"unit": {unit}, "uid": {"o.koval"},
		"sn": {"Koval"}, "mobiles": {"+1 555 0101"}, "state": {"enabled"}}), http.StatusSeeOther)
	// fields fills the form of a change with a new mobile phone.
	fields := func(form url.Values, mobile string) url.Values {
		for k, v := range map[string]string{"unit": unit, "uid": "o.koval", "sn": "Koval", "mobiles": mobile, "state": "enabled"} {
			form.Set(k, v)
		}
		return form
	}
	cardURL, err := url.Parse(created.location)
	if err != nil {
		t.Fatal(err)
	}
	id := cardURL.Query().Get("id")
	cardPath := "/directory/user?id=" + url.QueryEscape(id)
	p.r.setOwnPassword(t, "o.koval", kovalOwn)

	// The card shows the log; the card, the sign-in history and the log are
	// read apart, each an entry of its own, and a second view within ten
	// minutes is not written again (SPEC §27.6).
	card := p.must("card", p.do(http.MethodGet, cardPath, nil), http.StatusOK)
	for _, want := range []string{`id="log-h"`, "Log of actions with personal data", "View of the card"} {
		if !strings.Contains(card.body, want) {
			t.Fatalf("the card lacks %q:\n%s", want, card.body)
		}
	}
	p.must("card", p.do(http.MethodGet, cardPath+"&log=1", nil), http.StatusOK)
	entries := entriesOf(t, p.r, "o.koval")
	views := map[string]int{}
	for _, e := range entries {
		if e.Action == privacy.ActView && e.By == tRescueUser {
			views[strings.Join(e.What, ",")]++
		}
	}
	if len(views) != 3 || views[""] != 1 || views[whatSigninHistory] != 1 || views[privacy.ViewLog] != 1 {
		t.Errorf("views of the administrator: %v, want one of the card, the sign-in history and the log", views)
	}
	if n := countEntries(entries, privacy.ActCollect, tRescueUser); n != 1 {
		t.Errorf("the creation is not in the log: %+v", entries)
	}
	for _, e := range entries {
		if e.By == tRescueUser && e.Role != "admin" {
			t.Errorf("the role of the administrator: %+v", e)
		}
	}

	// A change of a field is in the log with the field.
	edit := p.must("edit", p.do(http.MethodGet, "/directory/user/edit?id="+url.QueryEscape(id), nil), http.StatusOK)
	p.must("save", p.post("/directory/user/edit", fields(formOf(t, edit.body, "/directory/user/edit"), "+1 555 0102")), http.StatusSeeOther)
	entries = entriesOf(t, p.r, "o.koval")
	if n := countEntries(entries, privacy.ActChange, tRescueUser); n != 1 {
		t.Fatalf("changes: %d\n%+v", n, entries)
	}

	// The person: the requests, the changes, a new request.
	u := openUserPage(t, p.r, p.core, tPageToken)
	if in := u.submit(u.get("/sign-in"), url.Values{"username": {"o.koval"}, "password": {kovalOwn}}); in.status != http.StatusSeeOther {
		t.Fatalf("sign-in: %d\n%s", in.status, in.body)
	}
	account := u.get("/")
	for _, want := range []string{"Data requests", "Changes of your data", "Some of your data was changed", `href="/requests/new"`} {
		if !strings.Contains(account.body, want) {
			t.Fatalf("the account page lacks %q:\n%s", want, account.body)
		}
	}
	form := u.get("/requests/new")
	if form.status != http.StatusOK {
		t.Fatalf("the form: %d", form.status)
	}
	if empty := u.submitTo(form, "/requests/new", url.Values{"type": {"erase"}}); empty.status != http.StatusUnprocessableEntity {
		t.Errorf("a request without a comment: %d", empty.status)
	}
	sent := u.submitTo(u.get("/requests/new"), "/requests/new", url.Values{"type": {"erase"}, "comment": {"Please delete my mobile phone."}})
	if sent.status != http.StatusSeeOther || !strings.HasPrefix(sent.location, "/request?id=") {
		t.Fatalf("send: %d %q\n%s", sent.status, sent.location, sent.body)
	}
	reqURL, err := url.Parse(sent.location)
	if err != nil {
		t.Fatal(err)
	}
	reqID := reqURL.Query().Get("id")
	if page := u.get(sent.location); !strings.Contains(page.body, "The request was sent") || !strings.Contains(page.body, "Please delete my mobile phone.") {
		t.Errorf("the request page:\n%s", page.body)
	}
	if again := u.submitTo(u.get("/requests/new"), "/requests/new", url.Values{"type": {"erase"}, "comment": {"Again."}}); again.status != http.StatusConflict {
		t.Errorf("a second open request of the type: %d", again.status)
	}

	// The administrator sees it, cannot close it without an answer, and
	// refuses it with one.
	list := p.must("requests", p.do(http.MethodGet, "/privacy/requests", nil), http.StatusOK)
	if !strings.Contains(list.body, "o.koval") || !strings.Contains(list.body, "Delete data or restrict processing") {
		t.Fatalf("the list of requests:\n%s", list.body)
	}
	p.must("request", p.do(http.MethodGet, "/privacy/requests/request?id="+url.QueryEscape(reqID), nil), http.StatusOK)
	p.must("no answer", p.post("/privacy/requests/close", url.Values{"id": {reqID}, "outcome": {"refused"}}), http.StatusUnprocessableEntity)
	answer := "Your colleagues need the mobile phone during on-call duty."
	p.must("close", p.post("/privacy/requests/close", url.Values{"id": {reqID}, "outcome": {"refused"}, "answer": {answer}}), http.StatusSeeOther)
	if twice := p.post("/privacy/requests/close", url.Values{"id": {reqID}, "outcome": {"done"}, "answer": {"x"}}); twice.status != http.StatusSeeOther ||
		!strings.Contains(twice.location, "notice=changed") {
		t.Errorf("a second closing: %d %q", twice.status, twice.location)
	}

	// The person reads the answer; the banner goes away.
	account = u.get("/")
	if !strings.Contains(account.body, "There is an answer to your request") {
		t.Fatalf("no banner:\n%s", account.body)
	}
	read := u.get("/request?id=" + url.QueryEscape(reqID))
	for _, want := range []string{answer, "privacy@example.org", "Refused"} {
		if !strings.Contains(read.body, want) {
			t.Errorf("the answer lacks %q:\n%s", want, read.body)
		}
	}
	if account = u.get("/"); strings.Contains(account.body, "There is an answer to your request") {
		t.Error("the banner stays after the answer was read")
	}
	if other := u.get("/request?id=no-such-request"); other.status != http.StatusNotFound {
		t.Errorf("an unknown request: %d", other.status)
	}

	// A written request to correct data, a minute later; a change made
	// while it is open answers it, the earlier one does not.
	p.clk.add(time.Minute)
	today := p.clk.now().In(time.Local).Format("2006-01-02")
	p.must("letter", p.post("/privacy/requests/new", url.Values{"account": {"o.koval"}, "type": {"rectify"}, "note": {"Letter No. 15"},
		"received": {today}, "comment": {"The mobile phone is wrong."}}), http.StatusSeeOther)
	edit = p.must("edit", p.do(http.MethodGet, "/directory/user/edit?id="+url.QueryEscape(id), nil), http.StatusOK)
	p.must("save", p.post("/directory/user/edit", fields(formOf(t, edit.body, "/directory/user/edit"), "+1 555 0103")), http.StatusSeeOther)
	entries = entriesOf(t, p.r, "o.koval")
	attributed := 0
	for _, e := range entries {
		if e.Action == privacy.ActChange && e.Purpose == privacy.PurposeRequest && e.Request != nil && e.Request.Type == "rectify" {
			attributed++
		}
		if e.By == "o.koval" {
			t.Errorf("an action of the person in the log: %+v", e)
		}
	}
	if attributed != 1 {
		t.Errorf("changes answering the written request: %d\n%+v", attributed, entries)
	}
	card = p.must("card", p.do(http.MethodGet, cardPath, nil), http.StatusOK)
	if !strings.Contains(card.body, "Request «Correct data» of") {
		t.Errorf("the card does not name the request:\n%s", card.body)
	}

	// The reminders: two working days before the term to consider, once.
	p.r.d.state.bus.Flush()
	before := strings.Count(p.r.logs.String(), `"event":"data_request_reminder"`)
	p.clk.add(12 * 24 * time.Hour)
	for range 2 {
		if err := p.r.d.state.vault.priv.RemindRequests(); err != nil {
			t.Fatal(err)
		}
	}
	p.r.d.state.bus.Flush()
	logs := p.r.logs.String()
	if n := strings.Count(logs, `"event":"data_request_reminder"`) - before; n != 1 {
		t.Errorf("reminders: %d, want 1", n)
	}
	for _, want := range []string{`"event":"data_request_created"`, `"event":"data_request_closed"`, `"action":"request_register"`,
		`"action":"request_close"`, `"source":"letter"`, `"source":"page"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events in the output")
	}
	for _, s := range []string{tRescuePass, kovalOwn, totp.EncodeSecret(p.secret), "Please delete my mobile phone", answer, "Letter No. 15"} {
		if strings.Contains(logs, s) || strings.Contains(p.logs.String(), s) {
			t.Errorf("the logs hold %q", s)
		}
	}
}

// TestStage30c_Vault is TESTING 141 and 142 in vault: the accounts of a
// copy are collected once, a block, its removal and a reset of 2FA are
// written with the actor and the role, and the requests have their
// routes.
func TestStage30c_Vault(t *testing.T) {
	p := startPanel(t, "vault", "")
	sess := p.rescue(t)
	// The copy becomes current before its collection is logged: wait for
	// the record. Reading the log is an entry of its own.
	entries := entriesOf(t, p.r, "kate.king")
	collected := func() int {
		return slices.IndexFunc(entries, func(e privacy.LogEntry) bool { return e.Action == privacy.ActCollect })
	}
	eventually(t, "log of the collection of the copy for kate.king", func() bool {
		entries = entriesOf(t, p.r, "kate.king")
		return collected() >= 0
	})
	if n := countEntries(entries, privacy.ActCollect, ""); n != 1 || !slices.Equal(entries[collected()].What, []string{privacy.CollectCopy}) {
		t.Fatalf("the collection from the copy: %+v", entries)
	}
	status, raw := p.do(t, http.MethodPost, "users/kate.king/block", sess, webapi.BlockRequest{Reason: "test"}, nil)
	want(t, "block", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodDelete, "users/kate.king/block", sess, nil, nil)
	want(t, "unblock", status, raw, http.StatusNoContent, "")
	status, raw = p.do(t, http.MethodDelete, "users/kate.king/totp", sess, nil, nil)
	if status/100 != 2 && status != http.StatusNotFound {
		t.Fatalf("2FA reset: %d %s", status, raw)
	}
	var log api.PrivacyLog
	status, raw = p.do(t, http.MethodGet, "users/kate.king/log?page=1", sess, nil, &log)
	want(t, "log", status, raw, http.StatusOK, "")
	entries = entriesOf(t, p.r, "kate.king")
	if countEntries(entries, privacy.ActRestrict, sess.Account) != 1 || countEntries(entries, privacy.ActChange, sess.Account) != 1 {
		t.Errorf("block and unblock: %+v", entries)
	}
	if log.Total != len(entries) {
		t.Errorf("the page of the admin panel counts %d, the core %d", log.Total, len(entries))
	}
	// The copy synchronizes again: no second collection.
	p.r.syncCopy(t)
	if n := countEntries(entriesOf(t, p.r, "kate.king"), privacy.ActCollect, ""); n != 1 {
		t.Errorf("collections after a second synchronization: %d", n)
	}
	var reqs api.DataRequests
	status, raw = p.do(t, http.MethodGet, "privacy/requests", sess, nil, &reqs)
	want(t, "requests", status, raw, http.StatusOK, "")
	raw2, _ := json.Marshal(reqs)
	if strings.Contains(string(raw2), "kate.king") {
		t.Errorf("requests before any: %s", raw2)
	}
}

// TestStage30c_ProxyStore: proxy with a store writes the views of a card
// and nothing else; the requests have no routes (SPEC §27, prohibition 8).
func TestStage30c_ProxyStore(t *testing.T) {
	p := startPanel(t, "proxy", "")
	sess := p.rescue(t)
	var users webapi.UserPage
	status, raw := p.do(t, http.MethodGet, "users", sess, nil, &users)
	want(t, "users", status, raw, http.StatusOK, "")
	if len(users.Users) == 0 {
		t.Fatalf("proxy: no accounts in the copy: %s", raw)
	}
	account := users.Users[0].Account
	for range 2 {
		status, raw = p.do(t, http.MethodGet, "users/"+account, sess, nil, nil)
		want(t, "card", status, raw, http.StatusOK, "")
	}
	var log api.PrivacyLog
	status, raw = p.do(t, http.MethodGet, "users/"+account+"/log?page=1", sess, nil, &log)
	want(t, "log", status, raw, http.StatusOK, "")
	// One entry of the card, opened twice, and one of this reading.
	if len(log.Entries) != 2 {
		t.Fatalf("proxy: the log %+v", log.Entries)
	}
	parts := map[string]bool{}
	for _, e := range log.Entries {
		if e.Action != privacy.ActView || e.By != sess.Account || e.Role != "admin" {
			t.Errorf("proxy: the entry %+v", e)
		}
		parts[e.What[len(e.What)-1]] = true
	}
	if !parts[whatSigninHistory] || !parts[privacy.ViewLog] {
		t.Errorf("proxy: the log %+v", log.Entries)
	}
	for _, path := range []string{"privacy/requests", "privacy/requests/x"} {
		if status, raw := p.do(t, http.MethodGet, path, sess, nil, nil); status != http.StatusNotFound {
			t.Errorf("proxy: GET %s: %d %s", path, status, raw)
		}
	}
}
