//go:build integration

package main

// Stage 35f: the sign-in history in the console and its export (SPEC
// §38.5).

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// exportsBy counts the entries of an export of the sign-in history.
func exportsBy(entries []privacy.LogEntry, by string) int {
	n := 0
	for _, e := range entries {
		if e.Action == privacy.ActExport && e.By == by && slices.Contains(e.What, whatSigninHistory) {
			n++
		}
	}
	return n
}

// TestStage35f_CardAndExport: the card of a person shows the sign-ins of
// the history and its view names them in the log of actions with
// personal data; an export is an entry of every person in it; with the
// term 0 the card says that only memory answers.
func TestStage35f_CardAndExport(t *testing.T) {
	s := startStage35cWith(t, nil, replicaApp, "\n[web.admin]\nconsole_edit = [\"privacy\"]\n")
	r, ctl := s.r, s.ctl
	for _, who := range []string{"alice.adams", "bob.brown"} {
		if err := r.userBind(t, who+"@test.aldap", who+"-pass"); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.userBind(t, "alice.adams@test.aldap", "not-the-password"); err == nil {
		t.Fatal("a wrong password was taken")
	}
	alice := boundAs(t, r, "alice")
	waitFor(t, func() bool { return len(historyOf(t, ctl, signin.Query{})) == 3 })
	ctx := privacy.WithActor(context.Background(), privacy.Actor{By: "j.smith", Role: "admin"})

	card, err := ctl.UserCard(ctx, "alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	if card.SignInsFrom != api.EventsFromHistory || len(card.SignIns) != 2 || card.SignIns[0].Event != "bind_ok" || card.SignIns[1].Event != "bind_fail" {
		t.Fatalf("card: %s %q", card.SignInsFrom, signinLines(card.SignIns))
	}
	viewed := false
	for _, e := range entriesOf(t, r, "alice.adams") {
		viewed = viewed || e.Action == privacy.ActView && e.By == "j.smith" && slices.Contains(e.What, whatSigninHistory)
	}
	if !viewed {
		t.Error("the view of the card does not name the sign-ins")
	}

	// A selection without a person is no entry; an export is one of every
	// person in it.
	list, err := ctl.SignIns(ctx, signin.Query{Limit: webapi.DefaultEventLimit}, false)
	if err != nil || list.Source != api.EventsFromHistory || len(list.Records) != 3 {
		t.Fatalf("selection: %v %+v", err, list)
	}
	if n := exportsBy(entriesOf(t, r, "bob.brown"), "j.smith"); n != 0 {
		t.Fatalf("exports of bob before an export: %d", n)
	}
	if list, err = ctl.SignIns(ctx, signin.Query{Limit: webapi.SigninExportLimit}, true); err != nil || len(list.Records) != 3 {
		t.Fatalf("export: %v %+v", err, list)
	}
	if a, b := exportsBy(entriesOf(t, r, "alice.adams"), "j.smith"), exportsBy(entriesOf(t, r, "bob.brown"), "j.smith"); a != 1 || b != 1 {
		t.Errorf("exports: alice %d, bob %d", a, b)
	}
	if list, err = ctl.SignIns(ctx, signin.Query{Accounts: []string{"bob.brown"}, Limit: webapi.SigninExportLimit}, true); err != nil || len(list.Records) != 1 {
		t.Fatalf("export of bob: %v %+v", err, list)
	}
	if a, b := exportsBy(entriesOf(t, r, "alice.adams"), "j.smith"), exportsBy(entriesOf(t, r, "bob.brown"), "j.smith"); a != 1 || b != 2 {
		t.Errorf("exports after bob: alice %d, bob %d", a, b)
	}

	// Without a kept history the card and the selection read memory.
	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"signin_history_days": 0}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	card, err = ctl.UserCard(ctx, "alice.adams")
	if err != nil || card.SignInsFrom != api.EventsFromBuffer || len(card.SignIns) != 2 || card.SignIns[0].Account != alice {
		t.Fatalf("card from memory: %v %s %q", err, card.SignInsFrom, signinLines(card.SignIns))
	}
	if list, err = ctl.SignIns(ctx, signin.Query{Result: signin.ResultFail, Limit: 10}, false); err != nil || list.Source != api.EventsFromBuffer || len(list.Records) != 1 {
		t.Fatalf("selection from memory: %v %+v", err, list)
	}
}

// TestStage35f_ConsolePages: the console lists the sign-ins kept in the
// store, a row leads to the sign-ins of its address, and the role admin
// downloads them as CSV with a 2FA code for every file.
func TestStage35f_ConsolePages(t *testing.T) {
	p := startOwnPanel(t)
	p.do(http.MethodGet, "/sign-in?account=emergency", nil)
	form := func(password string) url.Values {
		return url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
			"username": {tRescueUser}, "password": {password}, "otp": {p.code()}}
	}
	p.do(http.MethodPost, "/sign-in", form(tRescuePass+"x"))
	p.must("sign-in", p.do(http.MethodPost, "/sign-in", form(tRescuePass)), http.StatusSeeOther)
	v := p.r.d.state.vault
	waitFor(t, func() bool {
		if err := v.history.h.Flush(); err != nil {
			return false
		}
		keys, err := v.st.Keys(store.BucketSigninHistory)
		return err == nil && len(keys) >= 2
	})

	page := p.must("sign-ins", p.do(http.MethodGet, "/events?show=sign-ins&account="+tRescueUser, nil), http.StatusOK)
	if !strings.Contains(page.body, "Sign-in to the web interface") || !strings.Contains(page.body, "Failed sign-in to the web interface") {
		t.Errorf("no sign-ins of the console:\n%s", page.body)
	}
	if strings.Contains(page.body, "The sign-in history is not kept") {
		t.Error("the page says that the history is not kept")
	}
	link := "/events?address=" + tBrowserAddr + "&amp;show=sign-ins"
	if !strings.Contains(page.body, link) {
		t.Fatalf("no link to the sign-ins of the address %s", link)
	}
	byAddress := p.must("address", p.do(http.MethodGet, strings.ReplaceAll(link, "&amp;", "&"), nil), http.StatusOK)
	if strings.Count(byAddress.body, `<tr><td><time`) < 2 {
		t.Errorf("the sign-ins of the address:\n%s", byAddress.body)
	}

	refused := p.post("/events/export", url.Values{"account": {tRescueUser}, "code": {"000000"}})
	if refused.status != http.StatusForbidden || !strings.Contains(refused.body, "The 2FA code is not correct") {
		t.Errorf("a wrong code: %d", refused.status)
	}
	file := p.must("export", p.post("/events/export", url.Values{"account": {tRescueUser}, "code": {p.code()}}), http.StatusOK)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(file.body, "\ufeff"))).ReadAll()
	if err != nil || len(rows) < 3 || rows[0][0] != "Time" {
		t.Fatalf("csv: %v\n%s", err, file.body)
	}
	kinds := map[string]bool{}
	for _, row := range rows[1:] {
		if row[3] != tRescueUser || row[4] != tBrowserAddr {
			t.Errorf("row %q", row)
		}
		kinds[row[1]] = true
	}
	if !kinds["web_login_ok"] || !kinds["web_login_fail"] {
		t.Errorf("kinds %v", kinds)
	}
	p.r.d.state.bus.Flush()
	eventually(t, "admin_action signin_export", func() bool {
		return strings.Contains(p.r.logs.String(), `"action":"signin_export"`)
	})
}
