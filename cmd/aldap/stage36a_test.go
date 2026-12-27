//go:build integration

package main

// Stage 36a: the separator of the password and the 2FA code for own
// passwords (SPEC §35.3) and the sign-in history in the copy of data
// (SPEC §27.3, §38.5).

import (
	"context"
	"encoding/json"
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// oldPassword gives an account a password the rules no longer take, as an
// earlier version kept it.
func (r *running) oldPassword(t *testing.T, name, password string) {
	t.Helper()
	r.setOwnPassword(t, name, aliceOwn)
	v, a := r.d.state.vault, r.ownAccount(t, name)
	hash, err := v.pw.ConsoleHash(context.Background(), a, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := v.st.Get(store.BucketPasswords, a.Key)
	if err != nil {
		t.Fatal(err)
	}
	rec := map[string]any{}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec["hash"] = hash
	if raw, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if err := v.st.Put(store.BucketPasswords, a.Key, raw); err != nil {
		t.Fatal(err)
	}
}

// TestStage36a_Separator is TESTING.md 302 on a running core: both ways
// to write the password and the code sign in; an older password that ends
// with the separator signs in once and must then be changed, which the
// user page says.
func TestStage36a_Separator(t *testing.T) {
	clk := privacyClock(t)
	r, ctl := startLocal(t, neighborCodes, "second_factor = \"totp\"\n")
	ctx := context.Background()
	const bobOld = "Bob-Old-Passw0rd-9@"
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.oldPassword(t, "bob.brown", bobOld)
	pw := r.d.state.vault.pw
	step := totp.Step(clk.now())
	secrets := map[string][]byte{}
	for _, name := range []string{"alice.adams", "bob.brown"} {
		secret, err := totp.NewSecret()
		if err != nil {
			t.Fatal(err)
		}
		if err := pw.EnrollTOTP(r.ownAccount(t, name), secret, totp.Code(secret, step-1), name, vault.OriginSelf); err != nil {
			t.Fatal(err)
		}
		secrets[name] = secret
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn+totp.Code(secrets["alice.adams"], step)); err != nil {
		t.Fatalf("without the separator: %v", err)
	}
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn+"@"+totp.Code(secrets["alice.adams"], step+1)); err != nil {
		t.Fatalf("with the separator: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", bobOld+totp.Code(secrets["bob.brown"], step)); err != nil {
		t.Fatalf("a password that ends with the separator: %v", err)
	}
	if err := r.userBind(t, "bob.brown@test.aldap", bobOld+"@"+totp.Code(secrets["bob.brown"], step+1)); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("the password that must be changed: %v", err)
	}
	var found bool
	waitFor(t, func() bool {
		for _, e := range eventsOf(r) {
			if e.Event == events.PasswordMustChange {
				if e.Account != "bob.brown" || e.Data["cause"] != vault.RequiredSeparator {
					t.Fatalf("event: %+v", e)
				}
				found = true
			}
		}
		return found
	})
	res, err := ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: bobOld})
	if err != nil || !res.Required || res.Cause != webapi.CauseSeparator || res.Expired {
		t.Fatalf("sign-in to the user page: %+v %v", res, err)
	}
	if strings.Contains(r.logs.String(), bobOld) {
		t.Error("the output holds the password")
	}
}

// reCopySection cuts the section «Your sign-ins» out of a copy of data.
var reCopySection = regexp.MustCompile(`(?s)<h2>Your sign-ins</h2>(.*?)<h2>`)

// TestStage36a_CopySignins is TESTING.md 401: the copy of data lists the
// sign-ins of this person only, no older than the term; without a history
// it says so.
func TestStage36a_CopySignins(t *testing.T) {
	s := startStage35cWith(t, nil, replicaApp, "\n[web.admin]\nconsole_edit = [\"privacy\"]\n")
	r, ctl := s.r, s.ctl
	for _, who := range []string{"alice.adams", "alice.adams", "bob.brown"} {
		if err := r.userBind(t, who+"@test.aldap", who+"-pass"); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.userBind(t, "alice.adams@test.aldap", "not-the-password"); err == nil {
		t.Fatal("a wrong password let alice in")
	}
	alice := boundAs(t, r, "alice")
	waitFor(t, func() bool { return len(historyOf(t, ctl, signin.Query{})) == 3 })
	v := r.d.state.vault
	// A record past the term that the nightly pass has not removed yet.
	old := events.Record{Event: events.BindOK, Account: alice, Profile: "app", ClientIP: "192.0.2.77", Time: time.Now().UTC().AddDate(0, 0, -366)}
	v.history.h.Note(old)
	waitFor(t, func() bool { return len(historyOf(t, ctl, signin.Query{})) == 4 })

	ca, err := r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	form := func() string {
		t.Helper()
		ctx := privacy.WithActor(context.Background(), privacy.Actor{By: "a.admin", Role: "admin"})
		req, err := v.priv.CreateRequest(privacy.NewRequest{Key: ca.acct.Key(), Account: "alice.adams", Type: privacy.ReqCopy, Source: privacy.SourcePage, Lang: privacy.LangEN})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ctl.FormCopy(ctx, req.ID, privacy.LangEN, "a.admin"); err != nil {
			t.Fatal(err)
		}
		file, err := v.priv.TakeCopy(ca.acct.Key(), req.ID)
		if err != nil {
			t.Fatal(err)
		}
		m := reCopySection.FindStringSubmatch(html.UnescapeString(string(file)))
		if m == nil {
			t.Fatalf("no section of the sign-ins:\n%s", file)
		}
		return m[1]
	}
	got := form()
	rows := strings.Split(got, "<tr>")
	if len(rows) != 4 { // what stands before the head, the head and two entries
		t.Errorf("rows: %d\n%s", len(rows), got)
	}
	for _, want := range []string{"kept for 1 year", "Signed in</td><td>2 times", "Failed sign-in</td><td>Wrong password", "127.0.0.1"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, not := range []string{"bob.brown", "192.0.2.77"} {
		if strings.Contains(got, not) {
			t.Errorf("%q in\n%s", not, got)
		}
	}
	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"signin_history_days": 0}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if got := form(); !strings.Contains(got, "The sign-in history is not kept.") || strings.Contains(got, "<table") {
		t.Errorf("without a history:\n%s", got)
	}
}

// TestCopyEvents is TESTING.md 611 on a real core: the copy of data holds the
// events about the person, equal ones of a day as one line, and neither the
// events of another person nor the administrator and the address of an
// event.
func TestCopyEvents(t *testing.T) {
	s := startStage35cWith(t, nil, replicaApp, "")
	r := s.r
	keys := map[string]string{}
	for _, name := range []string{"alice.adams", "bob.brown"} {
		ca, err := r.d.findCopyAccount(name)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = ca.acct.Key()
	}
	v := r.d.state.vault
	at := time.Now().UTC().AddDate(0, 0, -3).Truncate(24 * time.Hour)
	note := func(kind, who string, hour int, data map[string]any) {
		v.history.h.Note(events.Record{Event: kind, Account: who, Key: keys[who], Profile: "app", ClientIP: "192.0.2.61", Time: at.Add(time.Duration(hour) * time.Hour), Data: data})
	}
	note(events.PasswordChanged, "alice.adams", 12, map[string]any{"by": "carol.clark"})
	note(events.PasswordChanged, "alice.adams", 13, map[string]any{"by": "carol.clark"})
	note(events.TOTPReset, "alice.adams", 12, map[string]any{"by": "carol.clark"})
	note(events.TOTPReset, "bob.brown", 12, map[string]any{"by": "carol.clark"})
	d, err := r.d.copyData(t.Context(), v, &privacy.Request{Key: keys["alice.adams"], Account: "alice.adams"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range d.Events {
		got[e.Kind] += e.Count
	}
	if len(d.Events) != 2 || got[events.PasswordChanged] != 2 || got[events.TOTPReset] != 1 {
		t.Errorf("events of the copy: %+v", d.Events)
	}
	raw, err := json.Marshal(d.Events)
	if err != nil {
		t.Fatal(err)
	}
	for _, not := range []string{"carol", "192.0.2.61", "bob"} {
		if strings.Contains(string(raw), not) {
			t.Errorf("%q in the events of the copy: %s", not, raw)
		}
	}
}

// TestCopySignins_Joined: equal records of one day are one entry with the
// first and the last time; another day, address or reason is another one.
func TestCopySignins_Joined(t *testing.T) {
	s := startStage35cWith(t, nil, replicaApp, "")
	r := s.r
	ca, err := r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	v := r.d.state.vault
	day := time.Now().Local().AddDate(0, 0, -3)
	at := func(d, h, m int) time.Time {
		return time.Date(day.Year(), day.Month(), day.Day()+d, h, m, 0, 0, time.Local)
	}
	note := func(when time.Time, kind, addr, reason string, data map[string]any) {
		v.history.h.Note(events.Record{Event: kind, Account: "alice.adams", Key: ca.acct.Key(), Profile: "app", ClientIP: addr, Reason: reason, Time: when.UTC(), Data: data})
	}
	lock := func(h int) map[string]any {
		return map[string]any{"scope": "app", "until": at(1, h, 15).UTC().Format(time.RFC3339Nano)}
	}
	note(at(0, 9, 0), events.BindOK, "192.0.2.1", "", nil)
	note(at(0, 11, 30), events.BindOK, "192.0.2.1", "", nil)
	note(at(0, 11, 40), events.BindOK, "192.0.2.1", "", nil)
	note(at(0, 12, 0), events.BindOK, "192.0.2.2", "", nil)
	note(at(1, 9, 0), events.BindOK, "192.0.2.1", "", nil)
	note(at(1, 10, 0), events.BindFail, "192.0.2.1", "invalid_password", nil)
	note(at(1, 10, 1), events.BindFail, "192.0.2.1", "invalid_password", nil)
	note(at(1, 10, 2), events.BindFail, "192.0.2.1", "totp_invalid", nil)
	note(at(1, 11, 0), events.Lock, "", "", lock(11))
	note(at(1, 12, 0), events.Lock, "", "", lock(12))
	req := privacy.Request{Key: ca.acct.Key(), Account: "alice.adams"}
	d, err := r.d.copyData(context.Background(), v, &req)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(d.SignIns))
	for _, e := range d.SignIns {
		if e.App == "" || (e.Until != nil) != (e.Result == signin.ResultLock) || (e.Scope != "") != (e.Result == signin.ResultLock) {
			t.Errorf("entry %+v", e)
		}
		b, _ := json.Marshal([]any{e.First.Local().Format("02 15:04"), e.Last.Local().Format("15:04"), e.Count, e.Address, e.Result, e.Reason})
		got = append(got, string(b))
	}
	slices.Sort(got)
	d0, d1 := at(0, 0, 0).Format("02"), at(1, 0, 0).Format("02")
	want := []string{
		`["` + d0 + ` 09:00","11:40",3,"192.0.2.1","ok",""]`, `["` + d0 + ` 12:00","12:00",1,"192.0.2.2","ok",""]`,
		`["` + d1 + ` 09:00","09:00",1,"192.0.2.1","ok",""]`, `["` + d1 + ` 10:00","10:01",2,"192.0.2.1","fail","invalid_password"]`,
		`["` + d1 + ` 10:02","10:02",1,"192.0.2.1","fail","totp_invalid"]`,
		`["` + d1 + ` 11:00","11:00",1,"","lock",""]`, `["` + d1 + ` 12:00","12:00",1,"","lock",""]`,
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("entries:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if d.SigninDays != 365 || d.SigninsCut {
		t.Errorf("days %d, cut %v", d.SigninDays, d.SigninsCut)
	}
}
