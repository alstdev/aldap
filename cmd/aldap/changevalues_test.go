package main

// This file: the log of values (SPEC §42.3, TESTING.md 448-450) on a real
// core.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/identity"
	"aldap/internal/migrate"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// newValues are the records of the log since the last call, the oldest
// first (valueRecords).
type newValues struct {
	ctl  *controller
	seen int
}

func (n *newValues) take(t *testing.T) []string {
	t.Helper()
	all := valueRecords(t, n.ctl)
	out := slices.Clone(all[:len(all)-n.seen])
	slices.Reverse(out)
	n.seen = len(all)
	return out
}

func (n *newValues) want(t *testing.T, what string, lines ...string) {
	t.Helper()
	if got := n.take(t); !slices.Equal(got, lines) {
		t.Errorf("%s:\n got %s\nwant %s", what, strings.Join(got, "\n     "), strings.Join(lines, "\n     "))
	}
}

// everyGroup lets the console change every group of settings.
const everyGroup = "console_edit = [\"policy\", \"link\", \"generator\", \"portal\", \"privacy\"]\n"

// TestStage38b_ValueLog: every way to change a setting of the console
// leaves the value before and after with who, when and from where; a
// secret has no value; the events name the keys only; the log is of level
// 3 and only of the role admin; the file of the store shows no value.
func TestStage38b_ValueLog(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	l := startLevels(t, "vault", everyGroup+fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr), "console = \"edit\"\n")
	log := &newValues{ctl: l.ctl}
	from := " console " + tRescueUser + " 198.51.100.7"
	file := " file " + tRescueUser + " 198.51.100.7"

	// The groups of the settings: a value given, changed and returned.
	put := func(what string, req webapi.SettingsRequest) {
		t.Helper()
		status, raw := l.do(t, http.MethodPut, "settings", l.em, req, nil)
		want(t, what, status, raw, http.StatusOK, "")
	}
	minLen, ttl, name, hint, own := 14, int64(3600), "VALUE-org-7Q", "Like VALUE-hint-7Q", "custom"
	req := webapi.SettingsRequest{Policy: &vault.PolicyOverride{MinLength: &minLen}, LinkTTLS: &ttl,
		Page: &vault.PageOverride{OrgName: &name, UsernameHint: &own, UsernameHintUK: &hint, UsernameHintEN: &hint}, Privacy: &privacy.TermsOverride{Days: map[string]int{"grace_days": 45}}}
	put("settings", req)
	log.want(t, "values given",
		`vault.policy.min_length: 15 -> 14`+from,
		`vault.link.ttl: "30m0s" -> "1h0m0s"`+from,
		`web.portal.org_name: "" -> "VALUE-org-7Q"`+from,
		`web.portal.username_hint: "" -> "custom"`+from,
		`web.portal.username_hint_text.uk: "" -> "Like VALUE-hint-7Q"`+from,
		`web.portal.username_hint_text.en: "" -> "Like VALUE-hint-7Q"`+from,
		`privacy.grace_days: 30 -> 45`+from)
	put("the same settings", req)
	log.want(t, "no change")
	put("the settings of the file", webapi.SettingsRequest{Page: req.Page, Privacy: req.Privacy, LinkTTLS: &ttl})
	log.want(t, "values returned",
		`vault.policy.min_length: 14 -> 15`+file)

	// A draft: a plain key and a secret, then the return to the file on
	// the server.
	l.approve(t, "notify.channel", `[{"name":"chat","type":"webhook","url":"https://127.0.0.1:9/services/VALUE-token-7Q","min_level":"high","parse_mode":"MarkdownV2","api_base":"https://api.telegram.org","smtp_port":587,"tls":"starttls","method":"POST","events":["lockdown"],"timeout":"10s","retry":{"max":1,"backoff":"1s","max_backoff":"1s"}}]`,
		"server.shutdown_timeout", `"20m"`, "upstream.ad.bind_password_env", `""`, "upstream.ad.bind_password", `"`+tSvcPW+`"`)
	log.want(t, "an applied draft",
		`notify.channel: [] -> [{"api_base":"https://api.telegram.org","events":["lockdown"],"method":"POST","min_level":"high","name":"chat",`+
			`"parse_mode":"MarkdownV2","retry":{"backoff":"1s","max":1,"max_backoff":"1s"},"smtp_port":587,"timeout":"10s","tls":"starttls","type":"webhook","url":"https://127.0.0.1:9/…"}]`+from,
		`server.shutdown_timeout: "2s" -> "20m0s"`+from,
		`upstream.ad.bind_password: (secret)`+from,
		`upstream.ad.bind_password_env: "ALDAP_TEST_SVC_PW" -> ""`+from)
	status, raw := ipcCall(t, l.sock, http.MethodPost, "/v1/console/values/reset", api.ResetRequest{Keys: []string{"server.shutdown_timeout"}}, nil)
	want(t, "reset on the server", status, raw, http.StatusOK, "")
	log.want(t, "a return on the server", `server.shutdown_timeout: "20m0s" -> "2s" file ipc`)

	// An application of the console, from its creation to its end.
	app := helpdeskRequest(addr)
	status, raw = l.do(t, http.MethodPost, "apps", l.em, app, nil)
	want(t, "create", status, raw, http.StatusCreated, "")
	got := log.take(t)
	for _, line := range []string{`profile.helpdesk.title: null -> "Help desk"`, `profile.helpdesk.client_bind.password_hash: (secret)`, `profile.helpdesk.listen: null -> ["` + addr + `"]`} {
		if !slices.Contains(got, strings.Replace(line, "null", "", 1)+from) {
			t.Errorf("a new application: no %q in\n%s", line, strings.Join(got, "\n"))
		}
	}
	if len(got) < 5 || strings.Contains(strings.Join(got, "\n"), "$argon2") {
		t.Errorf("a new application: %q", got)
	}
	title := "Service desk"
	status, raw = ipcCall(t, l.sock, http.MethodPatch, "/v1/profiles/helpdesk", api.AppPatch{Title: &title}, nil)
	want(t, "patch", status, raw, http.StatusNoContent, "")
	log.want(t, "a changed application", `profile.helpdesk.title: "Help desk" -> "Service desk" console ipc 192.0.2.1`)
	status, raw = l.do(t, http.MethodPost, "apps/helpdesk/password", l.em, struct{}{}, nil)
	want(t, "reissue", status, raw, http.StatusOK, "")
	log.want(t, "a new technical password", `profile.helpdesk.client_bind.password_hash: (secret)`+from)
	status, raw = l.do(t, http.MethodDelete, "apps/helpdesk", l.em, nil, nil)
	want(t, "delete", status, raw, http.StatusNoContent, "")
	got = log.take(t)
	if !slices.Contains(got, `profile.helpdesk.title: "Service desk" -> `+from) || !slices.Contains(got, `profile.helpdesk.client_bind.password_hash: (secret)`+from) {
		t.Errorf("a deleted application: %q", got)
	}

	// Values over an application of the file.
	for _, step := range []struct {
		title *string
		line  string
	}{{&title, `profile.app.title:  -> "Service desk"` + from}, {nil, `profile.app.title: "Service desk" -> ` + file}} {
		status, raw = l.do(t, http.MethodPut, "apps/app/console", l.em, webapi.EditRequest{Title: step.title}, nil)
		want(t, "edit", status, raw, http.StatusOK, "")
		log.want(t, "an application of the file", step.line)
	}
	until := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	status, raw = l.do(t, http.MethodPut, "apps/app/transition", l.em, map[string]any{"until": until}, nil)
	want(t, "transition", status, raw, http.StatusOK, "")
	log.want(t, "the end of a transition period", `profile.app.transition_until: "" -> "2027-03-01T00:00:00Z"`+from)
	status, raw = l.do(t, http.MethodDelete, "apps/app/transition", l.em, nil, nil)
	want(t, "transition of the file", status, raw, http.StatusOK, "")
	log.want(t, "the end of the file", `profile.app.transition_until: "2027-03-01T00:00:00Z" -> ""`+file)

	l.viewsOfValues(t)

	// The events name the keys; no value is in them or in the log lines,
	// and none is in the open in the files of the store.
	var changed []events.Record
	waitFor(t, func() bool {
		changed = l.events(events.SettingsChanged, nil)
		return len(changed) == 2 && len(l.events(events.ConfigChanged, nil)) == 2
	})
	for _, e := range append(changed, l.events(events.ConfigChanged, nil)...) {
		schematest.Check(t, e)
	}
	marks := []string{"VALUE-org-7Q", "VALUE-hint-7Q", "VALUE-token-7Q", tSvcPW}
	for _, m := range marks {
		if strings.Contains(l.r.logs.String(), m) {
			t.Errorf("the log or an event holds %q", m)
		}
	}
	dir := l.r.d.cfg.Store.Dir
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range append(marks, "Service desk") {
			if bytes.Contains(b, []byte(m)) {
				t.Errorf("%s holds %q in the open", f.Name(), m)
			}
		}
	}
}

// viewsOfValues: the console shows the log only with the permission of
// the server and only to the role admin; the API selects by key and page.
func (l *levelRun) viewsOfValues(t *testing.T) {
	t.Helper()
	const path = "config/changes"
	status, raw := l.do(t, http.MethodGet, path, l.em, nil, nil)
	want(t, "without the permission", status, raw, http.StatusForbidden, "permit_required")
	bob := l.signedIn(t, "bob.brown", config.RoleOperator)
	status, raw = l.do(t, http.MethodGet, path, bob, nil, nil)
	want(t, "an operator", status, raw, http.StatusForbidden, "forbidden")
	l.permitFor(t, l.sock, l.em)
	var v api.ValueChanges
	status, raw = l.do(t, http.MethodGet, path+"?key=vault.policy&limit=1", l.em, nil, &v)
	want(t, "with the permission", status, raw, http.StatusOK, "")
	if v.Days != config.DefaultChangeValuesDays || len(v.Entries) != 1 || !v.More || strings.Contains(raw, "VALUE-token-7Q") {
		t.Fatalf("the log: %s", raw)
	}
	var next api.ValueChanges
	status, raw = ipcCall(t, l.sock, http.MethodGet, "/v1/config/changes?key=vault.policy&limit=1&before="+v.Entries[0].ID, nil, &next)
	want(t, "the next page on the server", status, raw, http.StatusOK, "")
	if len(next.Entries) != 1 || next.More || next.Entries[0].Key != "vault.policy.min_length" || next.Entries[0].From != "15" {
		t.Fatalf("the next page: %s", raw)
	}
	for _, q := range []string{"limit=0", "limit=501", "limit=x", "before=zz", "key=" + strings.Repeat("a", 257)} {
		status, raw = ipcCall(t, l.sock, http.MethodGet, "/v1/config/changes?"+q, nil, nil)
		want(t, q, status, raw, http.StatusBadRequest, "bad_request")
	}
}

// TestStage38b_ValueLogTerm: the pass of deletion removes the records past
// privacy.change_values_days; with 0 none is written and the pass removes
// what is left; a term longer than anonymise_after_days is refused.
func TestStage38b_ValueLogTerm(t *testing.T) {
	p := startPanelApp(t, "vault", everyGroup, "")
	days := func(n int) error {
		_, _, err := p.ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"change_values_days": n}}, "test", "192.0.2.10")
		return err
	}
	v := p.ctl.daemon().state.vault
	log := &newValues{ctl: p.ctl}
	if err := days(400); err != nil {
		t.Fatal(err)
	}
	log.want(t, "a longer term", `privacy.change_values_days: 90 -> 400 console test 192.0.2.10`)
	if err := days(1096); err == nil || !strings.Contains(err.Error(), "anonymise_after_days (1095)") {
		t.Errorf("a term past the data of the account: %v", err)
	}
	if n, err := v.pruneValues(p.b.clk.now().AddDate(0, 0, 399)); err != nil || n != 0 {
		t.Errorf("within the term: %d %v", n, err)
	}
	if n, err := v.pruneValues(p.b.clk.now().AddDate(0, 0, 401)); err != nil || n != 1 {
		t.Errorf("past the term: %d %v", n, err)
	}
	log.seen = 0
	name := "Example Org"
	if _, _, err := p.ctl.SetSettings(api.SettingsRequest{Page: &vault.PageOverride{OrgName: &name}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	log.want(t, "a setting", `web.portal.org_name: "" -> "Example Org" console test`, `privacy.change_values_days: 400 -> 90 file test`)
	if err := days(0); err != nil {
		t.Fatal(err)
	}
	log.want(t, "no log: nothing is written")
	if out, err := p.ctl.ValueChanges(changes.Query{}); err != nil || out.Days != 0 || len(out.Entries) != 2 {
		t.Errorf("before the pass: %+v %v", out, err)
	}
	h := v.planned.Load()
	if h == nil {
		t.Fatal("no pass of deletion")
	}
	v.passMu.Lock()
	v.runPass(t.Context(), v.section(), h, p.b.clk.now())
	v.passMu.Unlock()
	waitFor(t, func() bool {
		return len(p.events(events.DataDeleted, func(e events.Record) bool {
			return e.Data["kind"] == privacy.DeletedChangeValues && e.Data["rule"] == privacy.RuleChangeValues && fmt.Sprint(e.Data["count"]) == "2"
		})) == 1
	})
	for _, e := range p.events(events.DataDeleted, nil) {
		schematest.Check(t, e)
	}
	raw, err := json.Marshal(valueRecords(t, p.ctl))
	if err != nil || string(raw) != "[]" {
		t.Errorf("after the pass: %s %v", raw, err)
	}
}

// cardLines are the records of the log of values of a user, the oldest
// first, as «by field from → to».
func cardLines(t *testing.T, c *controller, id string) []string {
	t.Helper()
	list, err := c.CardChanges(logCtx(), id, changes.Query{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(list.Entries))
	for _, e := range list.Entries {
		line := e.By + " " + e.Field
		if !e.Secret {
			line += " " + strings.Join(e.From, ",") + " → " + strings.Join(e.To, ",")
		}
		out = append(out, line)
	}
	slices.Reverse(out)
	return out
}

func wantLines(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %s\nwant %s", what, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// TestStage38b_CardValues is TESTING.md 449 and 450 on the core: the
// changes of a user of the own directory with their values, of its password
// and 2FA without them; a reading of the log is in the log of actions with
// personal data and is refused when that log cannot be written; the pass of
// deletion removes the records past the term, and the erasure of the person
// removes all of them.
func TestStage38b_CardValues(t *testing.T) {
	t.Setenv("ALDAP_WEB_ADMIN_CONSOLE_EDIT", "privacy")
	r, clk, us := privacyApp(t, "ann", "bea")
	c, v := r.controller(), r.d.state.vault
	days := func(n int) {
		t.Helper()
		if _, _, err := c.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"change_values_days": n}}, "test", ""); err != nil {
			t.Fatal(err)
		}
	}
	ann, key := us[0].ID, identity.UUIDKey(us[0].ID)
	acct := vault.Account{Key: key, Name: "ann", Names: []string{"ann"}}
	wantLines(t, "a new user in a group", cardLines(t, c, ann), "admin groups  → staff")

	if _, err := v.dir.UpdateUser(ann, directory.UserInput{Mail: sptr("ann@example.org")}, "keeper"); err != nil {
		t.Fatal(err)
	}
	if err := v.pw.SetPassword(t.Context(), acct, []byte("Correct-horse-battery-1"), vault.ViaSelfEnroll); err != nil {
		t.Fatal(err)
	}
	if err := v.pw.RemovePassword(acct, "keeper"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.dir.DeleteUser(ann, nil, "keeper"); err != nil {
		t.Fatal(err)
	}
	// A user marked for deletion is not among the accounts, and the change
	// is still in the log.
	v.noteSecret(vault.Account{Key: adminKeyPrefix + key}, vault.SecretConsolePassword, "")
	v.noteSecret(vault.Account{Key: identity.UUIDKey("nobody")}, vault.SecretPassword, "keeper")
	marked := clk.now().UTC().Format(time.RFC3339)
	wantLines(t, "changes", cardLines(t, c, ann), "admin groups  → staff", "keeper mail  → ann@example.org", "ann password", "keeper password",
		"keeper marked_for_deletion  → "+marked, "aldap console_password")
	if !slices.Contains(viewsBy(t, v, key, privacy.ActView), whatChangeValues) {
		t.Error("the reading is not in the log of actions with personal data")
	}
	for _, e := range kindEvents(r, events.DirChanged) {
		if strings.Contains(string(e.JSON()), "ann@example.org") {
			t.Errorf("an event holds a value: %s", e.JSON())
		}
	}

	if _, err := c.CardChanges(logCtx(), "nobody", changes.Query{}); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("no user: %v", err)
	}
	// The term: the records of today stay, those past it go.
	days(10)
	if n, err := v.pruneValues(clk.now().AddDate(0, 0, 9)); err != nil || n != 0 {
		t.Errorf("within the term: %d %v", n, err)
	}
	if n, err := v.pruneValues(clk.now().AddDate(0, 0, 11)); err != nil || n < 7 { // with the group of bea
		t.Errorf("past the term: %d %v", n, err)
	}
	wantLines(t, "past the term", cardLines(t, c, ann))

	v.noteSecret(acct, vault.SecretTOTP, "keeper")
	wantLines(t, "after the pass", cardLines(t, c, ann), "keeper totp")
	if err := v.dir.Anonymise(ann, clk.now()); err != nil {
		t.Fatal(err)
	}
	if err := v.st.DirectoryView(func(tx *store.DirTx) error {
		keys, err := tx.Keys(store.BucketDirValues)
		if len(keys) != 0 {
			t.Errorf("records of an erased person: %q", keys)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// With 0 days nothing is written.
	days(0)
	if _, err := v.dir.UpdateUser(us[1].ID, directory.UserInput{Mail: sptr("bea@example.org")}, "keeper"); err != nil {
		t.Fatal(err)
	}
	wantLines(t, "no log", cardLines(t, c, us[1].ID))
}

// TestStage38b_CardValuesImport: an import writes the password it gives a
// user who was there, and none for a user it makes.
func TestStage38b_CardValuesImport(t *testing.T) {
	r, _, us := privacyApp(t, "ann")
	v := r.d.state.vault
	im := v.importer(nil)
	const ldif = `dn: uid=ann,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: ann
cn: Person ann
sn: Example
title: Engineer
userPassword: {ARGON2}` + a7ArgonHash + `

dn: uid=new,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: new
cn: Person new
sn: Example
userPassword: {ARGON2}` + a7ArgonHash + `
`
	o := migrate.Options{Format: migrate.FormatLDIF, Update: true}
	res, err := im.Check(t.Context(), []byte(ldif), o, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	if res, err = im.Apply(t.Context(), []byte(ldif), o, "keeper", res.Confirm); err != nil || res.Report.Passwords.Stored != 2 {
		t.Fatalf("import: %+v %v", res.Report, err)
	}
	wantLines(t, "a user who was there", cardLines(t, r.controller(), us[0].ID), "admin groups  → staff", "keeper title  → Engineer", "keeper password")
	id := v.dir.UserID(func(id string) bool { u, err := v.dir.User(id); return err == nil && u.UID == "new" })
	wantLines(t, "a user of the import", cardLines(t, r.controller(), id))
}

// TestStage38b_CardValuesOfPerson is TESTING.md 451 on the core: the
// notice names the data before and after its changes with the term, and
// another term asks for a new version, which the person reads again; the
// copy of data has the values with their dates and without the employee.
func TestStage38b_CardValuesOfPerson(t *testing.T) {
	t.Setenv("ALDAP_WEB_ADMIN_CONSOLE_EDIT", "privacy")
	r, _, us := privacyApp(t, "ann")
	c, v, ctx := r.controller(), r.d.state.vault, t.Context()
	key := identity.UUIDKey(us[0].ID)
	publish := func(n int) string {
		t.Helper()
		if _, err := c.PublishNotice(ctx, "admin", n); err != nil {
			t.Fatal(err)
		}
		ver, err := v.priv.Version(n)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(ver.Doc(privacy.LangEN))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	unread := func(want int) {
		t.Helper()
		if n, err := v.priv.Pending(key); err != nil || n != want {
			t.Errorf("the version to read: %d %v, want %d", n, err, want)
		}
	}
	if doc := publish(1); !strings.Contains(doc, "before and after every change: 90 days") {
		t.Errorf("the notice: %s", doc)
	}
	unread(1)
	if err := v.priv.Acknowledge(privacy.Account{Key: key, Name: "ann"}, 1); err != nil {
		t.Fatal(err)
	}
	unread(0)
	if _, _, err := c.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"change_values_days": 30}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if st, err := v.priv.Notice(ctx); err != nil || !slices.Equal(st.Reasons, []string{privacy.ReasonValues}) {
		t.Errorf("after another term: %v %v", st.Reasons, err)
	}
	if doc := publish(2); !strings.Contains(doc, "before and after every change: 30 days") {
		t.Errorf("the next notice: %s", doc)
	}
	unread(2)

	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{Mail: sptr("ann@example.org"), Title: sptr("Engineer")}, "keeper"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{Mail: sptr("ann.adams@example.org")}, "keeper"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: key, Account: "ann", Type: privacy.ReqCopy, Source: privacy.SourceLetter, Note: "a letter", By: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.FormCopy(ctx, rq.ID, privacy.LangEN, "admin"); err != nil {
		t.Fatal(err)
	}
	raw, err := v.priv.ReadCopy(ctx, rq.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(raw), "<h2>Your data before and after changes</h2>")
	section, _, _ = strings.Cut(section, "<h2>")
	if !ok || !strings.Contains(section, "<td>ann@example.org</td><td>ann.adams@example.org</td>") || !strings.Contains(section, "<td>Engineer</td>") ||
		!strings.Contains(section, "<td></td><td>staff</td>") || !strings.Contains(section, "30 days") {
		t.Errorf("the copy of data: %s", section)
	}
	if strings.Contains(section, "keeper") || strings.Contains(section, "admin") {
		t.Errorf("the copy names the employee: %s", section)
	}
}
