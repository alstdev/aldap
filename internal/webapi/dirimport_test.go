package webapi

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/migrate"
	"aldap/internal/vault"
)

// noVault is a vault of an import whose files carry no password hashes.
type noVault struct{}

func (noVault) ImportedScheme(value string) (string, error) {
	return vault.ImportedScheme(value)
}

func (noVault) HasOwn(string) (bool, error)                    { return false, nil }
func (noVault) HasImported(string, string) (bool, error)       { return false, nil }
func (noVault) ImportHash(vault.Account, string) (bool, error) { return true, nil }

// checkFile checks a file as who with the options of a query.
func (o *ownEnv) checkFile(who, query, data string) resp {
	return o.send(who, http.MethodPost, prepared{path: "dir/import/check?" + query, raw: data})
}

// TestDirImport_CheckAndApply: a check is kept for the session that made
// it, shown again by its name, imported once with its confirmation, and
// audited.
func TestDirImport_CheckAndApply(t *testing.T) {
	o := newOwnEnv(t)
	info := decodeBody[ImportInfo](t, o.as(o.sessions[admin], http.MethodGet, "dir/import", nil))
	if info.MaxBytes != migrate.MaxFile || info.Source != nil {
		t.Errorf("info: %+v", info)
	}
	data := o.importFile()
	r := o.checkFile(admin, "format=ldif&name=../people%0A.ldif&update=true", data)
	c := decodeBody[ImportCheck](t, r)
	if r.status != http.StatusOK || len(c.ID) != 32 || c.Confirm == "" || c.Name != "..people.ldif" || !c.Update || c.Report == nil ||
		c.Report.Users.Create != 1 || c.Expires == nil || !c.Expires.Equal(o.clk.now().Add(migrate.ConfirmTTL)) {
		t.Fatalf("check: %d %s", r.status, r.body)
	}
	if _, n, err := o.d.Users(directory.Query{}); err != nil || n != 0 {
		t.Fatalf("a check created %d users: %v", n, err)
	}
	kept := decodeBody[ImportCheck](t, o.as(o.sessions[admin], http.MethodGet, "dir/import/check/"+c.ID, nil))
	if kept.ID != c.ID || kept.Confirm != c.Confirm {
		t.Errorf("kept: %+v", kept)
	}
	// Another session does not see it.
	if r := o.as(o.sessions[KindEmergency], http.MethodGet, "dir/import/check/"+c.ID, nil); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("another session: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[KindEmergency], http.MethodPost, "dir/import", ImportRequest{ID: c.ID, Confirm: c.Confirm}); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("another session imports: %d %s", r.status, r.body)
	}
	audited := o.ev.count(events.AdminAction, "")
	r = o.as(o.sessions[admin], http.MethodPost, "dir/import", ImportRequest{ID: c.ID, Confirm: c.Confirm})
	done := decodeBody[ImportCheck](t, r)
	if r.status != http.StatusOK || !done.Applied || done.Report.Users.Create != 1 {
		t.Fatalf("import: %d %s", r.status, r.body)
	}
	if o.ev.count(events.AdminAction, "") != audited+1 || o.ev.count(events.DirImport, "") != 1 {
		t.Error("the import is not audited")
	}
	for _, ev := range o.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionDirImport && ev.Data["target"] != "ldif: 1 created, 0 updated" {
			t.Errorf("audit: %+v", ev.Data)
		}
	}
	// Imported once: the check is gone.
	if r := o.as(o.sessions[admin], http.MethodPost, "dir/import", ImportRequest{ID: c.ID, Confirm: c.Confirm}); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("a second import: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[admin], http.MethodGet, "dir/import/check/"+c.ID, nil); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("the check after the import: %d %s", r.status, r.body)
	}
	// The same file again changes nothing: the check is kept without its
	// confirmation and cannot be imported.
	r = o.checkFile(admin, "format=ldif", data)
	again := decodeBody[ImportCheck](t, r)
	if r.status != http.StatusOK || again.Confirm != "" || again.Expires != nil || again.Report.Users.Unchanged != 1 || again.ID == "" {
		t.Fatalf("the same file: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[admin], http.MethodPost, "dir/import", ImportRequest{ID: again.ID, Confirm: "x"}); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("a check without changes: %d %s", r.status, r.body)
	}
}

// TestDirImport_Changed: a directory that changed after the check gets a
// new check, kept in place of the old one; here the new check changes
// nothing, so it has no confirmation.
func TestDirImport_Changed(t *testing.T) {
	o := newOwnEnv(t)
	data := "dn: uid=late,ou=people,dc=old,dc=example,dc=org\nobjectClass: person\nuid: late\nsn: Late\n"
	c := decodeBody[ImportCheck](t, o.checkFile(admin, "format=ldif", data))
	if _, err := o.d.CreateUser(directory.UserInput{UID: ptr("late"), SN: ptr("Late"), Parent: ptr(o.people)}, "test"); err != nil {
		t.Fatal(err)
	}
	r := o.as(o.sessions[admin], http.MethodPost, "dir/import", ImportRequest{ID: c.ID, Confirm: c.Confirm})
	refusal := decodeBody[importRefusal](t, r)
	if r.status != http.StatusConflict || refusal.Code != "changed" || refusal.Import == nil || refusal.Import.ID == "" ||
		refusal.Import.ID == c.ID || refusal.Import.Confirm != "" || refusal.Import.Report.Users.Unchanged != 1 {
		t.Fatalf("changed: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[admin], http.MethodGet, "dir/import/check/"+refusal.Import.ID, nil); r.status != http.StatusOK {
		t.Errorf("the new check: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[admin], http.MethodGet, "dir/import/check/"+c.ID, nil); r.status != http.StatusConflict {
		t.Errorf("the old check: %d %s", r.status, r.body)
	}
}

// TestDirImport_Expires: a check is kept until its confirmation expires;
// the sweep forgets it.
func TestDirImport_Expires(t *testing.T) {
	o := newOwnEnv(t)
	c := decodeBody[ImportCheck](t, o.checkFile(admin, "format=ldif", o.importFile()))
	for range 3 {
		o.clk.add(migrate.ConfirmTTL / 3)
		o.touch(t)
	}
	o.clk.add(time.Second)
	if r := o.as(o.sessions[admin], http.MethodGet, "dir/import/check/"+c.ID, nil); r.status != http.StatusConflict || r.code() != "expired" {
		t.Errorf("expired: %d %s", r.status, r.body)
	}
	o.s.Sweep()
	o.s.imports.mu.Lock()
	n := len(o.s.imports.m)
	o.s.imports.mu.Unlock()
	if n != 0 {
		t.Errorf("%d checks after the sweep", n)
	}
}

// TestDirImport_SignOutForgets: the sign-out forgets the check of the
// session and frees its place.
func TestDirImport_SignOutForgets(t *testing.T) {
	o := newOwnEnv(t)
	o.checkFile(admin, "format=ldif", o.importFile())
	o.checkFile(KindEmergency, "format=ldif", o.importFile())
	if r := o.as(o.sessions[admin], http.MethodPost, "logout", nil); r.status != http.StatusNoContent {
		t.Fatalf("sign-out: %d %s", r.status, r.body)
	}
	o.s.imports.mu.Lock()
	n := len(o.s.imports.m)
	o.s.imports.mu.Unlock()
	if n != 1 {
		t.Errorf("%d checks after the sign-out, want the one of the other session", n)
	}
}

// TestDirImport_CheckRefusals: what a check refuses before the importer
// is asked.
func TestDirImport_CheckRefusals(t *testing.T) {
	o := newOwnEnv(t)
	file := o.importFile()
	cases := []struct {
		name, query, ct, body string
		status                int
		code                  string
	}{
		{"no format", "", "", file, http.StatusBadRequest, "bad_request"},
		{"other format", "format=xlsx", "", file, http.StatusBadRequest, "bad_request"},
		{"bad unit", "format=ldif&unit=a/b", "", file, http.StatusBadRequest, "bad_request"},
		{"long unit", "format=ldif&unit=" + strings.Repeat("a", maxIDLen+1), "", file, http.StatusBadRequest, "bad_request"},
		{"bad update", "format=ldif&update=yes", "", file, http.StatusBadRequest, "bad_request"},
		{"json", "format=ldif", "application/json", file, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{"empty", "format=csv", "", "", http.StatusBadRequest, "empty"},
		{"too large", "format=ldif", "", strings.Repeat("a", migrate.MaxFile+1), http.StatusRequestEntityTooLarge, "too_large"},
		{"server with a file", "format=ldap", "", file, http.StatusBadRequest, "bad_request"},
		{"no server", "format=ldap", "", "", http.StatusConflict, "no_source"},
		{"not a file", "format=ldif", "", "dn: uid=a\nuid a\n", http.StatusBadRequest, "format"},
		{"missing unit", "format=ldif&unit=0f8c2a51-6b7e-4d3a-9c1e-2b5d7f9a0c3e", "", file, http.StatusNotFound, "not_found"},
	}
	for _, c := range cases {
		ct := c.ct
		if ct == "" {
			ct = "application/octet-stream"
		}
		l := o.sessions[admin]
		r := o.do(req{method: http.MethodPost, path: adminPrefix + "dir/import/check?" + c.query, token: adminToken, session: l.Session,
			csrf: l.CSRF, raw: c.body, contentType: ct})
		if r.status != c.status || r.code() != c.code {
			t.Errorf("%s: %d %s, want %d %s", c.name, r.status, r.body, c.status, c.code)
		}
		if c.code == "format" && !strings.Contains(string(r.body), `"line":2`) {
			t.Errorf("%s: no line in %s", c.name, r.body)
		}
	}
	for _, in := range []ImportRequest{{Confirm: "x"}, {ID: strings.Repeat("a", maxIDLen+1), Confirm: "x"}, {ID: "ab"},
		{ID: "ab", Confirm: strings.Repeat("x", 513)}} {
		if r := o.as(o.sessions[admin], http.MethodPost, "dir/import", in); r.status != http.StatusBadRequest {
			t.Errorf("%d bytes of id, %d of confirmation: %d %s", len(in.ID), len(in.Confirm), r.status, r.body)
		}
	}
}

// TestDirImport_Source: the Import page tells the role admin that there is
// a server of [migration]; its address, base and filters need the
// permission of the server (SPEC §33.3).
func TestDirImport_Source(t *testing.T) {
	o := newOwnEnv(t)
	until := time.Date(2027, 1, 31, 18, 0, 0, 0, time.UTC)
	o.s.o.ImportSource = func() *ImportSource {
		return &ImportSource{URL: "ldaps://dc1.example.org", Kind: "ad", BaseDN: "dc=example,dc=org", CaptureUntil: &until}
	}
	info := decodeBody[ImportInfo](t, o.as(o.sessions[admin], http.MethodGet, "dir/import", nil))
	if info.Source == nil || info.Source.Kind != "ad" || !info.Source.CaptureUntil.Equal(until) || !info.Source.Hidden || info.Source.URL != "" || info.Source.BaseDN != "" {
		t.Errorf("without the permission: %+v", info.Source)
	}
	o.permit(o.sessions[admin])
	info = decodeBody[ImportInfo](t, o.as(o.sessions[admin], http.MethodGet, "dir/import", nil))
	if info.Source == nil || info.Source.URL != "ldaps://dc1.example.org" || info.Source.BaseDN != "dc=example,dc=org" || info.Source.Hidden {
		t.Errorf("with the permission: %+v", info.Source)
	}
}

// TestDirImport_Capture: the last day of keeping passwords at sign-in is
// set and returned to the configuration file in the panel, audited, and
// refused without a server in [migration]; the page counts the moved
// users by their passwords.
func TestDirImport_Capture(t *testing.T) {
	o := newOwnEnv(t)
	var got []*time.Time
	o.s.o.SetCapture = func(until *time.Time, _, _ string) error {
		got = append(got, until)
		return nil
	}
	moved := MovedPasswords{Moved: 412, Own: 287, Without: 125, MustChange: 14}
	o.s.o.MovedPasswords = func() (MovedPasswords, error) { return moved, nil }
	info := decodeBody[ImportInfo](t, o.as(o.sessions[admin], http.MethodGet, "dir/import", nil))
	if info.Passwords == nil || *info.Passwords != moved {
		t.Fatalf("info: %+v", info)
	}
	until := time.Date(2027, 1, 31, 22, 59, 59, 0, time.UTC)
	r := o.as(o.sessions[admin], http.MethodPut, "dir/import/capture", CaptureRequest{Until: &until})
	if out := decodeBody[ImportInfo](t, r); r.status != http.StatusOK || out.Passwords == nil || len(got) != 1 || !got[0].Equal(until) {
		t.Fatalf("set: %d %s", r.status, r.body)
	}
	if r := o.as(o.sessions[admin], http.MethodDelete, "dir/import/capture", nil); r.status != http.StatusOK || len(got) != 2 || got[1] != nil {
		t.Fatalf("reset: %d %s", r.status, r.body)
	}
	var targets []any
	for _, ev := range o.ev.all() {
		if ev.Event == events.AdminAction && (ev.Data["action"] == ActionCaptureSet || ev.Data["action"] == ActionCaptureReset) {
			targets = append(targets, ev.Data["target"])
		}
	}
	if len(targets) != 2 || targets[0] != "2027-01-31T22:59:59Z" || targets[1] != "migration.capture_until" {
		t.Errorf("audit: %v", targets)
	}
	// No day, an empty body: refused, nothing set.
	for _, body := range []any{CaptureRequest{}, CaptureRequest{Until: &time.Time{}}} {
		if r := o.as(o.sessions[admin], http.MethodPut, "dir/import/capture", body); r.status != http.StatusBadRequest || len(got) != 2 {
			t.Errorf("%+v: %d %s", body, r.status, r.body)
		}
	}
	// Without a server in [migration] nothing is kept.
	o.s.o.SetCapture = func(*time.Time, string, string) error { return migrate.ErrNoSource }
	if r := o.as(o.sessions[admin], http.MethodPut, "dir/import/capture", CaptureRequest{Until: &until}); r.status != http.StatusConflict || r.code() != "no_source" {
		t.Errorf("no server: %d %s", r.status, r.body)
	}
	o.s.o.SetCapture = nil
	if r := o.as(o.sessions[admin], http.MethodDelete, "dir/import/capture", nil); r.status != http.StatusConflict || r.code() != "no_source" {
		t.Errorf("no call: %d %s", r.status, r.body)
	}
	// A locked store: the counts are not available.
	o.s.o.MovedPasswords = func() (MovedPasswords, error) { return MovedPasswords{}, api.ErrStoreLocked }
	if r := o.as(o.sessions[admin], http.MethodGet, "dir/import", nil); r.status != http.StatusServiceUnavailable || r.code() != "store_locked" {
		t.Errorf("locked: %d %s", r.status, r.body)
	}
	if n := o.ev.count(events.AdminAction, ""); n != 2 {
		t.Errorf("%d actions audited, want 2", n)
	}
}

// TestImports_Busy: a few sessions keep a check at once; a session
// replaces its own check.
func TestImports_Busy(t *testing.T) {
	var im imports
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	keep := func(sid byte, id string, expires time.Time) error {
		return im.put([32]byte{sid}, &pendingImport{id: id, expires: expires}, now)
	}
	for i := range maxPendingImports {
		if err := keep(byte(i), "a", now.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := keep(99, "b", now.Add(time.Minute)); err == nil {
		t.Error("a check beyond the bound is kept")
	}
	if err := keep(0, "c", now.Add(time.Minute)); err != nil {
		t.Errorf("a session replaces its check: %v", err)
	}
	if _, ok := im.get([32]byte{0}, "a", now); ok {
		t.Error("the replaced check is still kept")
	}
	if err := keep(1, "d", now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := keep(99, "e", now); err != nil {
		t.Errorf("an expired check still takes a place: %v", err)
	}
}

// TestShownReport_Bounds: the lists of a report the panel is sent hold
// at most maxListed items each and say how many they leave out.
func TestShownReport_Bounds(t *testing.T) {
	rep := &migrate.Report{}
	for i := range maxListed + 3 {
		it := migrate.Item{Kind: migrate.KindUser, Name: "u"}
		rep.Skipped = append(rep.Skipped, it)
		rep.Created = append(rep.Created, it)
		rep.NotMoved = append(rep.NotMoved, migrate.NotMoved{Attr: "a" + strings.Repeat("x", i%7)})
	}
	rep.Passwords.Unsafe = []migrate.Unsafe{{Scheme: "{MD5}", Accounts: make([]string, maxListed-1)},
		{Scheme: "{SHA}", Accounts: make([]string, 4)}, {Scheme: "{SMD5}", Accounts: make([]string, 2)}}
	out, o := shownReport(rep)
	if len(out.Skipped) != maxListed || o.Skipped != 3 || len(out.Created) != maxListed || o.Created != 3 || len(out.NotMoved) != maxListed ||
		o.NotMoved != 3 || o.Updated != 0 {
		t.Errorf("lists: %+v", o)
	}
	if len(out.Passwords.Unsafe) != 2 || len(out.Passwords.Unsafe[1].Accounts) != 1 || o.Accounts != 5 {
		t.Errorf("unsafe: %d %+v", len(out.Passwords.Unsafe), o)
	}
	if len(rep.Skipped) != maxListed+3 || len(rep.Passwords.Unsafe[1].Accounts) != 4 {
		t.Error("the report itself changed")
	}
	if r, o := shownReport(nil); r != nil || o != (ImportOmitted{}) {
		t.Error("no report")
	}
}

// TestFileName_Printable: the name of a file keeps printable characters
// without paths, bounded.
func TestFileName_Printable(t *testing.T) {
	cases := []struct{ in, want string }{
		{" people.ldif ", "people.ldif"}, {"../../etc/x.csv", "....etcx.csv"}, {"a\x00b\nc.ldif", "abc.ldif"}, {`C:\x.csv`, "C:x.csv"},
		{strings.Repeat("я", 200), strings.Repeat("я", maxFileName/2)},
	}
	for _, c := range cases {
		if got := fileName(c.in); got != c.want {
			t.Errorf("%q: %q, want %q", c.in, got, c.want)
		}
	}
}
