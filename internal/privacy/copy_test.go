package privacy

import (
	"context"
	"errors"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"

	"aldap/internal/events"
	"aldap/internal/signin"
	"aldap/internal/store"
)

func copyDay(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 10, 0, 0, 0, time.Local)
}

// mockupCopy is the data of the mockup of the copy (Olena Koval).
func mockupCopy(lang string) (CopyData, *Request, []Request, []Ack) {
	title := "Chief accountant"
	if lang == LangUK {
		title = "Головний бухгалтер"
	}
	pw, added := copyDay(2026, 12, 2), copyDay(2024, 3, 3)
	d := CopyData{Name: "Olena Koval", Org: "Example Org", Access: AccessActive, PasswordSet: &pw, TOTP: true, SSH: true,
		Fields: []CopyField{
			{Attr: "givenName", Values: []string{"Olena"}}, {Attr: "sn", Values: []string{"Koval"}}, {Attr: "cn"},
			{Attr: "uid", Values: []string{"o.koval"}}, {Attr: "mail", Values: []string{"o.koval@example.org"}},
			{Attr: "telephoneNumber", Values: []string{"+1 555 0100"}}, {Attr: "mobile", Values: []string{"+1 555 0101"}},
			{Attr: "title", Values: []string{title}}, {Attr: "departmentNumber", Values: []string{"Finance"}},
			{Attr: "employeeNumber", Values: []string{"1047"}}, {Attr: "parent", Values: []string{"people"}},
			{Attr: "memberOf", Values: []string{"accountants", "staff", "users"}},
		},
		Keys: []CopyKey{{Type: "ssh-ed25519", Comment: "olena@laptop", Added: &added}},
	}
	erase, rectify := copyDay(2026, 12, 2), copyDay(2026, 12, 12)
	refused, done := copyDay(2026, 12, 9), copyDay(2026, 12, 12)
	this := &Request{ID: "r3", Account: "o.koval", Type: ReqCopy, Created: copyDay(2026, 12, 14)}
	reqs := []Request{
		*this,
		{ID: "r2", Type: ReqRectify, Created: rectify, Closed: &done, Outcome: OutcomeDone},
		{ID: "r1", Type: ReqErase, Created: erase, Closed: &refused, Outcome: OutcomeRefused},
	}
	d.Entries = []LogEntry{
		{Time: copyDay(2026, 12, 16), Action: ActExport, What: []string{ExportCopy}, By: "a.admin", Role: "admin", Purpose: PurposeRequest, Request: this.Ref()},
		{Time: copyDay(2023, 3, 1), Action: ActCollect, What: []string{"record"}, By: "a.admin", Purpose: PurposeRecords},
		{Time: copyDay(2024, 3, 3), Action: ActChange, What: []string{"telephoneNumber"}, By: "a.admin", Purpose: PurposeRecords},
		{Time: copyDay(2026, 12, 10), Action: ActExport, What: []string{ExportAcks}, By: "a.admin", Purpose: PurposeRecords},
		{Time: copyDay(2026, 12, 12), Action: ActChange, What: []string{"title"}, By: "a.admin", Purpose: PurposeRequest,
			Request: &RequestRef{ID: "r2", Type: ReqRectify, Created: rectify}},
		{Time: copyDay(2026, 12, 14), Action: ActView, By: "a.admin", Role: "admin", Purpose: PurposeAccount},
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.Local) }
	end := at(15, 18, 22)
	d.BrowserDays = 90
	d.Browsers = []CopyBrowser{{Page: SigninPagePortal, Kind: "firefox", System: "windows", Added: copyDay(2026, 12, 2), Used: at(14, 9, 2),
		Days: []time.Time{copyDay(2026, 12, 2), copyDay(2026, 12, 14)}}}
	d.SigninDays = 90
	d.SignIns = []CopySignin{ // the newest first, as the history gives them
		{First: end, Last: end, Count: 1, App: "VPN", Result: "unlock", Scope: SigninScopeApp},
		{First: at(15, 18, 7), Last: at(15, 18, 7), Count: 1, App: "VPN", Result: "lock", Scope: SigninScopeApp, Until: &end},
		{First: at(15, 18, 5), Last: at(15, 18, 7), Count: 5, App: "VPN", Address: "198.51.100.7", Result: "fail", Reason: "invalid_password"},
		{First: at(15, 8, 10), Last: at(15, 17, 40), Count: 12, App: "Mail", Address: "192.0.2.15", Result: "ok"},
		{First: at(14, 9, 2), Last: at(14, 9, 2), Count: 1, Page: SigninPagePortal, Address: "192.0.2.15", Result: "ok"},
	}
	acks := []Ack{{Version: 4, At: copyDay(2026, 12, 14)}, {Version: 3, At: copyDay(2026, 10, 2)}}
	return d, this, reqs, acks
}

var (
	copyBreak = regexp.MustCompile(`(?s)<(?:/?(?:title|h1|h2|h3|p|div|ul|li|table|tr|th|td)\b[^>]*)>`)
	copyTag   = regexp.MustCompile(`(?s)<[^>]*>`)
)

// copyLines returns the lines of text of a copy: every element of a table
// or a heading is a line of its own.
func copyLines(raw string) []string {
	s := html.UnescapeString(copyTag.ReplaceAllString(copyBreak.ReplaceAllString(raw, "\n"), ""))
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(spaces.ReplaceAllString(line, " ")); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// TestCopy_Mockups: the copy made of the data of the mockup reads the same
// as the mockup, line by line, in both languages.
func TestCopy_Mockups(t *testing.T) {
	for _, lang := range Langs {
		d, this, reqs, acks := mockupCopy(lang)
		in, texts := mockupNotice(lang)
		doc, err := render(lang, in, texts)
		if err != nil {
			t.Fatal(err)
		}
		out, err := renderCopy(lang, &d, this, reqs, acks, doc, copyDay(2026, 12, 16))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "ui", "mockups", lang, "copy-of-data.html"))
		if err != nil {
			t.Fatal(err)
		}
		got, want := copyLines(string(out)), copyLines(string(raw))
		if !slices.Equal(got, want) {
			for i := range max(len(got), len(want)) {
				g, w := "", ""
				if i < len(got) {
					g = got[i]
				}
				if i < len(want) {
					w = want[i]
				}
				if g != w {
					t.Errorf("%s, line %d:\n got  %q\n want %q", lang, i, g, w)
					break
				}
			}
		}
		for _, bad := range []string{"<script", "<style", "style=", "<link", "<img", "http://", "https://", "a.admin"} {
			if strings.Contains(string(out), bad) {
				t.Errorf("%s: the copy holds %q", lang, bad)
			}
		}
	}
}

// TestCopy_Sections: what the mockup does not show reads as the texts
// say: no keys, no acknowledgements, an open request, blocks and an
// account without access.
func TestCopy_Sections(t *testing.T) {
	t.Parallel()
	from, until := copyDay(2026, 11, 1), copyDay(2027, 1, 31)
	d := CopyData{Org: "Example Org", Access: "unknown", SSH: true,
		Blocks: []CopyBlock{{Reason: "left the company", From: from}, {Reason: "audit", From: from, Until: &until}},
		Fields: []CopyField{{Attr: "badgeTone", Labels: Lang{EN: "Badge tone"}, Values: []string{"blue"}}, {Attr: "roomNumber", Values: []string{"214"}},
			{Attr: "jpegPhoto", Values: []string{"\xff\xd8\xff\xe0"}}, {Attr: "description", Values: []string{"line one\nline two"}}},
		Keys: []CopyKey{{Type: ssh.KeyAlgoSKED25519, Comment: "key"}, {Type: "ssh-dss", Comment: "old"}}}
	this := &Request{ID: "r2", Account: "o.koval", Type: ReqCopy, Created: copyDay(2026, 12, 14)}
	reqs := []Request{*this, {ID: "r1", Type: ReqObject, Created: copyDay(2026, 12, 1)}}
	out, err := renderCopy(LangEN, &d, this, reqs, nil, Doc{}, copyDay(2026, 12, 16))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(copyLines(string(out)), "\n")
	for _, want := range []string{"o.koval · Example Org", "Badge tone\nblue", "roomNumber\n214", "Access to work applications\nNo access",
		"Blocks\nleft the company, since 1 Nov 2026; audit, from 1 Nov 2026 to 31 Jan 2027", "Authenticator app\nNot connected",
		"Ed25519 (security key)\nkey", "ssh-dss\nold", "jpegPhoto\nbinary data, 4 bytes", "Description\nline one\nline two",
		"Objection to processing\nBeing considered", "Acknowledgements of the data processing notice\nNone"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "Password changed") {
		t.Error("a copy without an own password names its change")
	}
}

// SPEC §31.7: the copy names each password of an application, when it was
// set and last used; never the password or its hash.
func TestCopy_AppPasswords(t *testing.T) {
	t.Parallel()
	last := copyDay(2026, 12, 10)
	d := CopyData{Org: "Example Org", AppPasswords: []CopyAppPassword{
		{App: "Mail", Set: copyDay(2026, 11, 2), Last: &last},
		{App: "Wi-Fi", Set: copyDay(2026, 12, 1)}}}
	this := &Request{ID: "r1", Account: "o.koval", Type: ReqCopy, Created: copyDay(2026, 12, 14)}
	for _, c := range []struct {
		lang string
		want []string
	}{
		{LangEN, []string{"Password of the application Mail\nSet 2 Nov 2026; last sign-in 10 Dec 2026",
			"Password of the application Wi-Fi\nSet 1 Dec 2026; not used yet"}},
		{LangUK, []string{"Пароль застосунку Mail\nЗадано 2 лист. 2026; останній вхід 10 груд. 2026",
			"Пароль застосунку Wi-Fi\nЗадано 1 груд. 2026; ще не використовувався"}},
	} {
		t.Run(c.lang, func(t *testing.T) {
			t.Parallel()
			out, err := renderCopy(c.lang, &d, this, []Request{*this}, nil, Doc{}, copyDay(2026, 12, 16))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(copyLines(string(out)), "\n")
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("no %q in\n%s", want, text)
				}
			}
		})
	}
}

// TESTING.md 401: without a history the section says so; one cut short
// says that too; a reason and a scope read as texts.
func TestCopy_SignIns(t *testing.T) {
	t.Parallel()
	at := copyDay(2026, 12, 10)
	one := CopySignin{First: at, Last: at, Count: 1, Page: SigninPageConsole, Result: "blocked", Reason: "account_locked", Scope: SigninScopeAll}
	for _, c := range []struct {
		name, lang string
		d          CopyData
		want, not  []string
	}{
		{"not kept", LangEN, CopyData{SignIns: []CopySignin{one}}, []string{"Your sign-ins\nThe sign-in history is not kept."}, []string{"Lock scope", "Admin console"}},
		{"none", LangUK, CopyData{SigninDays: 1}, []string{"строк зберігання — 1 день", "Входів немає."}, []string{"Де діє блокування"}},
		{"names", LangEN, CopyData{SigninDays: 90, Logins: []string{"jdoe", "jroe"}}, []string{"by which these entries are found: jdoe; jroe."}, nil},
		{"names", LangUK, CopyData{SigninDays: 90, Logins: []string{"jdoe"}}, []string{"теперішні й колишні, за якими знаходять ці записи: jdoe."}, nil},
		{"cut", LangEN, CopyData{SigninDays: 365, SigninsCut: true, SignIns: []CopySignin{one}},
			[]string{"kept for 1 year", "only the latest are listed", "10 Dec 2026, 10:00\nAdmin console\nSign-in refused\nThe account is locked\nAll applications"}, nil},
		{"no other events", LangEN, CopyData{SigninDays: 90}, nil, []string{"Events of your account"}},
		{"other events", LangUK, CopyData{SigninDays: 90, Events: []CopyEvent{
			{First: at.Add(time.Hour), Last: at.Add(2 * time.Hour), Count: 3, Kind: events.AppPasswordSet, App: "Mail"}, {First: at, Last: at, Count: 1, Kind: "newer_kind"}}},
			[]string{"Події з вашим обліковим записом\nЩо ще збережено про дії з вашим обліковим записом (строк зберігання — 90 днів)",
				"10 груд. 2026, 10:00\nІнша подія", "10 груд. 2026, 11:00\nПароль застосунку встановлено\nMail\n3 рази, востаннє о 12:00"}, []string{"newer_kind"}},
		{"unknown reason", LangEN, CopyData{SigninDays: 90, SignIns: []CopySignin{{First: at, Last: at, Count: 1, App: "Mail", Result: "fail", Reason: "newer_reason"}}},
			[]string{"Mail\nFailed sign-in\nnewer_reason"}, []string{"only the latest"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			this := &Request{ID: "r1", Account: "o.koval", Type: ReqCopy, Created: copyDay(2026, 12, 14)}
			out, err := renderCopy(c.lang, &c.d, this, []Request{*this}, nil, Doc{}, copyDay(2026, 12, 16))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(copyLines(string(out)), "\n")
			for _, want := range c.want {
				if !strings.Contains(text, want) {
					t.Errorf("no %q in\n%s", want, text)
				}
			}
			for _, not := range append(c.not, "⟦") {
				if strings.Contains(text, not) {
					t.Errorf("%q in\n%s", not, text)
				}
			}
		})
	}
}

// Every kind of event about a person has its name in the copy.
func TestCopy_EventNames(t *testing.T) {
	t.Parallel()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range Langs {
		c, n := all[lang], 0
		for _, k := range events.Kinds() {
			if s, _ := events.SubjectOf(k); s == events.AboutServer || signin.ResultOf(k) != "" {
				continue
			}
			if n++; !c.has("copy.event." + k) {
				t.Errorf("%s: %s has no name in the copy of data", lang, k)
			}
		}
		if n < 30 {
			t.Errorf("only %d kinds were checked", n)
		}
	}
}

// The reasons of a refused sign-in read the same in the copy as in the
// console: a reason added to one catalog is added to the other.
func TestCopy_SigninReasons(t *testing.T) {
	t.Parallel()
	for _, lang := range Langs {
		var web struct {
			SignIns struct {
				Reason map[string]string `toml:"reason"`
			}
		}
		if _, err := toml.DecodeFile(filepath.Join("..", "web", "ui", "locales", lang+".toml"), &web); err != nil {
			t.Fatal(err)
		}
		c, err := textsOf(lang)
		if err != nil {
			t.Fatal(err)
		}
		if len(web.SignIns.Reason) == 0 {
			t.Fatalf("%s: no reasons in the catalog of the console", lang)
		}
		for reason := range web.SignIns.Reason {
			if !c.has("copy.signin_reason." + reason) {
				t.Errorf("%s: no text of the reason %s in the copy", lang, reason)
			}
		}
	}
}

// formFixture is a fixture with an open request for a copy.
func formFixture(t *testing.T, source string) (*fixture, Request) {
	t.Helper()
	f := newFixture(t, ModeStandalone)
	n := NewRequest{Key: "k1", Account: "o.koval", Type: ReqCopy, Source: source, Lang: LangUK}
	if source == SourceLetter {
		n.Lang, n.Note, n.By = "", "letter No. 245", "a.admin"
	}
	r, err := f.s.CreateRequest(n)
	if err != nil {
		t.Fatal(err)
	}
	return f, r
}

func adminCtx() context.Context {
	return WithActor(context.Background(), Actor{By: "a.admin", Role: "admin"})
}

func TestFormCopy(t *testing.T) {
	t.Parallel()
	f, r := formFixture(t, SourcePage)
	d := CopyData{Name: "Olena Koval", Org: "Example Org", Access: AccessActive}
	if _, err := f.s.FormCopy(adminCtx(), r.ID, "de", "a.admin", d); !errors.Is(err, ErrInvalid) {
		t.Fatalf("language de: %v", err)
	}
	if _, err := f.s.FormCopy(adminCtx(), "nope", LangEN, "a.admin", d); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown request: %v", err)
	}
	other, err := f.s.CreateRequest(NewRequest{Key: "k1", Account: "o.koval", Type: ReqObject, Source: SourcePage, Comment: "why"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.FormCopy(adminCtx(), other.ID, LangEN, "a.admin", d); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a request for an objection: %v", err)
	}
	got, err := f.s.FormCopy(adminCtx(), r.ID, LangEN, "a.admin", d)
	if err != nil {
		t.Fatal(err)
	}
	until := f.now.UTC().Add(7 * 24 * time.Hour)
	if got.Open() || got.Outcome != OutcomeDone || got.ClosedBy != "a.admin" || got.Copy != CopyReady || got.CopyLang != LangEN ||
		got.CopyUntil == nil || !got.CopyUntil.Equal(until) {
		t.Fatalf("request after forming: %+v", got)
	}
	if kept, err := f.s.Request(r.ID); err != nil || kept.Copy != CopyReady {
		t.Fatalf("kept request: %+v, %v", kept, err)
	}
	entries, err := f.log.Entries("k1")
	if err != nil || len(entries) != 1 || entries[0].Action != ActExport || !slices.Equal(entries[0].What, []string{ExportCopy}) ||
		entries[0].By != "a.admin" || entries[0].Role != "admin" || entries[0].Request == nil || entries[0].Request.ID != r.ID {
		t.Fatalf("log: %+v, %v", entries, err)
	}
	if k := f.ev.kinds(); !slices.Contains(k, events.DataCopyPrepared) || !slices.Contains(k, events.DataRequestClosed) {
		t.Fatalf("events: %v", k)
	}
	if _, err := f.s.FormCopy(adminCtx(), r.ID, LangEN, "a.admin", d); !errors.Is(err, ErrRequestClosed) {
		t.Fatalf("second forming: %v", err)
	}
	if _, err := f.s.CloseRequest(r.ID, Decision{Outcome: OutcomeRefused, By: "a.admin"}); !errors.Is(err, ErrRequestClosed) {
		t.Fatalf("refusing a formed copy: %v", err)
	}
}

// failingLog refuses every write of the log.
type failingLog struct{ LogStore }

func (failingLog) DataUpdate(func(*store.Tx) error) error { return errors.New("disk full") }

// TestFormCopy_NoLogNoCopy: a copy is not formed without its entry of the
// log: the request stays open and nothing is kept.
func TestFormCopy_NoLogNoCopy(t *testing.T) {
	t.Parallel()
	f, r := formFixture(t, SourcePage)
	f.s.plog = NewLog(failingLog{f.st}, func() time.Time { return f.now })
	if _, err := f.s.FormCopy(adminCtx(), r.ID, LangEN, "a.admin", CopyData{}); err == nil {
		t.Fatal("formed without the entry of the log")
	}
	if kept, err := f.s.Request(r.ID); err != nil || !kept.Open() || kept.Copy != "" {
		t.Fatalf("request: %+v, %v", kept, err)
	}
	if _, err := f.st.Get(store.BucketDataCopies, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a copy is kept: %v", err)
	}
	if slices.Contains(f.ev.kinds(), events.DataCopyPrepared) {
		t.Fatal("data_copy_prepared without a copy")
	}
}

func TestTakeCopy_Once(t *testing.T) {
	t.Parallel()
	f, r := formFixture(t, SourcePage)
	if _, err := f.s.TakeCopy("k1", r.ID); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("before forming: %v", err)
	}
	if _, err := f.s.FormCopy(adminCtx(), r.ID, LangUK, "a.admin", CopyData{Name: "Olena Koval", Org: "Example Org"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ key, id string }{{"k2", r.ID}, {"", r.ID}, {"k1", "nope"}} {
		if _, err := f.s.TakeCopy(tc.key, tc.id); !errors.Is(err, ErrNoCopy) {
			t.Fatalf("%q %q: %v", tc.key, tc.id, err)
		}
	}
	if _, err := f.s.ReadCopy(adminCtx(), r.ID, "a.admin"); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("an administrator reads the copy of the page: %v", err)
	}
	out, err := f.s.TakeCopy("k1", r.ID)
	if err != nil || !strings.Contains(string(out), "Копія ваших даних") || !strings.Contains(string(out), `<html lang="uk">`) {
		t.Fatalf("copy: %v\n%s", err, out)
	}
	if _, err := f.s.TakeCopy("k1", r.ID); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("second download: %v", err)
	}
	if kept, err := f.s.Request(r.ID); err != nil || kept.Copy != CopyDownloaded || kept.CopyUntil != nil {
		t.Fatalf("request: %+v, %v", kept, err)
	}
	if _, err := f.st.Get(store.BucketDataCopies, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the copy is kept after the download: %v", err)
	}
	f.ev.mu.Lock()
	defer f.ev.mu.Unlock()
	var deleted, downloaded int
	for _, e := range f.ev.ev {
		switch e.Event {
		case events.DataDeleted:
			deleted++
			if e.Data["rule"] != RuleDownloaded || e.Data["count"] != 1 || e.Data["kind"] != DeletedCopy {
				t.Errorf("data_deleted: %v", e.Data)
			}
		case events.DataCopyDownloaded:
			downloaded++
			if e.Data["account"] != "o.koval" || e.Data["by"] != "o.koval" {
				t.Errorf("data_copy_downloaded: %v", e.Data)
			}
		}
	}
	if deleted != 1 || downloaded != 1 {
		t.Fatalf("events: %d deleted, %d downloaded", deleted, downloaded)
	}
	entries, err := f.log.Entries("k1")
	if err != nil || len(entries) != 1 {
		t.Fatalf("the download of the person is in the log: %+v, %v", entries, err)
	}
}

func TestReadCopy_Letter(t *testing.T) {
	t.Parallel()
	f, r := formFixture(t, SourceLetter)
	if _, err := f.s.FormCopy(adminCtx(), r.ID, LangEN, "a.admin", CopyData{Org: "Example Org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.TakeCopy("k1", r.ID); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("the person takes the copy of a letter: %v", err)
	}
	for range 2 {
		out, err := f.s.ReadCopy(adminCtx(), r.ID, "a.admin")
		if err != nil || !strings.Contains(string(out), "Copy of your data") {
			t.Fatalf("read: %v", err)
		}
	}
	entries, err := f.log.Entries("k1")
	if err != nil {
		t.Fatal(err)
	}
	downloads := 0
	for _, e := range entries {
		if e.Action == ActExport && slices.Equal(e.What, []string{ExportCopyDownload}) && e.By == "a.admin" && e.Request != nil {
			downloads++
		}
	}
	if downloads != 2 {
		t.Fatalf("downloads in the log: %d (%+v)", downloads, entries)
	}
	if kept, err := f.s.Request(r.ID); err != nil || kept.Copy != CopyReady {
		t.Fatalf("the copy of a letter is deleted by a download: %+v, %v", kept, err)
	}
}

func TestPruneCopies(t *testing.T) {
	t.Parallel()
	f, r := formFixture(t, SourceLetter)
	if _, err := f.s.FormCopy(adminCtx(), r.ID, LangEN, "a.admin", CopyData{}); err != nil {
		t.Fatal(err)
	}
	f2, r2 := formFixture(t, SourcePage)
	if _, err := f2.s.FormCopy(adminCtx(), r2.ID, LangEN, "a.admin", CopyData{}); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(7*24*time.Hour - time.Second)
	if n, err := f.s.PruneCopies(); err != nil || n != 0 {
		t.Fatalf("before the term: %d, %v", n, err)
	}
	f.now = f.now.Add(time.Second)
	if n, err := f.s.PruneCopies(); err != nil || n != 1 {
		t.Fatalf("at the term: %d, %v", n, err)
	}
	if kept, err := f.s.Request(r.ID); err != nil || kept.Copy != CopyExpired || kept.CopyUntil != nil {
		t.Fatalf("request: %+v, %v", kept, err)
	}
	if _, err := f.s.ReadCopy(adminCtx(), r.ID, "a.admin"); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("read after the term: %v", err)
	}
	// A download after the term finds the copy deleted, even before the
	// hourly pass.
	f2.now = f2.now.Add(8 * 24 * time.Hour)
	if _, err := f2.s.TakeCopy("k1", r2.ID); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("take after the term: %v", err)
	}
	if kept, err := f2.s.Request(r2.ID); err != nil || kept.Copy != CopyExpired {
		t.Fatalf("request: %+v, %v", kept, err)
	}
	for _, fx := range []*fixture{f, f2} {
		fx.ev.mu.Lock()
		found := false
		for _, e := range fx.ev.ev {
			if e.Event == events.DataDeleted && e.Data["rule"] == RuleCopyExpired && e.Data["count"] == 1 {
				found = true
			}
		}
		fx.ev.mu.Unlock()
		if !found {
			t.Errorf("no data_deleted for the expired copy: %v", fx.ev.kinds())
		}
	}
}
