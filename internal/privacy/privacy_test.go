package privacy

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

type sink struct {
	mu sync.Mutex
	ev []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ev = append(s.ev, e)
}

func (s *sink) kinds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.ev))
	for _, e := range s.ev {
		out = append(out, e.Event)
	}
	return out
}

type fixture struct {
	s     *Service
	log   *Log
	st    *store.Store
	ev    *sink
	now   time.Time
	basis Basis
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := make([]byte, store.HalfBytes), make([]byte, store.HalfBytes)
	if _, err := rand.Read(h1); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(h2); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	return st
}

func sampleBasis() Basis {
	return Basis{
		OrgName: "Example Org",
		Fields: []Field{{Attr: "givenName"}, {Attr: "sn"}, {Attr: "uid"}, {Attr: "mail"}, {Attr: "telephoneNumber"},
			{Attr: "mobile"}, {Attr: "objectClass"}, {Attr: "badgeTone", Labels: Lang{EN: "badge tone", UK: "колір перепустки"}}},
		Recipients: []Recipient{{Name: "Mail", Fields: []Field{{Attr: "uid"}, {Attr: "mail"}}}, {Name: "VPN", Fields: []Field{{Attr: "uid"}, {Attr: "memberOf"}}}},
		People:     3,
	}
}

func newFixture(t *testing.T, mode string) *fixture {
	t.Helper()
	f := &fixture{st: openStore(t), ev: &sink{}, now: time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC), basis: sampleBasis()}
	terms := config.DefaultPrivacy()
	terms.Contact, terms.ControllerAddress = "privacy@example.org", "1 Example Street, Example City"
	f.log = NewLog(f.st, func() time.Time { return f.now })
	s, err := New(Options{Store: f.st, Events: f.ev, Now: func() time.Time { return f.now }, Log: f.log,
		Basis: func(context.Context) (Basis, error) { return f.basis, nil }}, Config{Mode: mode, Terms: terms})
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
	return f
}

func TestNew_Refuses(t *testing.T) {
	t.Parallel()
	st := openStore(t)
	basis := func(context.Context) (Basis, error) { return Basis{}, nil }
	for _, tt := range []struct {
		name string
		o    Options
		c    Config
	}{
		{"no_store", Options{Basis: basis}, Config{Mode: ModeVault, Terms: config.DefaultPrivacy()}},
		{"no_basis", Options{Store: st}, Config{Mode: ModeVault, Terms: config.DefaultPrivacy()}},
		{"unknown_mode", Options{Store: st, Basis: basis}, Config{Mode: "mirror", Terms: config.DefaultPrivacy()}},
		{"bad_terms", Options{Store: st, Basis: basis}, Config{Mode: ModeVault, Terms: config.Privacy{GraceDays: 1}}},
	} {
		if _, err := New(tt.o, tt.c); err == nil {
			t.Errorf("%s: New accepted", tt.name)
		}
	}
	s, err := New(Options{Store: st, Basis: basis}, Config{Mode: ModeVault, Terms: config.DefaultPrivacy()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(Config{Mode: "mirror", Terms: config.DefaultPrivacy()}); err == nil {
		t.Error("Reload accepted an unknown mode")
	}
	if err := s.Reload(Config{Mode: ModeStandalone, Terms: config.DefaultPrivacy()}); err != nil || s.Mode() != ModeStandalone {
		t.Errorf("Reload: %v, mode %s", err, s.Mode())
	}
}

func TestTerms_StoreOverridesConfig(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	got, err := f.s.Terms()
	if err != nil || got.GraceDays != 30 || got.Contact != "privacy@example.org" {
		t.Fatalf("terms = %+v, %v", got, err)
	}
	name, contact := "Example Org LLC", "dpo@example.org"
	o := TermsOverride{ControllerName: &name, Contact: &contact, Days: map[string]int{"grace_days": 14, "change_notice_days": 30}}
	if err := f.s.SetTermsOverride(o); err != nil {
		t.Fatal(err)
	}
	got, _ = f.s.Terms()
	if got.ControllerName != name || got.Contact != contact || got.GraceDays != 14 || got.ChangeNoticeDays != 30 || got.MassGuard != 20 {
		t.Errorf("terms = %+v", got)
	}
	back, err := f.s.TermsOverride()
	if err != nil || *back.ControllerName != name || back.Days["grace_days"] != 14 {
		t.Errorf("override = %+v, %v", back, err)
	}
	if err := f.s.SetTermsOverride(TermsOverride{}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetTermsOverride(TermsOverride{}); err != nil {
		t.Errorf("second reset: %v", err)
	}
	if got, _ = f.s.Terms(); got.GraceDays != 30 || got.ControllerName != "" {
		t.Errorf("after reset = %+v", got)
	}
}

func TestTerms_Bounds(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	long := strings.Repeat("a", config.MaxPrivacyContact+1)
	ctl := "Example\tOrg"
	for _, o := range []TermsOverride{
		{Days: map[string]int{"grace_days": 6}},
		{Days: map[string]int{"grace_days": 91}},
		{Days: map[string]int{"change_notice_days": 0}},
		{Days: map[string]int{"copy_available_days": 31}},
		{Days: map[string]int{"login_history_days": 180}},
		{Days: map[string]int{"signin_history_days": 366}},
		{Days: map[string]int{"signin_history_days": -1}},
		{Days: map[string]int{"change_values_days": 3651}},
		{Contact: &long},
		{ControllerName: &ctl},
	} {
		if err := f.s.SetTermsOverride(o); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", o, err)
		}
	}
	// A stored value the bounds refuse is ignored, like a missing one.
	if err := f.st.Put(store.BucketPrivacy, keySettings, []byte(`{"days":{"grace_days":500,"mass_guard":5}}`)); err != nil {
		t.Fatal(err)
	}
	got, err := f.s.Terms()
	if err != nil || got.GraceDays != 30 || got.MassGuard != 5 {
		t.Errorf("terms = %+v, %v", got, err)
	}
	if err := f.st.Put(store.BucketPrivacy, keySettings, []byte(`{`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Terms(); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("damaged settings: %v", err)
	}
}

func TestDraft_Validated(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	saved, err := f.s.SetDraft(Texts{Intro: Lang{UK: "  Вступ\r\nдругий рядок  ", EN: "Intro"}})
	if err != nil || saved.Intro.UK != "Вступ\nдругий рядок" {
		t.Fatalf("draft = %+v, %v", saved, err)
	}
	for _, bad := range []Texts{
		{Where: Lang{EN: strings.Repeat("x", MaxText+1)}},
		{Abroad: Lang{UK: "a\x00b"}},
		{Intro: Lang{EN: "\xff"}},
	} {
		if _, err := f.s.SetDraft(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	st, err := f.s.Notice(context.Background())
	if err != nil || st.Draft.Intro.EN != "Intro" || st.Current != nil || st.Next != 1 || st.Stale {
		t.Errorf("state = %+v, %v", st, err)
	}
}

func TestPublish_VersionsAndStale(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeStandalone)
	if _, err := f.s.Current(); !errors.Is(err, ErrNoNotice) {
		t.Fatalf("current before publishing: %v", err)
	}
	if _, err := f.s.SetDraft(Texts{Where: Lang{UK: "На сервері організації.", EN: "On a server of the organization."}}); err != nil {
		t.Fatal(err)
	}
	v1, err := f.s.Publish(ctx, "alice", 1)
	if err != nil || v1.N != 1 || v1.By != "alice" || !v1.Published.Equal(f.now) {
		t.Fatalf("publish = %+v, %v", v1, err)
	}
	st, err := f.s.Notice(ctx)
	if err != nil || st.Stale || st.Current == nil || st.Current.N != 1 || st.Next != 2 || st.People != 3 {
		t.Fatalf("after publishing = %+v, %v", st, err)
	}

	// SPEC §27.2: a change of a setting an automatic section uses marks
	// the notice out of date (TESTING 136, 238).
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"grace_days": 45}}); err != nil {
		t.Fatal(err)
	}
	f.basis.Fields = append(f.basis.Fields, Field{Attr: "employeeNumber"})
	if _, err := f.s.SetDraft(Texts{Where: Lang{UK: "Інше місце.", EN: "Elsewhere."}}); err != nil {
		t.Fatal(err)
	}
	st, _ = f.s.Notice(ctx)
	if !st.Stale || !slices.Equal(st.Reasons, []string{ReasonFields, ReasonGrace, ReasonText}) {
		t.Errorf("reasons = %v (stale %v)", st.Reasons, st.Stale)
	}
	// Mass guard and the copy term are not in the notice.
	if err := f.s.SetTermsOverride(TermsOverride{Days: map[string]int{"grace_days": 45, "mass_guard": 3, "copy_available_days": 2}}); err != nil {
		t.Fatal(err)
	}
	if st2, _ := f.s.Notice(ctx); !slices.Equal(st2.Reasons, st.Reasons) {
		t.Errorf("reasons = %v, want %v", st2.Reasons, st.Reasons)
	}
	// The published version keeps its text and terms.
	v, err := f.s.Version(1)
	if err != nil || v.Inputs.GraceDays != 30 || !strings.Contains(docText(v.Doc(LangUK)), "30 днів") {
		t.Errorf("version 1 = %+v, %v", v, err)
	}

	f.now = f.now.Add(time.Hour)
	// A second click or another tab sends a number already used.
	if _, err := f.s.Publish(ctx, "bob", 1); !errors.Is(err, ErrOldVersion) {
		t.Errorf("publish of a used number: %v", err)
	}
	v2, err := f.s.Publish(ctx, "bob", 2)
	if err != nil || v2.N != 2 {
		t.Fatalf("second publish = %+v, %v", v2, err)
	}
	if st, _ = f.s.Notice(ctx); st.Stale || st.Current.N != 2 {
		t.Errorf("after the second version = %+v", st)
	}
	// Nothing changed: no version that repeats the one in force.
	if _, err := f.s.Publish(ctx, "bob", 3); !errors.Is(err, ErrUnchanged) {
		t.Errorf("publish without changes: %v", err)
	}
	list, err := f.s.Versions()
	if err != nil || len(list) != 2 || list[0].N != 2 || list[1].By != "alice" {
		t.Errorf("versions = %+v, %v", list, err)
	}
	if _, err := f.s.Version(9); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing version: %v", err)
	}
	if got := f.ev.kinds(); !slices.Equal(got, []string{events.NoticePublished, events.NoticePublished}) {
		t.Errorf("events = %v", got)
	}
}

// TestPublish_Incomplete: a notice says who processes the data (SPEC §47.4):
// without the name of the controller, its legal address or the contact no
// version is published, the state names what is missing, and the version in
// force stays.
func TestPublish_Incomplete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	full := TermsOverride{ControllerName: ptr("Example Org"), ControllerAddress: ptr("1 Example Street"), Contact: ptr("privacy@example.org")}
	for _, tc := range []struct {
		name string
		edit func(*TermsOverride)
		want []string
	}{
		{"name", func(o *TermsOverride) { o.ControllerName = nil }, []string{MissingController}},
		{"address", func(o *TermsOverride) { o.ControllerAddress = nil }, []string{MissingAddress}},
		{"contact", func(o *TermsOverride) { o.Contact = nil }, []string{MissingContact}},
		{"blank", func(o *TermsOverride) { o.ControllerAddress, o.Contact = ptr(" "), ptr("") }, []string{MissingAddress, MissingContact}},
		{"all", func(o *TermsOverride) { *o = TermsOverride{} }, []string{MissingController, MissingAddress, MissingContact}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, ModeVault)
			f.basis.OrgName = ""
			if err := f.s.Reload(Config{Mode: ModeVault, Terms: config.DefaultPrivacy()}); err != nil {
				t.Fatal(err)
			}
			for n := 1; n <= 2; n++ { // before the first version and after it
				o := full
				tc.edit(&o)
				if err := f.s.SetTermsOverride(o); err != nil {
					t.Fatal(err)
				}
				if st, err := f.s.Notice(ctx); err != nil || !slices.Equal(st.Missing, tc.want) {
					t.Fatalf("missing = %v, %v, want %v", st.Missing, err, tc.want)
				}
				_, err := f.s.Publish(ctx, "alice", n)
				var inc *IncompleteError
				if !errors.Is(err, ErrIncomplete) || !errors.As(err, &inc) || !slices.Equal(inc.Missing, tc.want) {
					t.Fatalf("publish %d = %v, want %v missing", n, err, tc.want)
				}
				for _, m := range tc.want {
					if !strings.Contains(err.Error(), "privacy."+m) {
						t.Errorf("the refusal does not name privacy.%s: %v", m, err)
					}
				}
				if v, err := f.s.Current(); n == 1 && !errors.Is(err, ErrNoNotice) || n == 2 && (err != nil || v.N != 1) {
					t.Errorf("in force = %+v, %v", v, err)
				}
				if n == 1 {
					if err := f.s.SetTermsOverride(full); err != nil {
						t.Fatal(err)
					}
					if st, err := f.s.Notice(ctx); err != nil || len(st.Missing) != 0 {
						t.Fatalf("missing with all three = %v, %v", st.Missing, err)
					}
					if _, err := f.s.Publish(ctx, "alice", 1); err != nil {
						t.Fatalf("publish with all three: %v", err)
					}
				}
			}
		})
	}
}

// TestPublish_OrgName: the name of the organization on the user page is the
// name of the controller while none is set.
func TestPublish_OrgName(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	if _, err := f.s.Publish(context.Background(), "alice", 1); err != nil {
		t.Fatal(err)
	}
	v, err := f.s.Current()
	if err != nil || v.Inputs.Controller != "Example Org" {
		t.Errorf("version = %+v, %v", v, err)
	}
}

func TestAcknowledge_Pending(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeVault)
	dan := Account{Key: "6461", Name: "dan"}
	if n, err := f.s.Pending(dan.Key); err != nil || n != 0 {
		t.Errorf("pending without a notice = %d, %v", n, err)
	}
	if err := f.s.Acknowledge(dan, 1); !errors.Is(err, ErrNoNotice) {
		t.Errorf("acknowledge without a notice: %v", err)
	}
	if _, err := f.s.Publish(ctx, "alice", 1); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.s.Pending(dan.Key); n != 1 {
		t.Errorf("pending = %d", n)
	}
	if err := f.s.Acknowledge(dan, 2); !errors.Is(err, ErrOldVersion) {
		t.Errorf("acknowledge of another version: %v", err)
	}
	if err := f.s.Acknowledge(Account{Name: "x"}, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("acknowledge without a key: %v", err)
	}
	for range 2 {
		if err := f.s.Acknowledge(dan, 1); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := f.s.Pending(dan.Key); n != 0 {
		t.Errorf("pending after reading = %d", n)
	}
	if st, _ := f.s.Notice(ctx); st.Read != 1 {
		t.Errorf("read = %d", st.Read)
	}
	// A new version asks again (TESTING 137).
	if _, err := f.s.SetDraft(Texts{Intro: Lang{EN: "New.", UK: "Нове."}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Publish(ctx, "alice", 2); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.s.Pending(dan.Key); n != 2 {
		t.Errorf("pending after a new version = %d", n)
	}
	if err := f.s.Acknowledge(dan, 1); !errors.Is(err, ErrOldVersion) {
		t.Errorf("acknowledge of the old version: %v", err)
	}
	var acks []events.Event
	for _, e := range f.ev.ev {
		if e.Event == events.NoticeAcknowledged {
			acks = append(acks, e)
		}
	}
	if len(acks) != 1 || acks[0].Data["account"] != "dan" || acks[0].Data["version"] != 1 || acks[0].Level != events.LevelLow {
		t.Errorf("acknowledgement events = %+v", acks)
	}
}

func TestAcksCSV(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeVault)
	if _, err := f.s.Publish(ctx, "alice", 1); err != nil {
		t.Fatal(err)
	}
	for _, a := range []Account{{"k1", "zoe"}, {"k2", "=cmd"}, {"k3", "dan"}} {
		if err := f.s.Acknowledge(a, 1); err != nil {
			t.Fatal(err)
		}
	}
	f.now = f.now.Add(24 * time.Hour)
	if _, err := f.s.SetDraft(Texts{Intro: Lang{EN: "New.", UK: "Нове."}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Publish(ctx, "alice", 2); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Acknowledge(Account{"k3", "dan"}, 2); err != nil {
		t.Fatal(err)
	}
	out, n, err := f.s.AcksCSV(WithActor(ctx, Actor{By: "alice", Role: "admin"}), AckFilter{Version: 1})
	want := "account,version,acknowledged_at\n'=cmd,1,2026-12-14T09:30:00Z\ndan,1,2026-12-14T09:30:00Z\nzoe,1,2026-12-14T09:30:00Z\n"
	if err != nil || n != 3 || string(out) != want {
		t.Errorf("by version = %d %q, %v", n, out, err)
	}
	out, n, err = f.s.AcksCSV(ctx, AckFilter{Account: "DAN"})
	if err != nil || n != 2 || !strings.HasSuffix(string(out), "dan,2,2026-12-15T09:30:00Z\n") {
		t.Errorf("by person = %d %q, %v", n, out, err)
	}
	// A renamed account is found by its key.
	out, n, err = f.s.AcksCSV(ctx, AckFilter{Account: "daniel", Key: "k3"})
	if err != nil || n != 2 {
		t.Errorf("by key = %d %q, %v", n, out, err)
	}
	for _, bad := range []AckFilter{{}, {Version: 1, Account: "dan"}} {
		if _, _, err := f.s.AcksCSV(ctx, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, _, err := f.s.AcksCSV(ctx, AckFilter{Version: 7}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing version: %v", err)
	}
	// Every export is in the log of each person in it (SPEC §27.6).
	for key, want := range map[string]int{"k1": 1, "k2": 1, "k3": 3} {
		e, err := f.log.Entries(key)
		if err != nil || len(e) != want {
			t.Fatalf("%s: %+v, %v", key, e, err)
		}
		// The entries share one time, so their order is not fixed.
		byAlice := 0
		for _, x := range e {
			if x.Action != ActExport || x.What[0] != ExportAcks || x.Purpose != PurposeRecords {
				t.Fatalf("%s: %+v", key, x)
			}
			if x.By == "alice" && x.Role == "admin" {
				byAlice++
			}
		}
		if byAlice != 1 {
			t.Fatalf("%s: %d exports by alice in %+v", key, byAlice, e)
		}
	}
}

// docText joins the visible text of a document.
func docText(d Doc) string {
	var b strings.Builder
	runs := func(rs []Run) {
		for _, r := range rs {
			b.WriteString(r.Text)
		}
		b.WriteString("\n")
	}
	blocks := func(bs []Block) {
		for _, bl := range bs {
			runs(bl.Para)
			for _, it := range bl.List {
				runs(it)
			}
		}
	}
	blocks(d.Intro)
	for _, s := range d.Sections {
		b.WriteString(s.Heading + "\n")
		blocks(s.Blocks)
	}
	return b.String()
}

func TestRender_Sections(t *testing.T) {
	t.Parallel()
	in := Inputs{Mode: ModeStandalone, Controller: "Example Org", Contact: "privacy@example.org",
		Fields: sampleBasis().Fields, Recipients: sampleBasis().Recipients, Linux: true,
		GraceDays: 30, AnonymiseAfterDays: 1095, ChangeNoticeDays: 7}
	texts := Texts{Intro: Lang{UK: "Перший абзац.\n\nДругий абзац.", EN: "Intro."}, Where: Lang{UK: "На сервері в Україні."}}
	uk, err := render(LangUK, in, texts)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(uk.Sections))
	for _, s := range uk.Sections {
		ids = append(ids, s.ID)
	}
	if want := []string{"who", "data", "source", "purpose", "automated", "recipients", "abroad", "terms", "where", "rights", "changes"}; !slices.Equal(ids, want) {
		t.Errorf("sections = %v", ids)
	}
	text := docText(uk)
	for _, want := range []string{
		"Перший абзац.\nДругий абзац.\n",
		"Хто обробляє\nExample Org\nПитання щодо ваших даних: privacy@example.org",
		"Імʼя, прізвище, імʼя користувача, електронна пошта, телефони, колір перепустки, дані входу на сервери Linux; стан доступу",
		"Від працівників, які ведуть облік, і з попередньої системи обліку організації.",
		"законний інтерес Example Org",
		"Mail: імʼя користувача, електронна пошта\nVPN: імʼя користувача, групи",
		"Не передаються.",
		"30 днів усе зберігається",
		"Через 3 роки після того",
		"На сервері в Україні.",
		"Поскаржитися до органу із захисту персональних даних або до суду.",
		"на сторінці облікового запису 7 днів буде про це рядок",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("uk notice lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "objectClass") {
		t.Error("objectClass is named as personal data")
	}
	// The contact is a code run of its own.
	who := uk.Sections[0].Blocks[1].Para
	if len(who) != 2 || !who[1].Code || who[1].Text != "privacy@example.org" {
		t.Errorf("who = %+v", who)
	}

	en, err := render(LangEN, Inputs{Mode: ModeVault, Controller: "Example Org", GraceDays: 21, AnonymiseAfterDays: 400, ChangeNoticeDays: 1}, Texts{Abroad: Lang{EN: "To a provider in the EU."}})
	if err != nil {
		t.Fatal(err)
	}
	text = docText(en)
	for _, want := range []string{"Who processes your data\nExample Org\nWhat data\n", "From the accounts kept by the IT service", "It is not given to work applications.",
		"To a provider in the EU.", "kept for 21 days", "400 days after the access", "You can send a request on the account page. ", "for 1 day."} {
		if !strings.Contains(text, want) {
			t.Errorf("en notice lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Where the data is kept") || len(en.Intro) != 0 {
		t.Error("an empty text of the administrator is shown")
	}
}

func TestPeriods_Ukrainian(t *testing.T) {
	t.Parallel()
	c, err := textsOf(LangUK)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]string{1: "1 день", 2: "2 дні", 5: "5 днів", 11: "11 днів", 21: "21 день", 22: "22 дні", 365: "1 рік", 730: "2 роки", 1825: "5 років", 366: "366 днів"} {
		if got := c.period(n); got != want {
			t.Errorf("period(%d) = %q, want %q", n, got, want)
		}
	}
	if c, _ := textsOf("de"); c.lang != LangEN {
		t.Errorf("unknown language = %s", c.lang)
	}
}

// TestTexts_Complete: both catalogs have the same keys and plural forms,
// and the same placeholders in each text.
func TestTexts_Complete(t *testing.T) {
	t.Parallel()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	en, uk := all[LangEN], all[LangUK]
	if !slices.Equal(en.keys(), uk.keys()) {
		t.Fatalf("keys differ:\nen %v\nuk %v", en.keys(), uk.keys())
	}
	holders := func(s string) []string {
		var out []string
		for _, part := range strings.Split(s, "{")[1:] {
			if i := strings.Index(part, "}"); i > 0 {
				out = append(out, part[:i])
			}
		}
		slices.Sort(out)
		return out
	}
	for k, v := range en.texts {
		if !slices.Equal(holders(v), holders(uk.texts[k])) {
			t.Errorf("%s: placeholders differ", k)
		}
		if strings.Contains(uk.texts[k], "'") {
			t.Errorf("%s: the Ukrainian text uses ' instead of ʼ", k)
		}
	}
	for k := range en.plurals {
		for _, f := range []string{"one", "few", "many", "other"} {
			if uk.plurals[k][f] == "" {
				t.Errorf("%s: the Ukrainian form %s is missing", k, f)
			}
		}
	}
	for _, bad := range []string{"x = 1", "[a]\nb = [1]", "[p]\nother = 1", "x ="} {
		if _, err := parseCatalog("en", []byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func ptr[T any](v T) *T { return &v }
