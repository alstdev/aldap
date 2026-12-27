package privacy

import (
	"context"
	"encoding/csv"
	"errors"
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
)

// sectionText is the text of a section of a notice, a line for every
// paragraph and item.
func sectionText(t *testing.T, d Doc, id string) string {
	t.Helper()
	for _, s := range d.Sections {
		if s.ID == id {
			return strings.Join(docLines(Doc{Sections: []Section{s}}), "\n")
		}
	}
	t.Fatalf("no section %q", id)
	return ""
}

// TestRender_Automated: the notice names only the locks that are on, what
// they use, how they end and the rights of the person (SPEC §47.3).
func TestRender_Automated(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		in         Inputs
		uk, en     []string
		ukNo, enNo []string
	}{
		{"none", Inputs{Contact: "c@example.org"},
			[]string{"Рішень про ваш доступ Insigno автоматично не ухвалює."}, []string{"makes no decisions"},
			[]string{"Блокування минає", "дата вашої", "c@example.org"}, []string{"wrong passwords", "last action", "c@example.org"}},
		{"failures", Inputs{Failures: true, Contact: "c@example.org"},
			[]string{"хибних паролів", "вашої IP-адреси", "Блокування минає саме", "пункти 12 і 13", "c@example.org"},
			[]string{"wrong passwords", "your IP address", "ends by itself", "items 12 and 13", "c@example.org"},
			[]string{"останньої дії"}, []string{"last action"}},
		{"inactivity", Inputs{Inactivity: true},
			[]string{"дата вашої останньої дії", "Повернути доступ", "пункти 12 і 13"},
			[]string{"date of your last action", "Get access back", "items 12 and 13"},
			[]string{"хибних паролів", "зверніться"}, []string{"wrong passwords", "write to"}},
		{"both", Inputs{Failures: true, Inactivity: true, Contact: "c@example.org"},
			[]string{"хибних паролів", "останньої дії"}, []string{"wrong passwords", "last action"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.in.Mode, tc.in.Controller = ModeVault, "Example Org"
			for lang, c := range map[string][2][]string{LangUK: {tc.uk, tc.ukNo}, LangEN: {tc.en, tc.enNo}} {
				d, err := render(lang, tc.in, Texts{})
				if err != nil {
					t.Fatal(err)
				}
				text := sectionText(t, d, "automated")
				for _, w := range c[0] {
					if !strings.Contains(text, w) {
						t.Errorf("%s lacks %q:\n%s", lang, w, text)
					}
				}
				for _, w := range c[1] {
					if strings.Contains(text, w) {
						t.Errorf("%s names %q:\n%s", lang, w, text)
					}
				}
			}
		})
	}
}

// TestRender_Events: the notice and the register name the sign-in history
// and the other events with their retention, and say so where none is kept
// (SPEC §47.3, §47.6).
func TestRender_Events(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeVault)
	for _, tc := range []struct {
		days                 int
		data, terms, registr bool
	}{{365, true, true, true}, {30, true, true, true}, {0, false, false, false}} {
		terms := config.DefaultPrivacy()
		terms.Contact, terms.ControllerAddress = "privacy@example.org", "1 Example Street"
		terms.SigninHistoryDays = tc.days
		if err := f.s.Reload(Config{Mode: ModeVault, Terms: terms}); err != nil {
			t.Fatal(err)
		}
		in, _, err := f.s.inputs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reg, err := f.s.ExportRegister(ctx, LangUK, sampleAdmins, "root")
		if err != nil {
			t.Fatal(err)
		}
		d, err := render(LangUK, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		data, kept := sectionText(t, d, "data"), sectionText(t, d, "terms")
		c, err := textsOf(LangUK)
		if err != nil {
			t.Fatal(err)
		}
		period := c.period(tc.days)
		if got := strings.Contains(data, "Історія входів та інші події про вас: час, застосунок, IP-адреса, результат і причина відмови") && strings.Contains(data, "Зберігається "+period); got != tc.data {
			t.Errorf("%d days, data:\n%s", tc.days, data)
		}
		if got := strings.Contains(data, "Історії входів Insigno не зберігає."); got == tc.data {
			t.Errorf("%d days, data:\n%s", tc.days, data)
		}
		if got := strings.Contains(kept, "Історія входів та інші події про вас — "+period); got != tc.terms {
			t.Errorf("%d days, terms:\n%s", tc.days, kept)
		}
		if got := strings.Contains(string(reg), "Історія входів та інші події: обліковий запис"); got != tc.registr {
			t.Errorf("%d days, register:\n%s", tc.days, reg)
		}
		if !strings.Contains(string(reg), "Юридична адреса: 1 Example Street") {
			t.Errorf("the register lacks the address:\n%s", reg)
		}
		if !strings.Contains(data, "Власний пристрій обробляється так само") {
			t.Errorf("no line about own devices:\n%s", data)
		}
	}
}

// TestNotice_StaleReasons: a changed address, retention of the events or
// lock makes the version in force out of date and names why.
func TestNotice_StaleReasons(t *testing.T) {
	t.Parallel()
	base := Inputs{Controller: "Example Org", Address: "1 Example Street", Contact: "c", EventDays: 365, Failures: true}
	for reason, edit := range map[string]func(*Inputs){
		ReasonAddress: func(in *Inputs) { in.Address = "2 Example Street" },
		ReasonEvents:  func(in *Inputs) { in.EventDays = 90 },
		ReasonLocks:   func(in *Inputs) { in.Inactivity = true },
	} {
		b := base
		edit(&b)
		if got := changed(base, b); !slices.Equal(got, []string{reason}) {
			t.Errorf("reasons = %v, want %s", got, reason)
		}
	}
	b := base
	b.Failures = false
	if got := changed(base, b); !slices.Equal(got, []string{ReasonLocks}) {
		t.Errorf("reasons = %v, want %s", got, ReasonLocks)
	}
}

// TestUnread: the people with access who have not read the version in force
// (SPEC §47.7): nobody before the first one, everyone again after a new one;
// the export writes an entry of the log about each of them.
func TestUnread(t *testing.T) {
	t.Parallel()
	ctx := WithActor(context.Background(), Actor{By: "root", Role: "admin"})
	f := newFixture(t, ModeVault)
	people := []Reader{{Key: "carol", Account: "carol", Name: "Carol"}, {Key: "alice", Account: "Alice", Name: "=1+1"}, {Key: "bob", Account: "bob"}}
	names := func(want ...string) {
		t.Helper()
		list, err := f.s.Unread(people)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]string, 0, len(list))
		for _, r := range list {
			got = append(got, r.Account)
		}
		if !slices.Equal(got, want) {
			t.Errorf("unread = %v, want %v", got, want)
		}
	}
	names()
	if _, _, err := f.s.UnreadCSV(ctx, people); !errors.Is(err, ErrNoNotice) {
		t.Errorf("export without a version: %v", err)
	}
	if _, err := f.s.Publish(ctx, "root", 1); err != nil {
		t.Fatal(err)
	}
	names("Alice", "bob", "carol")
	if err := f.s.Acknowledge(Account{Key: "bob", Name: "bob"}, 1); err != nil {
		t.Fatal(err)
	}
	names("Alice", "carol")

	raw, n, err := f.s.UnreadCSV(ctx, people)
	if err != nil || n != 2 {
		t.Fatalf("export = %d, %v", n, err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{"account", "name"}, {"Alice", "'=1+1"}, {"carol", "Carol"}}; !slices.EqualFunc(rows, want, slices.Equal[[]string]) {
		t.Errorf("rows = %q", rows)
	}
	for key, want := range map[string]int{"alice": 1, "carol": 1, "bob": 0} {
		list, err := f.log.Entries(key)
		if err != nil {
			t.Fatal(err)
		}
		got := 0
		for _, e := range list {
			if e.Action == ActExport && slices.Equal(e.What, []string{ExportUnread}) && e.By == "root" {
				got++
			}
		}
		if got != want {
			t.Errorf("%s: %d entries of the export, want %d", key, got, want)
		}
	}

	// A new version is read anew.
	if err := f.s.SetTermsOverride(TermsOverride{ControllerAddress: ptr("2 Example Street")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Publish(ctx, "root", 2); err != nil {
		t.Fatal(err)
	}
	names("Alice", "bob", "carol")
}

// TestNoticeFile: the file for people who cannot sign in to the user page is
// the version in force in one language, without scripts and outside
// addresses, also when the settings changed since (SPEC §47.4).
func TestNoticeFile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, ModeVault)
	f.basis.OrgName = "<b>Example & Org</b>"
	if _, _, err := f.s.NoticeFile(LangUK); !errors.Is(err, ErrNoNotice) {
		t.Errorf("file without a version: %v", err)
	}
	if _, err := f.s.Publish(ctx, "root", 1); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetTermsOverride(TermsOverride{ControllerAddress: ptr("2 Example Street")}); err != nil {
		t.Fatal(err)
	}
	for lang, want := range map[string][]string{
		LangUK: {`<html lang="uk">`, "<h1>Повідомлення про обробку даних</h1>", "<p>Версія 1 від 14 груд. 2026</p>", "<h2>Хто обробляє</h2>", "Адреса: 1 Example Street"},
		LangEN: {`<html lang="en">`, "<h1>Data processing notice</h1>", "<p>Version 1 of 14 Dec 2026</p>", "<h2>Automated decisions</h2>", "Address: 1 Example Street"},
	} {
		raw, n, err := f.s.NoticeFile(lang)
		if err != nil || n != 1 {
			t.Fatalf("%s: version %d, %v", lang, n, err)
		}
		text := string(raw)
		for _, w := range append(want, "&lt;b&gt;Example &amp; Org&lt;/b&gt;", "privacy@example.org") {
			if !strings.Contains(text, w) {
				t.Errorf("%s lacks %q:\n%s", lang, w, text)
			}
		}
		for _, w := range []string{"<script", "<style", "http:", "https:", "src=", "2 Example Street", "<b>"} {
			if strings.Contains(text, w) {
				t.Errorf("%s has %q", lang, w)
			}
		}
	}
	for _, lang := range []string{"", "de"} {
		if _, _, err := f.s.NoticeFile(lang); !errors.Is(err, ErrInvalid) {
			t.Errorf("language %q: %v", lang, err)
		}
	}
}
