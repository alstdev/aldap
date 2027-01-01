package privacy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var sampleAdmins = RegisterBasis{Admins: []RegisterAdmin{
	{Account: "olena.koval", Role: RoleOperator}, {Account: "anna_admin", Role: RoleAdmin}, {Account: "v.viewer", Role: "auditor"},
	{Account: "rescue", Role: RoleEmergency},
}}

// TestRegister_FromSettings: the register follows the settings, lists the
// log with its procedure and the administrators with roles (TESTING 150,
// 240).
func TestRegister_FromSettings(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	f.basis.Linux = true
	o := TermsOverride{ControllerName: ptr("Example *Org*"), Days: map[string]int{"grace_days": 14, "breach_log_days": 730}}
	if err := f.s.SetTermsOverride(o); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SetDraft(Texts{Abroad: Lang{EN: "To Example Cloud\nin the EU.", UK: "До Example Cloud у ЄС."}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		lang string
		want []string
	}{
		{LangUK, []string{
			"# Реєстр обробки персональних даних", "Складено 14 груд. 2026",
			"- Назва: Example \\*Org\\*", "- Контакт із питань персональних даних: privacy@example.org",
			"законний інтерес Example \\*Org\\*", "Люди з обліковими записами власного каталогу.", "Облікових записів на 14 груд. 2026: 3.",
			"Імʼя, прізвище, імʼя користувача, електронна пошта, телефони, колір перепустки, дані входу на сервери Linux",
			"**Джерело.** Від працівників", "- Mail: імʼя користувача, електронна пошта",
			"**Передача за межі країни.**\n\nДо Example Cloud у ЄС.",
			"14 днів усе зберігається", "Через 3 роки після того", "Підготовлена копія даних — 7 днів", "до кінця наступного року після року запису",
			"Записи про інциденти з даними — 2 роки після закриття",
			"слугують техпідтримці й розслідуванню інцидентів безпеки", "- Історія входів та інші події — 1 рік.", "Журнал змін налаштувань", "- Значення налаштувань до і після зміни — 90 днів.", "вибірка історії входів людини",
			"## Журнал дій з персональними даними", "змінити чи видалити запис не можна", "без імені працівника",
			"- anna\\_admin — Адміністратор\n- olena.koval — Оператор\n- rescue — Аварійний адміністратор із правами адміністратора\n- v.viewer — Переглядач",
			"## Заходи захисту", "AES-256-GCM", "вимкнути 2FA не можна", "Організаційні заходи",
		}},
		{LangEN, []string{
			"# Register of personal data processing", "Made on 14 Dec 2026", "- Name: Example \\*Org\\*",
			"**Transfer abroad.**\n\nTo Example Cloud\n\nin the EU.", "everything is kept for 14 days", "2 years after the breach is closed",
			"serve support and the investigation of security incidents", "- The sign-in history and the other events: 1 year.", "- The login names of a person, former ones included,", "- The values of settings before and after a change: 90 days.",
			"- anna\\_admin: Administrator", "- rescue: Emergency administrator with the rights of an Administrator", "## Log of actions with personal data", "## Security measures",
		}},
	} {
		doc, err := f.s.ExportRegister(ctx, c.lang, sampleAdmins, "anna_admin")
		if err != nil {
			t.Fatal(err)
		}
		text := string(doc)
		for _, w := range c.want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: no %q in\n%s", c.lang, w, text)
			}
		}
		if strings.Contains(text, "⟦") {
			t.Errorf("%s: a text is missing:\n%s", c.lang, text)
		}
		// The notification channels receive no personal data (SPEC §3.4):
		// they are not recipients.
		for _, w := range []string{"Канали сповіщень", "Notification channels", "telegram"} {
			if strings.Contains(text, w) {
				t.Errorf("%s: %q among the recipients:\n%s", c.lang, w, text)
			}
		}
	}
	exp, err := f.s.RegisterExported()
	if err != nil || exp == nil || exp.By != "anna_admin" || !exp.At.Equal(f.now) {
		t.Fatalf("export = %+v, %v", exp, err)
	}
	if _, err := f.s.ExportRegister(ctx, "de", sampleAdmins, "a"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("language: %v", err)
	}
}

func TestRegister_Bare(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	f.basis = Basis{People: -1}
	if err := f.s.SetTermsOverride(TermsOverride{Contact: ptr(""), Days: map[string]int{"signin_history_days": 0, "change_values_days": 0}}); err != nil {
		t.Fatal(err)
	}
	doc, err := f.s.ExportRegister(context.Background(), LangUK, RegisterBasis{}, "a")
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	for _, w := range []string{
		"Назву володільця не задано.", "Контакт із питань персональних даних не задано.", "вибірок профілів застосунків",
		"Робочим застосункам не передаються.", "**Передача за межі країни.** Не передаються.", "Адміністраторів адмінпанелі немає.",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in\n%s", w, text)
		}
	}
	if strings.Contains(text, "Облікових записів на") || strings.Contains(text, "Канали сповіщень") || strings.Contains(text, "Історія входів") || strings.Contains(text, "Журнал змін налаштувань") {
		t.Errorf("unknown count, channels or a sign-in history not kept shown:\n%s", text)
	}
}

func TestMarkdown_Escape(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a_b*c":            `a\_b\*c`,
		"[x](javascript:)": `\[x\](javascript:)`,
		"<b>#1|~`":         "\\<b\\>\\#1\\|\\~\\`",
		"two\nlines":       "two lines",
		`back\slash`:       `back\\slash`,
	} {
		if got := md(in); got != want {
			t.Errorf("md(%q) = %q, want %q", in, got, want)
		}
	}
	if got := mdBlock(" one \r\n\n two*\n"); got != "one\n\ntwo\\*" {
		t.Errorf("mdBlock = %q", got)
	}
}

func TestCompliance_Gaps(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeStandalone)
	ctx := context.Background()
	f.basis.OrgName = ""
	if err := f.s.SetTermsOverride(TermsOverride{ControllerAddress: ptr(""), Contact: ptr("")}); err != nil {
		t.Fatal(err)
	}
	items := func(cb ComplianceBasis) map[string]ComplianceItem {
		t.Helper()
		list, err := f.s.Compliance(ctx, cb)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]ComplianceItem{}
		order := make([]string, 0, len(list))
		for _, it := range list {
			out[it.ID] = it
			order = append(order, it.ID)
		}
		want := []string{CheckController, CheckNotice, CheckTerms, CheckBreached, CheckRegister, CheckRequests, CheckBackup, CheckBreaches, CheckRecipients, CheckRead, CheckLogs}
		if strings.Join(order, ",") != strings.Join(want, ",") {
			t.Fatalf("order = %v", order)
		}
		return out
	}

	// Everything open: nothing set, nothing published, no list, no export,
	// no mark.
	readers := []Reader{{Key: "alice", Account: "alice"}, {Key: "bob", Account: "bob"}}
	got := items(ComplianceBasis{Closed: 2, Readers: readers})
	for id, state := range map[string]string{
		CheckController: StateAction, CheckNotice: StateAction, CheckTerms: StateDone, CheckBreached: StateAction,
		CheckRegister: StateAction, CheckRequests: StateDone, CheckBackup: StateUnmarked, CheckBreaches: StateDone,
		CheckRecipients: StateAction, CheckRead: StateAction, CheckLogs: StateAction,
	} {
		if got[id].State != state {
			t.Errorf("%s = %s, want %s", id, got[id].State, state)
		}
	}
	if m := got[CheckController].Missing; strings.Join(m, ",") != "controller_name,controller_address,contact" {
		t.Errorf("missing = %v", m)
	}
	// Nobody has a version to read before the first one.
	if got[CheckRecipients].Closed != 2 || got[CheckRead].Published || got[CheckRead].Unread != 0 {
		t.Errorf("recipients = %+v, read = %+v", got[CheckRecipients], got[CheckRead])
	}
	if got[CheckNotice].Published || got[CheckRegister].Exported != nil || got[CheckTerms].Terms["grace_days"] != 30 {
		t.Errorf("items = %+v", got)
	}

	// Filled in: the notice is published, the register exported, the
	// backup marked.
	if err := f.s.SetTermsOverride(TermsOverride{ControllerName: ptr("Example Org")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Publish(ctx, "anna", 1); err != nil {
		t.Fatal(err)
	}
	cb := ComplianceBasis{RegisterBasis: sampleAdmins, BreachedCheck: true, Forwarded: true}
	if _, err := f.s.ExportRegister(ctx, LangEN, sampleAdmins, "anna"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.MarkBackup("anna"); err != nil {
		t.Fatal(err)
	}
	cb.Readers = readers
	if err := f.s.Acknowledge(Account{Key: "alice", Name: "alice"}, 1); err != nil {
		t.Fatal(err)
	}
	if got = items(cb); got[CheckRead].State != StateAction || got[CheckRead].Unread != 1 || !got[CheckRead].Published {
		t.Errorf("one of two read it: %+v", got[CheckRead])
	}
	if err := f.s.Acknowledge(Account{Key: "bob", Name: "bob"}, 1); err != nil {
		t.Fatal(err)
	}
	got = items(cb)
	for id, it := range got {
		if it.State != StateDone {
			t.Errorf("%s = %+v", id, it)
		}
	}
	for _, c := range []struct {
		short, forwarded bool
		want             string
	}{{true, true, "short_term"}, {true, false, "short_term,no_receiver"}, {false, false, "no_receiver"}} {
		it := items(ComplianceBasis{RegisterBasis: sampleAdmins, ShortLogs: c.short, Forwarded: c.forwarded})[CheckLogs]
		if it.State != StateAction || strings.Join(it.Reasons, ",") != c.want {
			t.Errorf("short = %v, forwarded = %v: %+v, want %s", c.short, c.forwarded, it, c.want)
		}
	}
	if m := got[CheckBackup].Marked; m == nil || m.By != "anna" || !m.At.Equal(f.now) {
		t.Errorf("mark = %+v", m)
	}

	// A change of the settings makes the notice and the register out of
	// date; another administrator makes the register out of date.
	if err := f.s.SetTermsOverride(TermsOverride{ControllerName: ptr("Example Org"), Days: map[string]int{"grace_days": 20}}); err != nil {
		t.Fatal(err)
	}
	got = items(cb)
	if got[CheckNotice].State != StateAction || strings.Join(got[CheckNotice].Reasons, ",") != ReasonGrace ||
		got[CheckRegister].State != StateAction || got[CheckRegister].Exported == nil {
		t.Errorf("after a change: %+v", got)
	}
	if _, err := f.s.ExportRegister(ctx, LangUK, sampleAdmins, "anna"); err != nil {
		t.Fatal(err)
	}
	if items(cb)[CheckRegister].State != StateDone {
		t.Error("the register in another language is the same register")
	}
	more := ComplianceBasis{RegisterBasis: RegisterBasis{Admins: append(sampleAdmins.Admins[:3:3], RegisterAdmin{Account: "new", Role: RoleViewer})}, BreachedCheck: true}
	if items(more)[CheckRegister].State != StateAction {
		t.Error("a new administrator does not make the register out of date")
	}
}

func TestCompliance_RequestsAndBreaches(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	ctx := context.Background()
	cb := ComplianceBasis{BreachedCheck: true}
	// Monday 7 December 2026: consider by 21 December, fulfill by 6
	// January.
	f.now = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	for _, k := range []string{"k1", "k2"} {
		if _, err := f.s.CreateRequest(NewRequest{Key: k, Account: k, Type: ReqCopy, Source: SourcePage}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := f.s.CreateBreach(sampleFacts(f.now.Add(-time.Hour)), "a")
	if err != nil {
		t.Fatal(err)
	}
	item := func(id string) ComplianceItem {
		t.Helper()
		list, err := f.s.Compliance(ctx, cb)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range list {
			if it.ID == id {
				return it
			}
		}
		t.Fatalf("no %s", id)
		return ComplianceItem{}
	}
	for _, c := range []struct {
		now  time.Time
		want string
	}{
		{time.Date(2026, 12, 16, 23, 0, 0, 0, time.UTC), ""},
		{time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC), "consider 2 2026-12-21 false"},
		{time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), "consider 2 2026-12-21 true"},
	} {
		f.now = c.now
		it := item(CheckRequests)
		got := make([]string, 0, len(it.Requests))
		for _, r := range it.Requests {
			got = append(got, strings.Join([]string{r.Term, strconv.Itoa(r.Count), r.Date, strconv.FormatBool(r.Late)}, " "))
		}
		if strings.Join(got, ";") != c.want || (it.State == StateAction) != (c.want != "") {
			t.Fatalf("%s: requests = %v (%s), want %q", c.now, got, it.State, c.want)
		}
	}
	// The countdown of the breach ended on 10 December.
	if it := item(CheckBreaches); it.State != StateAction || it.Overdue != 1 {
		t.Fatalf("breaches = %+v", it)
	}
	if _, err := f.s.CloseBreach(b.ID, "done", "a"); err != nil {
		t.Fatal(err)
	}
	if it := item(CheckBreaches); it.State != StateDone || it.Overdue != 0 {
		t.Fatalf("closed breach = %+v", it)
	}
}

// TestRegister_DisabledAccounts: an application that also gets the
// accounts disabled in the directory says so in the register, and the
// register exported before is no longer current (SPEC §32.3, §27.7).
func TestRegister_DisabledAccounts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	ctx := context.Background()
	if _, err := f.s.ExportRegister(ctx, LangEN, sampleAdmins, "anna_admin"); err != nil {
		t.Fatal(err)
	}
	f.basis.Recipients[1].Disabled = true
	for lang, want := range map[string]string{
		LangEN: "- VPN: user name, groups; also of the accounts that are disabled in the directory",
		LangUK: "- VPN: імʼя користувача, групи; також облікових записів, вимкнених у каталозі",
	} {
		doc, err := f.s.ExportRegister(ctx, lang, sampleAdmins, "anna_admin")
		if err != nil {
			t.Fatal(err)
		}
		if text := string(doc); !strings.Contains(text, want) || strings.Count(text, "disabled in the directory")+strings.Count(text, "вимкнених у каталозі") != 1 {
			t.Errorf("%s: no %q once in\n%s", lang, want, text)
		}
	}
}

// SPEC §31.7: with passwords of applications the notice and the register
// name them among the data of authentication, and turning them on makes a
// published notice out of date.
func TestNotice_AppPasswords(t *testing.T) {
	t.Parallel()
	in := Inputs{Mode: ModeVault, Controller: "Example Org", Fields: sampleBasis().Fields, AppPasswords: true}
	for _, c := range []struct{ lang, want string }{
		{LangEN, "passwords of applications with the dates they were set and last used; the state of access"},
		{LangUK, "паролі застосунків із датами встановлення й останнього входу; стан доступу"},
	} {
		doc, err := render(c.lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		if text := docText(doc); !strings.Contains(text, c.want) {
			t.Errorf("%s notice lacks %q:\n%s", c.lang, c.want, text)
		}
		reg, err := renderRegister(c.lang, &registerInputs{Notice: in, People: -1}, copyDay(2026, 12, 14))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(reg), c.want) {
			t.Errorf("%s register lacks %q:\n%s", c.lang, c.want, reg)
		}
	}
	off := in
	off.AppPasswords = false
	if got := changed(off, in); !slices.Contains(got, ReasonFields) {
		t.Errorf("changed = %v, want %s", got, ReasonFields)
	}
	doc, err := render(LangEN, off, Texts{})
	if err != nil {
		t.Fatal(err)
	}
	if text := docText(doc); strings.Contains(text, "passwords of applications") {
		t.Errorf("a notice without them names them:\n%s", text)
	}
}

// SPEC §31.9: a token of an external notification system (passwords:read)
// is a recipient of the notice and the register, and granting one makes a
// published notice out of date.
func TestNotice_Notifiers(t *testing.T) {
	t.Parallel()
	in := Inputs{Mode: ModeVault, Controller: "Example Org", Fields: sampleBasis().Fields, Notifiers: []string{"reminders"}}
	for _, c := range []struct{ lang, notice, register string }{
		{LangEN, "The external notification system «reminders» receives the login name", "External notification system «reminders»: login name"},
		{LangUK, "Зовнішня система сповіщень «reminders» отримує імʼя входу", "Зовнішня система сповіщень «reminders»: імʼя входу"},
	} {
		doc, err := render(c.lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		if text := docText(doc); !strings.Contains(text, c.notice) {
			t.Errorf("%s notice lacks %q:\n%s", c.lang, c.notice, text)
		}
		reg, err := renderRegister(c.lang, &registerInputs{Notice: in, People: -1}, copyDay(2026, 12, 19))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(reg), c.register) {
			t.Errorf("%s register lacks %q:\n%s", c.lang, c.register, reg)
		}
	}
	off := in
	off.Notifiers = nil
	if got := changed(off, in); !slices.Contains(got, ReasonRecipients) {
		t.Errorf("changed = %v, want %s", got, ReasonRecipients)
	}
	doc, err := render(LangEN, off, Texts{})
	if err != nil {
		t.Fatal(err)
	}
	if text := docText(doc); strings.Contains(text, "notification system") {
		t.Errorf("a notice without a token names one:\n%s", text)
	}
}
