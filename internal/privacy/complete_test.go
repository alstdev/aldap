package privacy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// dataRow says where people read about a kind of records of the store: the
// texts of the notice, of the register of processing and of the copy of data
// (SPEC §47.3).
type dataRow struct{ notice, register, copy string }

// peopleData are the buckets with data of people. A bucket added to the
// store stands here or in noPeopleData.
var peopleData = map[string]dataRow{
	"blocks":            {"notice.data_own", "notice.data_own", "copy.blocks"},
	"admins":            {"notice.data_admin", "register.data_admin", "copy.role"},
	"passwords":         {"notice.data_text", "notice.data_text", "copy.password"},
	"links":             {"notice.data_own", "notice.data_own", "copy.action.link_password"},
	"totp":              {"notice.data_own", "notice.data_own", "copy.totp"},
	"settings":          {"notice.terms_logins", "register.terms_logins", "copy.signins_names"}, // whose a record key is
	"web_counters":      {"notice.automated_failures", "register.terms_grace", "copy.signins_text"},
	"privacy":           {"notice.data_admin", "register.data_admin", "copy.admin_actions_text"}, // who published a version
	"notice_acks":       {"notice.purpose_text", "register.data_acks", "copy.acks"},
	"privacy_log":       {"notice.terms_log", "register.log_what", "copy.log"},
	"data_requests":     {"notice.terms_log", "register.terms_log", "copy.requests"},
	"data_copies":       {"notice.terms_copy", "register.terms_copy", "copy.result.this"},
	"planned_deletion":  {"notice.terms_anonymise", "register.terms_anonymise", "copy.access_state"},
	"console_passwords": {"notice.data_admin", "register.data_admin", "copy.console_password"},
	"console_links":     {"notice.data_admin", "register.data_admin", "copy.action.link_console"},
	"activity":          {"notice.data_own", "notice.data_own", "copy.last_action"},
	"access_lost":       {"notice.terms_grace", "register.terms_grace", "copy.access_state"},
	"console_apps":      {"notice.data_admin", "register.data_admin", "copy.admin_actions_text"}, // who changed an application
	"app_passwords":     {"field.app_passwords", "field.app_passwords", "copy.app_password"},
	"console_config":    {"notice.data_admin", "register.data_admin", "copy.admin_actions_text"}, // the drafts
	"inactivity":        {"notice.automated_inactivity", "notice.data_own", "copy.app_last"},
	"signin_history":    {"notice.data_events", "register.data_events", "copy.signins_text"},
	"totp_links":        {"notice.data_own", "notice.data_own", "copy.action.link_totp"},
	"browsers":          {"notice.data_browsers", "register.data_browsers", "copy.browsers_text"},
	"systems":           {"notice.recipients_system_paired", "register.data_systems", "copy.systems_text"},
	"change_values":     {"notice.data_admin", "register.terms_change_values", "copy.admin_actions_text"}, // who changed a setting
	"logins":            {"notice.terms_logins", "register.terms_logins", "copy.signins_names"},
	"name_held":         {"notice.automated_names", "register.terms_names", "copy.held_since"},
	"link_only":         {"notice.data_own", "register.terms_names", "copy.link_only_text"},
	"replica":           {"notice.data_text", "notice.data_text", "copy.record"},
	"dir_entries":       {"notice.data_text", "notice.data_text", "copy.record"},
	"dir_history":       {"notice.terms_log", "register.terms_log", "copy.log_text"},
	"dir_values":        {"notice.terms_values", "register.terms_person_values", "copy.values_text"},
}

// noPeopleData are the buckets without data of people, with the reason.
var noPeopleData = map[string]string{
	"privacy_chain":    "hashes and numbers of the entries of privacy_log",
	"signin_chain":     "hashes and numbers of the records of signin_history",
	"values_chain":     "hashes and numbers of the records of change_values",
	"dir_chain":        "hashes and numbers of the records of dir_history",
	"dir_values_chain": "hashes and numbers of the records of dir_values",
	"dir_meta":         "the fields of the directory, its counters and the ids of deleted entries",
	"dir_header":       "the store the file belongs to and its format",
}

// storeBuckets reads the buckets out of the constants of internal/store.
func storeBuckets(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "store", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range tree.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, sp := range g.Specs {
				v, ok := sp.(*ast.ValueSpec)
				if !ok || len(v.Values) != 1 || !strings.HasPrefix(strings.ToLower(v.Names[0].Name), "bucket") {
					continue
				}
				if l, ok := v.Values[0].(*ast.BasicLit); ok && l.Kind == token.STRING {
					name, err := strconv.Unquote(l.Value)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, name)
				}
			}
		}
	}
	return out
}

var textPlace = regexp.MustCompile(`\{[a-z_]+\}`)

// lacks returns the part of the text key that page does not have; "" when it
// has all of them.
func lacks(t *testing.T, c *catalog, page, key string) string {
	t.Helper()
	parts, letters := textPlace.Split(c.t(key), -1), 0
	for _, p := range parts {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		letters += len(p)
		if !strings.Contains(page, p) && !strings.Contains(page, upperFirst(p)) {
			return p
		}
	}
	if letters < 5 {
		t.Fatalf("%s: the text %q has too few letters to look for", key, c.t(key))
	}
	return ""
}

// everything is a notice, a register and a copy with every part they may
// have, as people read them.
func everything(t *testing.T, lang string) (notice, register, copied string) {
	t.Helper()
	in, texts := mockupNotice(lang)
	in.Mode, in.AppPasswords, in.Linux, in.BackupDays, in.BrowserDays, in.EventDays, in.ValueDays = ModeStandalone, true, true, 14, 90, 365, 90
	in.Failures, in.Inactivity, in.Approvals, in.Names = true, true, true, true
	in.Systems = []System{{Name: "Phone", Fields: []string{SystemID}, Paired: true}}
	doc, err := render(lang, in, texts)
	if err != nil {
		t.Fatal(err)
	}
	now := copyDay(2026, 12, 16)
	reg, err := renderRegister(lang, &registerInputs{Notice: in, Copy: 7, Breach: 730, SigninDays: 365, ValuesDays: 90, People: 3, Admins: sampleAdmins.Admins}, now)
	if err != nil {
		t.Fatal(err)
	}
	d, this, reqs, acks := mockupCopy(lang)
	d.LastAction, d.ConsolePasswordSet, d.Role = &now, &now, RoleAdmin
	d.HeldSince, d.LinkOnly = &now, true
	d.AppUses = []CopyAppUse{{App: "Mail", Last: now}}
	d.AppPasswords = []CopyAppPassword{{App: "Mail", Set: now}}
	d.Systems = []CopySystem{{Name: "Phone", Fields: []string{SystemID}, Since: &now}}
	d.Logins, d.ValueDays = []string{"o.koval", "o.petrenko"}, 90
	d.Values = []CopyValue{{At: now, Attr: "title", To: []string{"Accountant"}}}
	for _, what := range []string{LinkPassword, LinkTOTP, LinkConsole} {
		d.Entries = append(d.Entries, LogEntry{Time: now, Action: ActLink, What: []string{what}, Purpose: PurposeAccount})
	}
	raw, err := renderCopy(lang, &d, this, reqs, acks, Doc{Lang: lang}, now)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(docLines(doc), "\n"), string(reg), strings.Join(copyLines(string(raw)), "\n")
}

// TestPeopleData_Named is TESTING.md 610: every bucket of the store either
// has no data of people, with the reason, or people read about it in the
// notice, in the register of processing and in the copy of their data, in
// both languages.
func TestPeopleData_Named(t *testing.T) {
	t.Parallel()
	buckets := storeBuckets(t)
	if len(buckets) < 30 {
		t.Fatalf("only %d buckets found", len(buckets))
	}
	for _, b := range buckets {
		_, data := peopleData[b]
		if reason := noPeopleData[b]; data == (reason != "") {
			t.Errorf("bucket %s: say in peopleData where people read about its data, or in noPeopleData why it has none", b)
		}
	}
	for _, b := range append(slices.Collect(maps.Keys(peopleData)), slices.Collect(maps.Keys(noPeopleData))...) {
		if !slices.Contains(buckets, b) {
			t.Errorf("%s is no bucket of the store", b)
		}
	}
	for _, lang := range []string{LangEN, LangUK} {
		c, err := textsOf(lang)
		if err != nil {
			t.Fatal(err)
		}
		notice, register, copied := everything(t, lang)
		for b, row := range peopleData {
			for _, x := range []struct{ doc, page, key string }{{"notice", notice, row.notice}, {"register", register, row.register}, {"copy of data", copied, row.copy}} {
				if part := lacks(t, c, x.page, x.key); part != "" {
					t.Errorf("%s: bucket %s: the %s lacks %q (%s)", lang, b, x.doc, part, x.key)
				}
			}
		}
	}
}

// TestCopy_Use: the copy says when the account and each application were last
// used and what is kept of an administrator; nothing of it where nothing is
// kept.
func TestCopy_Use(t *testing.T) {
	t.Parallel()
	d, this, reqs, acks := mockupCopy(LangEN)
	page := func() string {
		raw, err := renderCopy(LangEN, &d, this, reqs, acks, Doc{Lang: LangEN}, copyDay(2026, 12, 16))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(copyLines(string(raw)), "\n")
	}
	for _, s := range []string{"Last action", "Last sign-in to", "admin panel"} {
		if strings.Contains(page(), s) {
			t.Errorf("a copy without it says %q", s)
		}
	}
	last, set := time.Date(2026, 12, 14, 9, 0, 0, 0, time.Local), copyDay(2026, 11, 3)
	d.LastAction, d.AppUses = &last, []CopyAppUse{{App: "VPN", Last: copyDay(2026, 12, 10)}}
	d.Role, d.ConsolePasswordSet = RoleOperator, &set
	got := page()
	for _, want := range []string{"Last action with the account\n14 Dec 2026\nLast sign-in to VPN\n10 Dec 2026\n",
		"Role in the admin panel\nOperator\nActions in the admin panel\nRecorded with your name. The contact for personal data questions gives you these records.\nPassword of the admin panel changed\n3 Nov 2026\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the copy lacks %q:\n%s", want, got)
		}
	}
}
