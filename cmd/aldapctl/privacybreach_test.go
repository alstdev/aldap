package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// cliAdmins are the administrators of the console in the register of the
// tests.
var cliAdmins = privacy.RegisterBasis{Admins: []privacy.RegisterAdmin{{Account: "anna.admin", Role: privacy.RoleAdmin}}}

func (p *cliPrivacy) Breaches(context.Context) (api.Breaches, error) {
	all, err := p.s.Breaches()
	if all == nil {
		all = []privacy.Breach{}
	}
	return api.Breaches{Items: all}, err
}

func (p *cliPrivacy) Breach(_ context.Context, id string) (privacy.Breach, error) {
	return p.s.Breach(id)
}

func (p *cliPrivacy) CreateBreach(_ context.Context, f privacy.BreachFacts, by string) (privacy.Breach, error) {
	return p.s.CreateBreach(f, by)
}

func (p *cliPrivacy) PatchBreach(_ context.Context, id string, in api.BreachPatch, by string) (privacy.Breach, error) {
	return p.s.PatchBreach(id, in.BreachEdit, in.Summary, by)
}

func (p *cliPrivacy) Register(ctx context.Context, lang, by string) ([]byte, error) {
	return p.s.ExportRegister(ctx, lang, cliAdmins, by)
}

func (p *cliPrivacy) Recipients(context.Context) (api.Recipients, error) { return cliRecipients, nil }

func (p *cliPrivacy) Compliance(ctx context.Context) (api.Compliance, error) {
	items, err := p.s.Compliance(ctx, privacy.ComplianceBasis{RegisterBasis: cliAdmins, BreachedCheck: true, Closed: 2, Readers: cliReaders})
	return api.Compliance{Items: items}, err
}

func (p *cliPrivacy) MarkBackup(_ context.Context, by string) (privacy.Mark, error) {
	return p.s.MarkBackup(by)
}

// TestPrivacyBreachCommands runs privacy breaches, breach add, set and
// close against the real API: only the flags given change, a closed
// breach is corrected but not closed twice (scenarios 239, 240; SPEC
// §27.10, §29.9).
func TestPrivacyBreachCommands(t *testing.T) {
	r, _ := newPrivacyAPI(t, "Example Org")
	conn := r.conns(t)["ipc"]
	if conn == nil {
		conn = r.conns(t)["tcp"]
	}
	run := func(want int, args ...string) string {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		return res.stdout + res.stderr
	}
	if out := run(0, "privacy", "breaches"); !strings.Contains(out, "no data breaches recorded") {
		t.Fatalf("empty: %s", out)
	}
	if out := run(exitUsage, "privacy", "breach", "add", "--yes"); !strings.Contains(out, "--what") {
		t.Errorf("without --what: %s", out)
	}
	if out := run(exitUsage, "privacy", "breach", "add", "--what", "x", "--found", "yesterday", "--yes"); !strings.Contains(out, "YYYY-MM-DD HH:MM") {
		t.Errorf("bad --found: %s", out)
	}
	if out := run(exitUsage, "privacy", "breach", "add", "--what", "x", "--authority", "maybe", "--yes"); !strings.Contains(out, "not_notified") {
		t.Errorf("bad --authority: %s", out)
	}
	if out := run(exitAborted, "privacy", "breach", "add", "--what", "A laptop was lost"); !strings.Contains(out, "pass --yes") {
		t.Errorf("without --yes: %s", out)
	}
	found := time.Now().Add(-2 * time.Hour).Truncate(time.Minute)
	out := run(0, "privacy", "breach", "add", "--what", "A laptop with an exported list was lost", "--found", found.Format(foundLayout),
		"--data", "Names, phones", "--people", "140", "--yes")
	if !strings.Contains(out, "recorded; the 72-hour countdown ends "+found.Add(72*time.Hour).Format(foundLayout)) {
		t.Fatalf("add: %s", out)
	}
	id := strings.Fields(strings.TrimPrefix(out, "breach "))[0]
	out = run(0, "privacy", "breaches")
	for _, want := range []string{id, "140", "open, 69 h left of 72", "A laptop with an exported list was lost"} {
		if !strings.Contains(out, want) {
			t.Fatalf("list lacks %q:\n%s", want, out)
		}
	}
	if out := run(exitUsage, "privacy", "breach", "set", id, "--yes"); !strings.Contains(out, "at least one") {
		t.Errorf("set without flags: %s", out)
	}
	// Only the flags given change: --people 0 is a value, not «unset».
	run(0, "privacy", "breach", "set", id, "--people", "0", "--authority", "not_notified", "--why", "No risk to people", "--yes")
	out = run(0, "privacy", "breach", id)
	for _, want := range []string{"people           0", "Names, phones", "authority        not notified", "people notified  not decided yet", "No risk to people", "changed by"} {
		if !strings.Contains(out, want) {
			t.Fatalf("breach lacks %q:\n%s", want, out)
		}
	}
	if out := run(exitUsage, "privacy", "breach", "close", id, "--yes"); !strings.Contains(out, "--summary") {
		t.Errorf("close without --summary: %s", out)
	}
	if out := run(0, "privacy", "breach", "close", id, "--summary", "The laptop was found", "--yes"); !strings.Contains(out, "breach "+id+" closed") {
		t.Fatalf("close: %s", out)
	}
	if out := run(exitError, "privacy", "breach", "close", id, "--summary", "again", "--yes"); !strings.Contains(out, "closed already") {
		t.Errorf("second close: %s", out)
	}
	run(0, "privacy", "breach", "set", id, "--people", "3", "--yes")
	out = run(0, "privacy", "breach", id, "--json")
	for _, want := range []string{`"people": 3`, `"summary": "The laptop was found"`, `"closed": "`} {
		if !strings.Contains(out, want) {
			t.Fatalf("json lacks %q:\n%s", want, out)
		}
	}
	if out := run(0, "privacy", "breaches"); !strings.Contains(out, "closed "+time.Now().Format(time.DateOnly)) {
		t.Fatalf("closed in the list: %s", out)
	}
	if out := run(exitError, "privacy", "breach", "0000000000000000"); !strings.Contains(out, "no such record") {
		t.Errorf("unknown: %s", out)
	}
}

// TestPrivacyComplianceCommands runs privacy register and compliance:
// the export is recorded and makes its item done, the backup is marked
// by the administrator (scenarios 171, 239; SPEC §27.7, §27.8).
func TestPrivacyComplianceCommands(t *testing.T) {
	r, p := newPrivacyAPI(t, "Example Org")
	conn := r.conns(t)["ipc"]
	if conn == nil {
		conn = r.conns(t)["tcp"]
	}
	run := func(want int, args ...string) string {
		t.Helper()
		res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
		if res.code != want {
			t.Fatalf("%v: exit %d (want %d)\nstdout %s\nstderr %s", args, res.code, want, res.stdout, res.stderr)
		}
		return res.stdout + res.stderr
	}
	line := func(out, item string) string {
		for l := range strings.SplitSeq(out, "\n") {
			if strings.Contains(l, item) {
				return l
			}
		}
		t.Fatalf("no item %q:\n%s", item, out)
		return ""
	}
	out := run(0, "privacy", "compliance")
	for item, want := range map[string]string{
		"the notice is published":      "no version is published",
		"retention terms are set":      "grace_days 30",
		"register of processing":       "never exported",
		"store is backed up":           "not marked",
		"check of passwords":           "done",
		"72-hour countdown has ended":  "done",
		"requests whose term runs out": "done",
		"every recipient":              "2 without a place get nothing; see «privacy recipients»",
		"everyone has read":            "no version is published",
	} {
		if l := line(out, item); !strings.Contains(l, want) {
			t.Errorf("%s: %q lacks %q", item, l, want)
		}
	}
	if !strings.Contains(out, "nothing is blocked by them") {
		t.Errorf("no note on gaps: %s", out)
	}
	if out := run(exitUsage, "privacy", "register"); !strings.Contains(out, "--lang en or uk") {
		t.Errorf("without --lang: %s", out)
	}
	file := filepath.Join(t.TempDir(), "register.md")
	if out := run(0, "privacy", "register", "--lang", "uk", "--out", file); !strings.Contains(out, "wrote "+file) {
		t.Fatalf("register: %s", out)
	}
	md, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(md), "# ") || !strings.Contains(string(md), "Example Org") || !strings.Contains(string(md), "anna.admin") {
		t.Fatalf("register:\n%s", md)
	}
	if out := run(0, "privacy", "register", "--lang", "en"); !strings.Contains(out, "Example Org") {
		t.Fatalf("register to stdout: %s", out)
	}
	if out := run(exitAborted, "privacy", "compliance", "mark-backup"); !strings.Contains(out, "pass --yes") {
		t.Errorf("mark without --yes: %s", out)
	}
	if out := run(0, "privacy", "compliance", "mark-backup", "--yes"); !strings.Contains(out, "marked") {
		t.Fatalf("mark: %s", out)
	}
	out = run(0, "privacy", "compliance")
	if l := line(out, "register of processing"); !strings.Contains(l, "done") || !strings.Contains(l, "last exported") {
		t.Errorf("register after the export: %q", l)
	}
	if l := line(out, "store is backed up"); !strings.Contains(l, "marked "+time.Now().Format(time.DateOnly)) {
		t.Errorf("backup after the mark: %q", l)
	}
	// An overdue open breach is a gap with a count.
	if _, err := p.s.CreateBreach(privacy.BreachFacts{What: "x", Found: time.Now().Add(-80 * time.Hour)}, "a"); err != nil {
		t.Fatal(err)
	}
	out = run(0, "privacy", "compliance", "--json")
	if !strings.Contains(out, `"overdue": 1`) {
		t.Errorf("overdue: %s", out)
	}
}
