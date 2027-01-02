package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

func (p *cliPrivacy) PlannedDeletion(context.Context) (privacy.PlannedView, error) {
	return p.s.Planned()
}

func (p *cliPrivacy) PostponeDeletion(_ context.Context, id string, in api.PlannedPostpone, by string) (privacy.Planned, error) {
	return p.s.Postpone(id, in.Days, in.Reason, by)
}

func (p *cliPrivacy) ConfirmHeldDeletion(ctx context.Context, token, _ string) (api.HeldResult, error) {
	res, err := p.s.ConfirmHeld(ctx, token, nopEraser{})
	return api.HeldResult{Secrets: res.Secrets, Anonymised: res.Anonymised, Skipped: res.Skipped}, err
}

// nopEraser deletes nothing outside the section.
type nopEraser struct{}

func (nopEraser) LostAccess(context.Context, privacy.Planned) (bool, error) {
	return true, nil
}

func (nopEraser) DeleteSecrets(context.Context, privacy.Planned) error { return nil }
func (nopEraser) Anonymise(context.Context, privacy.Planned) error     { return nil }

// TestPrivacyPlannedCommands runs privacy planned, postpone and confirm
// against the real API: the steps of the next 7 days, a postponement
// with a reason and its bound, a held pass confirmed only on a terminal
// (scenarios 146, 147; SPEC §29.9).
func TestPrivacyPlannedCommands(t *testing.T) {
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
	if out := run(0, "privacy", "planned"); !strings.Contains(out, "nothing is deleted or anonymised in the next 7 days") {
		t.Fatalf("empty: %s", out)
	}
	now := time.Now()
	if _, _, err := p.s.Track([]privacy.Lost{
		{Key: "k-petro", Account: "p.shevchenko", Name: "Petro Shevchenko", Cause: privacy.CauseMarked, Since: now.AddDate(0, 0, -27)},
	}, false); err != nil {
		t.Fatal(err)
	}
	out := run(0, "privacy", "planned")
	for _, want := range []string{"p.shevchenko (Petro Shevchenko)", "anonymise the record", "marked for deletion", "grace period 30 days"} {
		if !strings.Contains(out, want) {
			t.Fatalf("planned lacks %q:\n%s", want, out)
		}
	}
	if out := run(exitUsage, "privacy", "postpone", "p.shevchenko", "--days", "5", "--yes"); !strings.Contains(out, "--reason") {
		t.Errorf("without a reason: %s", out)
	}
	if out := run(exitUsage, "privacy", "postpone", "p.shevchenko", "--days", "31", "--reason", "A dispute", "--yes"); !strings.Contains(out, "at most 30") {
		t.Errorf("31 days: %s", out)
	}
	if out := run(exitError, "privacy", "postpone", "nobody", "--days", "5", "--reason", "A dispute", "--yes"); !strings.Contains(out, "not in the planned deletion") {
		t.Errorf("unknown user: %s", out)
	}
	if out := run(exitAborted, "privacy", "postpone", "p.shevchenko", "--days", "5", "--reason", "A dispute"); !strings.Contains(out, "pass --yes") {
		t.Errorf("without --yes: %s", out)
	}
	if out := run(0, "privacy", "postpone", "P.Shevchenko", "--days", "1", "--reason", "A dispute", "--yes"); !strings.Contains(out, "postponed: anonymise the record") {
		t.Fatalf("postpone: %s", out)
	}
	if out := run(0, "privacy", "planned"); !strings.Contains(out, "postponed by") || !strings.Contains(out, "A dispute") {
		t.Fatalf("planned after postponing: %s", out)
	}
	if out := run(0, "privacy", "planned"); strings.Contains(out, "waits") {
		t.Fatalf("a step waits: %s", out)
	}
	if _, _, err := p.s.Track([]privacy.Lost{{Key: "k-petro", Cause: privacy.CauseAccess, Waits: true}}, false); err != nil {
		t.Fatal(err)
	}
	if out := run(0, "privacy", "planned"); !strings.Contains(out, "waits: the directory does not tell whether the account is gone") || !strings.Contains(out, "p.shevchenko (Petro Shevchenko)") {
		t.Fatalf("planned while it waits: %s", out)
	}

	// A held pass: three accounts due, mass_guard 2.
	if _, _, err := p.s.Track([]privacy.Lost{
		{Key: "k1", Account: "a1", Cause: privacy.CauseMarked, Since: now.AddDate(0, 0, -40)},
		{Key: "k2", Account: "a2", Cause: privacy.CauseMarked, Since: now.AddDate(0, 0, -40)},
		{Key: "k3", Account: "a3", Cause: privacy.CauseMarked, Since: now.AddDate(0, 0, -40)},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := p.s.SetTermsOverride(privacy.TermsOverride{Days: map[string]int{"mass_guard": 2}}); err != nil {
		t.Fatal(err)
	}
	if res, err := p.s.Pass(context.Background(), nopEraser{}); err != nil || res.Held != 3 {
		t.Fatalf("pass: %+v, %v", res, err)
	}
	if out := run(0, "privacy", "planned"); !strings.Contains(out, "deletion held: 3 accounts") {
		t.Fatalf("held: %s", out)
	}
	if out := run(exitAborted, "privacy", "confirm", "--yes"); !strings.Contains(out, "confirm the list on a terminal") {
		t.Fatalf("confirm without a terminal: %s", out)
	}
	ask := func(answer string) cliResult {
		t.Helper()
		return runApp(t, answer, true, append(append([]string{}, conn...), "privacy", "confirm")...)
	}
	if res := ask("n\n"); res.code != exitAborted || !strings.Contains(res.stderr, "a1") {
		t.Fatalf("declined: %+v", res)
	}
	res := ask("y\n")
	if res.code != 0 || !strings.Contains(res.stdout, "anonymised: 3") {
		t.Fatalf("confirmed: %+v", res)
	}
	if out := run(0, "privacy", "confirm"); !strings.Contains(out, "no deletion is held") {
		t.Fatalf("after: %s", out)
	}
}
