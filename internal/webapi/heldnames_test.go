package webapi

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/events"
)

// TestDecisions_Requests: what the two decisions of the panel refuse (an
// account that waits for its name, SPEC §50.3, and a role that a directory did
// not confirm, §50.2, rule 8) never reaches the core.
func TestDecisions_Requests(t *testing.T) {
	t.Parallel()
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	pair := []api.NamePair{{Key: "k2", Former: "k1"}}
	for _, tc := range []struct {
		name, path string
		body       any
		status     int
	}{
		{"neither", "held-names", NameDecision{As: "maybe", Names: pair}, http.StatusBadRequest},
		{"no answer", "held-names", NameDecision{Names: pair}, http.StatusBadRequest},
		{"nobody", "held-names", NameDecision{As: api.NameSame}, http.StatusBadRequest},
		{"too many", "held-names", NameDecision{As: api.NameOther, Names: slices.Repeat(pair, 201)}, http.StatusBadRequest},
		{"no key", "held-names", NameDecision{As: api.NameSame, Names: []api.NamePair{{Former: "k1"}}}, http.StatusBadRequest},
		{"a long key", "held-names", NameDecision{As: api.NameSame, Names: []api.NamePair{{Key: strings.Repeat("k", 129)}}}, http.StatusBadRequest},
		{"an unknown field", "held-names", map[string]any{"as": "same", "names": pair, "by": "eve"}, http.StatusBadRequest},
		{"no accounts", "admins/lost", api.LossConfirm{}, http.StatusBadRequest},
		{"an empty key", "admins/lost", api.LossConfirm{Keys: []string{""}}, http.StatusBadRequest},
		{"an unknown field", "admins/lost", map[string]any{"keys": []string{"k1"}, "by": "eve"}, http.StatusBadRequest},
	} {
		p.reset()
		if r := e.as(l, "POST", tc.path, tc.body); r.status != tc.status || len(p.noted()) != 0 {
			t.Errorf("%s: %s: %d %s, the core was asked %q", tc.path, tc.name, r.status, r.body, p.noted())
		}
	}
	p.reset()
	if r := e.as(l, "POST", "admins/lost", api.LossConfirm{Keys: []string{"k-nobody"}}); r.status != http.StatusNotFound || r.code() != "not_waiting" {
		t.Errorf("nobody waits for a confirmation: %d %s", r.status, r.body)
	}
	if n := e.ev.count(events.AdminAction, ""); n != 0 {
		t.Errorf("%d refused decisions in the audit log", n)
	}
	if r := e.as(l, "GET", "held-names", nil); r.status != http.StatusOK || strings.TrimSpace(string(r.body)) != "[]" {
		t.Errorf("nobody waits: %d %s", r.status, r.body)
	}
}

// TestDecisions_Audited: every account a decision was made about has its own
// record, and so has one decided before the rest failed.
func TestDecisions_Audited(t *testing.T) {
	t.Parallel()
	p := &fakePanel{}
	e, dir := dirEnv(t, withPanel(p))
	l := e.sessionOf(dir.admins["k-alice"])
	recorded := func(action string) []string {
		var out []string
		for _, ev := range e.ev.all() {
			if ev.Event == events.AdminAction && ev.Data["action"] == action {
				out = append(out, ev.Data["target"].(string))
			}
		}
		return out
	}
	names := []api.NamePair{{Key: "k2", Former: "k1"}, {Key: "k3"}}
	if r := e.as(l, "POST", "held-names", NameDecision{As: api.NameSame, Names: names}); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if got := recorded(ActionNameSame); !slices.Equal(got, []string{"name of k2", "name of k3"}) {
		t.Errorf("the same person: %q", got)
	}
	p.partly = 1
	if r := e.as(l, "POST", "held-names", NameDecision{As: api.NameOther, Names: names}); r.status == http.StatusOK {
		t.Fatalf("a failed decision: %d %s", r.status, r.body)
	}
	if got := recorded(ActionNameOther); !slices.Equal(got, []string{"name of k2"}) {
		t.Errorf("another person, the second one failed: %q", got)
	}
	if r := e.as(l, "POST", "admins/lost", api.LossConfirm{Keys: []string{"k5"}}); r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if got := recorded(ActionRoleLossConfirm); !slices.Equal(got, []string{"name of k5"}) {
		t.Errorf("a lost role: %q", got)
	}
}
