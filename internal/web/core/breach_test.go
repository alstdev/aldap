package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// TestClient_BreachCalls: every call of breaches, the register and the
// compliance page goes to its address with its body and returns the
// answer of the core.
func TestClient_BreachCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	found := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)
	created := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	const facts = `"what":"A laptop was lost","found":"2026-12-13T10:30:00Z","data":"Names","whose":"Sales","people":140,` +
		`"effects":"Calls","measures":"Blocked","authority":"undecided","subjects":"not_notified","why":"No risk"`
	const item = `{"id":"0123456789abcdef",` + facts + `,"created":"2026-12-13T11:00:00Z","created_by":"a.admin"}`
	in := BreachFacts{What: "A laptop was lost", Found: found, Data: "Names", Whose: "Sales", People: 140, Effects: "Calls",
		Measures: "Blocked", Authority: NotifyUndecided, Subjects: NotifyNot, Why: "No risk"}
	b := Breach{ID: "0123456789abcdef", BreachFacts: in, Created: created, CreatedBy: "a.admin"}
	closed := b
	closed.Closed, closed.ClosedBy, closed.Summary = &created, "a.admin", "Found"
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"list", http.MethodGet, "/v1/web/admin/privacy/breaches", "", `{"items":[` + item + `]}`,
			func(c *Client) (any, error) { return c.AdminBreaches(ctx, browser) }, Breaches{Items: []Breach{b}}},
		{"one", http.MethodGet, "/v1/web/admin/privacy/breaches/k%2F1", "", item,
			func(c *Client) (any, error) { return c.AdminBreach(ctx, browser, "k/1") }, b},
		{"create", http.MethodPost, "/v1/web/admin/privacy/breaches", "{" + facts + "}", item,
			func(c *Client) (any, error) { return c.AdminBreachCreate(ctx, browser, in) }, b},
		{"update", http.MethodPatch, "/v1/web/admin/privacy/breaches/0123456789abcdef", "{" + facts + "}", item,
			func(c *Client) (any, error) { return c.AdminBreachUpdate(ctx, browser, b.ID, in) }, b},
		{"close", http.MethodPost, "/v1/web/admin/privacy/breaches/0123456789abcdef/close", `{"summary":"Found"}`,
			item[:len(item)-1] + `,"closed":"2026-12-13T11:00:00Z","closed_by":"a.admin","summary":"Found"}`,
			func(c *Client) (any, error) { return c.AdminBreachClose(ctx, browser, b.ID, "Found") }, closed},
		{"compliance", http.MethodGet, "/v1/web/admin/privacy/compliance", "",
			`{"items":[{"id":"controller","state":"action","missing":["contact"]},{"id":"terms","state":"done","terms":{"grace_days":30}},` +
				`{"id":"requests","state":"action","requests":[{"term":"fulfill","count":2,"date":"2026-12-20","late":true}]},` +
				`{"id":"backup","state":"done","marked":{"at":"2026-12-13T11:00:00Z","by":"a.admin"}},{"id":"breaches","state":"action","overdue":1}]}`,
			func(c *Client) (any, error) { return c.AdminCompliance(ctx, browser) },
			Compliance{Items: []ComplianceItem{
				{ID: CheckController, State: StateAction, Missing: []string{MissingContact}},
				{ID: CheckTerms, State: StateDone, Terms: map[string]int{"grace_days": 30}},
				{ID: CheckRequests, State: StateAction, Requests: []TermCount{{Term: TermFulfil, Count: 2, Date: "2026-12-20", Late: true}}},
				{ID: CheckBackup, State: StateDone, Marked: &Mark{At: created, By: "a.admin"}},
				{ID: CheckBreaches, State: StateAction, Overdue: 1},
			}}},
		{"recipients", http.MethodGet, "/v1/web/admin/privacy/recipients", "",
			`{"items":[{"kind":"app","name":"wiki","path":"profile.wiki","data_location":"JP","problem":"no_basis","title":"Wiki","key":"profile.wiki.transfer_basis","form":true,"refused":4},` +
				`{"kind":"token","name":"siem","path":"api.token[0]","data_location":"US","transfer_basis":"DPA 7","key":"api.token[0].data_location","edit":"api.token"}],"unread":true}`,
			func(c *Client) (any, error) { return c.AdminRecipients(ctx, browser) },
			Recipients{Unread: true, Items: []Recipient{
				{Kind: RecipientApp, Name: "wiki", Title: "Wiki", Path: "profile.wiki", Key: "profile.wiki.transfer_basis", Location: "JP", Problem: PlaceNoBasis, Form: true, Refused: 4},
				{Kind: RecipientToken, Name: "siem", Path: "api.token[0]", Key: "api.token[0].data_location", Location: "US", Basis: "DPA 7", Edit: "api.token"},
			}}},
		{"mark", http.MethodPost, "/v1/web/admin/privacy/compliance/backup", `{}`, `{"at":"2026-12-13T11:00:00Z","by":"a.admin"}`,
			func(c *Client) (any, error) { return c.AdminMarkBackup(ctx, browser) }, Mark{At: created, By: "a.admin"}},
	}
	for _, tc := range cases {
		var method, path, body string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.RequestURI(), string(raw)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.answer)
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != tc.path || body != tc.body {
			t.Errorf("%s: %s %s %s", tc.name, method, path, body)
		}
		if !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
	if !b.Open() || closed.Open() || !b.Ends().Equal(found.Add(72*time.Hour)) || RegisterFileName("uk") != "register-uk.md" {
		t.Errorf("helpers: %v %v %v", b.Open(), closed.Open(), b.Ends())
	}
}

// TestClient_Register: the register comes as Markdown, the body carries
// the language and the code.
func TestClient_Register(t *testing.T) {
	t.Parallel()
	var body string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/web/admin/privacy/register" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, "# Register\n")
	})
	out, err := c.AdminRegister(context.Background(), browser, "uk", "123456")
	if err != nil || string(out) != "# Register\n" || body != `{"lang":"uk","code":"123456"}` {
		t.Fatalf("register: %q %v (%s)", out, err, body)
	}
}

// TestClient_BreachRefusals: a refusal of the core reaches the caller as
// its sentinel error.
func TestClient_BreachRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		answer string
		want   error
	}{
		{http.StatusConflict, `{"error":"the breach is closed already","code":"breach_closed"}`, ErrBreachClosed},
		{http.StatusForbidden, `{"error":"the code was not accepted","code":"invalid_code"}`, ErrCode},
		{http.StatusNotFound, `{"error":"no such record","code":"not_found"}`, ErrNotFound},
		{http.StatusBadRequest, `{"error":"tell what happened","code":"bad_request"}`, ErrInvalid},
		{http.StatusForbidden, `{"error":"forbidden","code":"forbidden"}`, ErrForbidden},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.answer)
		})
		calls := map[string]func() error{
			"list":       func() error { _, err := c.AdminBreaches(ctx, browser); return err },
			"one":        func() error { _, err := c.AdminBreach(ctx, browser, "k1"); return err },
			"create":     func() error { _, err := c.AdminBreachCreate(ctx, browser, BreachFacts{}); return err },
			"update":     func() error { _, err := c.AdminBreachUpdate(ctx, browser, "k1", BreachFacts{}); return err },
			"close":      func() error { _, err := c.AdminBreachClose(ctx, browser, "k1", "s"); return err },
			"register":   func() error { _, err := c.AdminRegister(ctx, browser, "uk", "1"); return err },
			"compliance": func() error { _, err := c.AdminCompliance(ctx, browser); return err },
			"mark":       func() error { _, err := c.AdminMarkBackup(ctx, browser); return err },
		}
		for name, call := range calls {
			if err := call(); !errors.Is(err, tc.want) {
				t.Errorf("%s, %s: %v", name, tc.answer, err)
			}
		}
	}
}
