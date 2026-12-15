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

// TestClient_RequestCalls: every call of the data requests and the log
// goes to its address with its body and returns the answer of the core.
func TestClient_RequestCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	const open = `{"id":"r1","account":"j.smith","name":"John Smith","type":"copy","source":"letter","note":"No. 12","lang":"uk",` +
		`"created":"2026-12-10T11:00:00Z","registered_by":"a.admin","consider":"2026-12-20","due":"2027-01-09"}`
	request := DataRequest{ID: "r1", Account: "j.smith", Name: "John Smith", Type: RequestCopy, Source: SourceLetter, Note: "No. 12", Lang: "uk",
		Created: at, RegisteredBy: "a.admin", Consider: "2026-12-20", Due: "2027-01-09"}
	closed := request
	closed.Closed, closed.Outcome, closed.Answer, closed.ClosedBy = &at, OutcomeRefused, "No copy.", "a.admin"
	closed.Seen, closed.Reminded = true, []string{"consider"}
	const portal = `{"id":"r2","type":"rectify","source":"page","comment":"Room","created":"2026-12-10T11:00:00Z","due":"2027-01-09",` +
		`"seen":false,"contact":"privacy@example.org"}`
	mine := PortalRequest{ID: "r2", Type: RequestRectify, Source: SourcePage, Comment: "Room", Created: at, Due: "2027-01-09", Contact: "privacy@example.org"}
	formed := closed
	formed.Outcome, formed.Answer, formed.Seen, formed.Reminded = OutcomeDone, "", false, nil
	formed.Copy, formed.CopyUntil, formed.CopyLang = CopyReady, &at, "uk"
	const copyHTML = "<!doctype html><title>Copy</title>"
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"list", http.MethodGet, "/v1/web/admin/privacy/requests?state=open", "", `{"items":[` + open + `],"open":1,"closed":4}`,
			func(c *Client) (any, error) { return c.AdminRequests(ctx, browser, RequestsOpen) },
			DataRequests{Items: []DataRequest{request}, Open: 1, Closed: 4}},
		{"one", http.MethodGet, "/v1/web/admin/privacy/requests/r%2F1", "",
			`{"id":"r1","account":"j.smith","name":"John Smith","type":"copy","source":"letter","note":"No. 12","lang":"uk",` +
				`"created":"2026-12-10T11:00:00Z","registered_by":"a.admin","consider":"2026-12-20","due":"2027-01-09",` +
				`"closed":"2026-12-10T11:00:00Z","outcome":"refused","answer":"No copy.","closed_by":"a.admin","seen":true,"reminded":["consider"]}`,
			func(c *Client) (any, error) { return c.AdminRequest(ctx, browser, "r/1") }, closed},
		{"register", http.MethodPost, "/v1/web/admin/privacy/requests",
			`{"account":"j.smith","type":"copy","note":"No. 12","received":"2026-12-09"}`, open,
			func(c *Client) (any, error) {
				return c.AdminRequestRegister(ctx, browser, DataRequestNew{Account: "j.smith", Type: RequestCopy, Note: "No. 12", Received: "2026-12-09"})
			}, request},
		{"close", http.MethodPost, "/v1/web/admin/privacy/requests/r1/close", `{"outcome":"refused","answer":"No copy."}`, open,
			func(c *Client) (any, error) {
				return c.AdminRequestClose(ctx, browser, "r1", OutcomeRefused, "No copy.")
			}, request},
		{"close, no answer", http.MethodPost, "/v1/web/admin/privacy/requests/r1/close", `{"outcome":"done"}`, open,
			func(c *Client) (any, error) { return c.AdminRequestClose(ctx, browser, "r1", OutcomeDone, "") }, request},
		{"log", http.MethodGet, "/v1/web/admin/users/j.smith/log?page=2", "",
			`{"account":"j.smith","total":6,"entries":[{"t":"2026-12-10T11:00:00Z","a":"change","w":["mobile"],"by":"a.admin","role":"admin","p":"request",` +
				`"r":{"id":"r2","type":"rectify","created":"2026-12-10T11:00:00Z"}},{"t":"2026-12-10T11:00:00Z","a":"collect","p":"records"}]}`,
			func(c *Client) (any, error) { return c.AdminUserLog(ctx, browser, "j.smith", 2) },
			PrivacyLog{Account: "j.smith", Total: 6, Entries: []LogEntry{
				{Time: at, Action: LogChange, What: []string{"mobile"}, By: "a.admin", Role: "admin", Purpose: PurposeRequest,
					Request: &LogRequest{ID: "r2", Type: RequestRectify, Created: at}},
				{Time: at, Action: LogCollect, Purpose: PurposeRecords}}}},
		{"copy form", http.MethodPost, "/v1/web/admin/privacy/requests/r1/copy", `{"lang":"uk","code":"123456"}`,
			`{"id":"r1","account":"j.smith","name":"John Smith","type":"copy","source":"letter","note":"No. 12","lang":"uk",` +
				`"created":"2026-12-10T11:00:00Z","registered_by":"a.admin","consider":"2026-12-20","due":"2027-01-09",` +
				`"closed":"2026-12-10T11:00:00Z","outcome":"done","closed_by":"a.admin","copy":"ready","copy_until":"2026-12-10T11:00:00Z","copy_lang":"uk"}`,
			func(c *Client) (any, error) { return c.AdminCopyForm(ctx, browser, "r1", "uk", "123456") }, formed},
		{"copy file", http.MethodPost, "/v1/web/admin/privacy/requests/r1/copy/file", `{"code":"123456"}`, copyHTML,
			func(c *Client) (any, error) { return c.AdminCopyFile(ctx, browser, "r1", "123456") }, []byte(copyHTML)},
		{"portal copy", http.MethodPost, "/v1/web/portal/requests/r2/copy", `{"password":"Own-1","code":"654321"}`, copyHTML,
			func(c *Client) (any, error) { return c.PortalCopy(ctx, browser, "r2", "Own-1", "654321") }, []byte(copyHTML)},
		{"portal copy, no 2FA", http.MethodPost, "/v1/web/portal/requests/r2/copy", `{"password":"Own-1"}`, copyHTML,
			func(c *Client) (any, error) { return c.PortalCopy(ctx, browser, "r2", "Own-1", "") }, []byte(copyHTML)},
		{"portal request, copy", http.MethodGet, "/v1/web/portal/requests/r2", "",
			`{"id":"r2","type":"copy","source":"page","created":"2026-12-10T11:00:00Z","due":"2027-01-09","closed":"2026-12-10T11:00:00Z",` +
				`"outcome":"done","seen":true,"copy":"ready","copy_until":"2026-12-10T11:00:00Z"}`,
			func(c *Client) (any, error) { return c.PortalRequest(ctx, browser, "r2") },
			PortalRequest{ID: "r2", Type: RequestCopy, Source: SourcePage, Created: at, Due: "2027-01-09", Closed: &at, Outcome: OutcomeDone,
				Seen: true, Copy: CopyReady, CopyUntil: &at}},
		{"portal request", http.MethodGet, "/v1/web/portal/requests/r2", "", portal,
			func(c *Client) (any, error) { return c.PortalRequest(ctx, browser, "r2") }, mine},
		{"portal send", http.MethodPost, "/v1/web/portal/requests", `{"type":"rectify","comment":"Room","lang":"uk"}`, portal,
			func(c *Client) (any, error) { return c.PortalRequestCreate(ctx, browser, RequestRectify, "Room", "uk") }, mine},
		{"portal send, bare", http.MethodPost, "/v1/web/portal/requests", `{"type":"copy"}`, portal,
			func(c *Client) (any, error) { return c.PortalRequestCreate(ctx, browser, RequestCopy, "", "") }, mine},
		{"account, privacy", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"j.smith","access":"active","totp":true,"privacy":{"requests":[` + portal + `],"answered":true,` +
				`"changes":[{"at":"2026-12-10T11:00:00Z","kind":"change"}],"change_days":30}}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "j.smith", Access: "active", TOTP: true, Privacy: &PortalPrivacy{Requests: []PortalRequest{mine}, Answered: true,
				Changes: []DataChange{{At: at, Kind: "change"}}, ChangeDays: 30}}},
	}
	for _, tc := range cases {
		var method, path, body, sess string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			method, path, body, sess = r.Method, r.URL.RequestURI(), string(b), r.Header.Get("X-Aldap-Session")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.answer)
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != tc.path || body != tc.body || sess != browser.Session {
			t.Errorf("%s: %s %s %s (session %q)", tc.name, method, path, body, sess)
		}
		if !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_RequestRefusals: a refusal of the core reaches the caller
// of every request call as its sentinel error.
func TestClient_RequestRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		answer string
		want   error
	}{
		{http.StatusConflict, `{"error":"a request of this type is open","code":"request_open"}`, ErrRequestOpen},
		{http.StatusConflict, `{"error":"the request is closed","code":"request_closed"}`, ErrRequestClosed},
		{http.StatusNotFound, `{"error":"not found","code":"not_found"}`, ErrNotFound},
		{http.StatusBadRequest, `{"error":"the answer is missing","code":"bad_request"}`, ErrInvalid},
		{http.StatusNotFound, `{"error":"no copy","code":"no_copy"}`, ErrNoCopy},
		{http.StatusForbidden, `{"error":"the code was not accepted","code":"invalid_code"}`, ErrCode},
		{http.StatusForbidden, `{"error":"the password or the code was not accepted","code":"invalid_credentials"}`, ErrCredentials},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.answer)
		})
		calls := map[string]func() error{
			"list": func() error { _, err := c.AdminRequests(ctx, browser, RequestsClosed); return err },
			"one":  func() error { _, err := c.AdminRequest(ctx, browser, "r1"); return err },
			"register": func() error {
				_, err := c.AdminRequestRegister(ctx, browser, DataRequestNew{Account: "j.smith", Type: RequestErase, Note: "No. 3"})
				return err
			},
			"close":          func() error { _, err := c.AdminRequestClose(ctx, browser, "r1", OutcomeDone, "Done."); return err },
			"log":            func() error { _, err := c.AdminUserLog(ctx, browser, "j.smith", 1); return err },
			"portal request": func() error { _, err := c.PortalRequest(ctx, browser, "r2"); return err },
			"portal send":    func() error { _, err := c.PortalRequestCreate(ctx, browser, RequestObject, "", "en"); return err },
			"copy form":      func() error { _, err := c.AdminCopyForm(ctx, browser, "r1", "en", "1"); return err },
			"copy file":      func() error { _, err := c.AdminCopyFile(ctx, browser, "r1", "1"); return err },
			"portal copy":    func() error { _, err := c.PortalCopy(ctx, browser, "r2", "p", "1"); return err },
		}
		for name, call := range calls {
			if err := call(); !errors.Is(err, tc.want) {
				t.Errorf("%s, %s: %v", name, tc.answer, err)
			}
		}
	}
}

// TestRequest_Open: a request is open until it is closed.
func TestRequest_Open(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		closed *time.Time
		want   bool
	}{
		{"open", nil, true},
		{"closed", &at, false},
	}
	for _, tc := range cases {
		admin := DataRequest{Closed: tc.closed}
		person := PortalRequest{Closed: tc.closed}
		if admin.Open() != tc.want || person.Open() != tc.want {
			t.Errorf("%s: admin %v, person %v, want %v", tc.name, admin.Open(), person.Open(), tc.want)
		}
	}
}
