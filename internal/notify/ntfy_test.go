package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
)

const ntfyToken = "S3CR3T-ntfy-tk_0123456789abcdef"

func ntfyChannel(url string) config.Channel {
	c := config.DefaultChannel()
	c.Name, c.Type, c.Server, c.Topic, c.Token = "push", "ntfy", url, "aldap-alerts", secret.Inline(ntfyToken)
	return c
}

// An ntfy channel publishes JSON to the server root (docs.ntfy.sh «Publish
// as JSON»): topic, title from the subject template, message, priority
// when set, the token as Bearer when set.
func TestNtfy_Publish(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     string // path of the server URL
		token    bool
		priority int
		wantPath string
	}{
		{"token_priority", "", true, 4, "/"},
		{"no_token_default_priority", "", false, 0, "/"},
		{"server_with_path", "/ntfy/", true, 5, "/ntfy/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newMockHTTP(t, `{"id":"x","event":"message"}`, false)
			e := newEnv(t, nil)
			c := ntfyChannel(srv.srv.URL + tc.path)
			c.Priority = tc.priority
			if !tc.token {
				c.Token = ""
			}
			e.configure(t, c)
			e.n.Handle(e.record(lockAccount("jdoe")))
			e.n.Close()
			if srv.n() != 1 || e.count("push", ResultOK) != 1 {
				t.Fatalf("requests=%d ok=%v", srv.n(), e.count("push", ResultOK))
			}
			if srv.paths[0] != tc.wantPath {
				t.Errorf("path = %q, want %q", srv.paths[0], tc.wantPath)
			}
			h := srv.hdrs[0]
			if h.Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type = %q", h.Get("Content-Type"))
			}
			wantAuth := ""
			if tc.token {
				wantAuth = "Bearer " + ntfyToken
			}
			if h.Get("Authorization") != wantAuth {
				t.Errorf("Authorization = %q, want %q", h.Get("Authorization"), wantAuth)
			}
			var body map[string]any
			if err := json.Unmarshal(srv.body(0), &body); err != nil {
				t.Fatalf("body: %v: %s", err, srv.body(0))
			}
			for k := range body {
				if k != "topic" && k != "title" && k != "message" && k != "priority" {
					t.Errorf("unexpected key %q in %s", k, srv.body(0))
				}
			}
			if body["topic"] != "aldap-alerts" {
				t.Errorf("topic = %v", body["topic"])
			}
			if title, _ := body["title"].(string); !strings.Contains(title, "lock") || !strings.Contains(title, "aldap-test") {
				t.Errorf("title = %q", title)
			}
			if msg, _ := body["message"].(string); !strings.Contains(msg, "account locked") || strings.Contains(msg, "jdoe") {
				t.Errorf("message = %q", msg)
			}
			p, has := body["priority"]
			switch {
			case tc.priority == 0 && has:
				t.Errorf("priority sent without a setting: %v", p)
			case tc.priority != 0 && p != float64(tc.priority):
				t.Errorf("priority = %v, want %d", p, tc.priority)
			}
		})
	}
}

// 429 and 5xx are retried (Retry-After honored through the shared
// policy); other 4xx are permanent.
func TestNtfy_RetryAndPermanent(t *testing.T) {
	ok := newMockHTTP(t, `{}`, false)
	ok.failWith(429, 503)
	denied := newMockHTTP(t, `{}`, false)
	denied.failWith(403)
	denied.failBody = `{"code":40301,"http":403,"error":"forbidden"}`
	e := newEnv(t, nil)
	a, b := ntfyChannel(ok.srv.URL), ntfyChannel(denied.srv.URL)
	b.Name = "push-denied"
	a.Retry = config.Retry{Max: 3, Backoff: config.Duration(time.Second), MaxBackoff: config.Duration(30 * time.Second)}
	e.configure(t, a, b)
	e.n.Handle(e.record(lockAccount("x")))
	e.n.Close()
	if ok.n() != 3 || e.count("push", ResultOK) != 1 {
		t.Errorf("transient: requests=%d ok=%v", ok.n(), e.count("push", ResultOK))
	}
	if denied.n() != 1 || e.count("push-denied", ResultError) != 1 {
		t.Errorf("403 is permanent: requests=%d error=%v", denied.n(), e.count("push-denied", ResultError))
	}
	if !strings.Contains(e.logs.String(), "status 403") || strings.Contains(e.logs.String(), ntfyToken) {
		t.Errorf("failure log:\n%s", e.logs.String())
	}
}

// The message stays within the server limit (a longer one would become an
// attachment) and is cut on a rune boundary; the title stays under 1 KB.
func TestNtfy_Limits(t *testing.T) {
	e := newEnv(t, nil)
	c := ntfyChannel("https://127.0.0.1:1")
	c.SubjectTemplate = ""
	ch, err := e.n.build(c)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("ї", 5000) // 2 bytes per rune
	ev := events.Event{Event: events.BindFail, Level: events.LevelLow, Profile: long, Reason: "r"}
	m, err := ch.render(e.n.data(e.record(ev), nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.text) > maxNtfyBytes || !utf8.ValidString(m.text) || !strings.HasSuffix(m.text, "…") {
		t.Errorf("message: %d bytes, valid=%v", len(m.text), utf8.ValidString(m.text))
	}
	if len(m.subject) > maxNtfyTitleBytes || !utf8.ValidString(m.subject) {
		t.Errorf("title: %d bytes", len(m.subject))
	}
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"abcdef", 5, "ab…"},
		{"їїї", 5, "ї…"},    // 6 bytes: one rune and the mark
		{"aaїїї", 6, "aa…"}, // the cut would split a rune: it moves back
		{"aїї", 6, "aїї"},   // 5 bytes fit
	} {
		if got := truncateBytes(tc.in, tc.n); got != tc.want {
			t.Errorf("truncateBytes(%q, %d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}

// The ntfy token never follows a redirect (no redirects are followed).
func TestNtfy_NoRedirect(t *testing.T) {
	target := newMockHTTP(t, `{}`, false)
	redir := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/", http.StatusTemporaryRedirect)
	})
	srv := newRedirectServer(t, redir)
	e := newEnv(t, nil)
	c := ntfyChannel(srv)
	c.Retry = config.Retry{Max: 0, Backoff: config.Duration(time.Millisecond), MaxBackoff: config.Duration(time.Millisecond)}
	e.configure(t, c)
	e.n.Handle(e.record(lockAccount("x")))
	e.n.Close()
	if target.n() != 0 || e.count("push", ResultError) != 1 {
		t.Errorf("redirect followed: target requests=%d error=%v", target.n(), e.count("push", ResultError))
	}
}

func newRedirectServer(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}
