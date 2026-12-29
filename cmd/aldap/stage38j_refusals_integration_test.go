//go:build integration

package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/signin"
	"aldap/internal/webapi"
)

// webRefusals are the records of refused web sign-ins of a core from an
// address, once the history has the events of before the call.
func webRefusals(t *testing.T, d *daemon, ip string) (own []events.Record, count int) {
	t.Helper()
	h := d.state.vault.history.h
	h.CatchUp(t.Context())
	recs, err := h.Find(signin.Query{Limit: 2000})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range recs {
		if e.Event == events.WebLoginFail && e.ClientIP == ip {
			own = append(own, e)
			count += signin.CountOf(&e)
		}
	}
	return own, count
}

// TestStage38j_PageRefusals: refused sign-ins of the user page whose password
// nobody looked at leave the wrong passwords of the person their records.
func TestStage38j_PageRefusals(t *testing.T) {
	const flood, other = "198.51.100.1", "203.0.113.77"
	for _, tc := range []struct {
		name string
		body webapi.PortalLoginRequest
	}{
		{"a key that is none", webapi.PortalLoginRequest{Username: "bob.brown", Password: "x", Key: "x"}},
		{"a locked account", webapi.PortalLoginRequest{Username: "bob.brown", Password: "wrong"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPage(t, "")
			p.r.setOwnPassword(t, "bob.brown", "Own-password-of-bob-1")
			from := func(ip string, body webapi.PortalLoginRequest) {
				if status, _ := p.call(t, http.MethodPost, "/v1/web/portal/login", webCall{token: tPageToken, body: body, addr: ip}); status == http.StatusOK {
					t.Fatal("signed in")
				}
			}
			const n = 260
			for range n {
				from(flood, tc.body)
			}
			p.b.clk.add(16 * time.Minute) // a lock of the account has ended
			for range 3 {
				from(other, webapi.PortalLoginRequest{Username: "bob.brown", Password: "guess"})
			}
			eventually(t, "count of every refusal", func() bool { _, all := webRefusals(t, p.r.d, flood); return all == n })
			own, _ := webRefusals(t, p.r.d, other)
			if len(own) != 3 {
				t.Fatalf("%d records of the three wrong passwords", len(own))
			}
			for _, e := range own {
				if e.Account != "bob.brown" || e.Reason != webapi.ReasonInvalid {
					t.Errorf("a wrong password: %+v", e)
				}
			}
		})
	}
}

// TestStage38j_ConsoleRefusals: the same for the emergency administrator, with
// the forms of the console.
func TestStage38j_ConsoleRefusals(t *testing.T) {
	p := startOwnPanel(t)
	signIn := func(key, password string) {
		p.do(http.MethodGet, "/sign-in?account=emergency", nil)
		if a := p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {key},
			"username": {tRescueUser}, "password": {password}, "otp": {"000000"}}); a.status == http.StatusSeeOther {
			t.Fatal("signed in")
		}
	}
	const n = 260
	p.from = "198.51.100.1"
	for range n {
		signIn("x", "x")
	}
	p.from = "203.0.113.77"
	for range 3 {
		signIn(consoleKey.text, "guess")
	}
	eventually(t, "count of every refusal", func() bool { _, all := webRefusals(t, p.r.d, "198.51.100.1"); return all == n })
	own, _ := webRefusals(t, p.r.d, "203.0.113.77")
	if len(own) != 3 {
		t.Fatalf("%d records of the three wrong passwords", len(own))
	}
	for _, e := range own {
		if e.Account != tRescueUser || e.Reason != webapi.ReasonInvalid {
			t.Errorf("a wrong password: %+v", e)
		}
	}
}
