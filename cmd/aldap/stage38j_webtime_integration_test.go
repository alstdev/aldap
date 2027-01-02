//go:build integration

package main

// The time of a refused sign-in to the pages with a directory that takes its
// time (Stage 38j, N126): it does not tell that a name exists.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/webapi"
)

// refusedPages refuses the names of who in turn, one after the other, and
// returns how long each refusal took.
func refusedPages(t *testing.T, later func(), rounds int, who map[string]func(i int) string, sign func(name string) (int, string)) map[string][]time.Duration {
	t.Helper()
	took := map[string][]time.Duration{}
	kinds := make([]string, 0, len(who))
	for kind := range who {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	for i := range rounds {
		later() // no lock and no delay of the attempts before
		for j := range kinds {
			kind := kinds[(i+j)%len(kinds)]
			start := time.Now()
			status, body := sign(who[kind](i))
			took[kind] = append(took[kind], time.Since(start))
			if status != http.StatusUnauthorized && status != http.StatusForbidden {
				t.Fatalf("%s: %d %s", kind, status, body)
			}
		}
	}
	return took
}

// wantOneTime requires that the times of no two kinds lie apart.
func wantOneTime(t *testing.T, took map[string][]time.Duration) {
	t.Helper()
	for who, d := range took {
		s := slices.Sorted(slices.Values(d))
		t.Logf("%-10s p10 %s, median %s, p90 %s", who, s[len(s)/10], s[len(s)/2], s[len(s)*9/10])
		for other, o := range took {
			if who < other && !overlap(d, o) {
				t.Errorf("the times of «%s» and «%s» lie apart", who, other)
			}
		}
	}
}

// manyWrong is manyFailures for the passwords the directory checks too.
const manyWrong = manyFailures + `[ratelimit.account_directory]
max_failures = 1000
`

// TestPages_OneTime is TESTING 648: a wrong password of a person whom the
// directory checks and a name nobody has are refused by the user page and by
// the console at one time, with a slow directory and with a fast one, from
// the first sign-in after the start on.
func TestPages_OneTime(t *testing.T) {
	people := []string{"bob.brown", "dan.davis", "eve.evans", "grace.green", "hank.hill", "ivy.irwin", "kate.king", "leo.lewis"}
	nobody := func(i int) string { return fmt.Sprintf("nobody%d", i) }
	for _, delay := range []time.Duration{200 * time.Millisecond, 15 * time.Millisecond, 0} {
		t.Run(fmt.Sprintf("user page, %s", delay), func(t *testing.T) {
			p := startPageWith(t, transition(), manyWrong)
			p.r.dc.SetDelay(delay)
			before := p.r.dc.Calls().UserBinds()
			took := refusedPages(t, p.later, 12, map[string]func(int) string{"a person": func(i int) string { return people[i%len(people)] }, "nobody": nobody},
				func(name string) (int, string) {
					status, body, _ := p.pageLogin(t, name, "wrong-password-of-the-directory")
					return status, body
				})
			if n := p.r.dc.Calls().UserBinds() - before; n != 12 {
				t.Fatalf("%d passwords checked by the directory, want 12", n)
			}
			wantOneTime(t, took)
		})
		t.Run(fmt.Sprintf("console, %s", delay), func(t *testing.T) {
			p := &pageRun{panelRun: startPanel(t, "proxy", manyWrong)}
			p.connect2FA(t, "alice.adams")
			p.r.dc.SetDelay(delay)
			before := p.r.dc.Calls().UserBinds()
			took := refusedPages(t, p.later, 10, map[string]func(int) string{"an administrator": func(int) string { return "alice.adams" }, "nobody": nobody},
				func(name string) (int, string) {
					var l webapi.Login
					return p.do(t, http.MethodPost, "login", webapi.Login{}, webapi.LoginRequest{Kind: webapi.KindDirectory, Username: name,
						Password: "wrong-password-of-the-directory", Code: "000000", Key: consoleKey.text}, &l)
				})
			if n := p.r.dc.Calls().UserBinds() - before; n != 10 {
				t.Fatalf("%d passwords checked by the directory, want 10", n)
			}
			wantOneTime(t, took)
		})
	}
}

// TestCapture_OneTime is TESTING 648 while passwords are kept from the
// server the people were moved from: a wrong password of a person, whom that
// server checks, and a name nobody has are refused by an application and by
// the user page at one time.
func TestCapture_OneTime(t *testing.T) {
	const delay = 200 * time.Millisecond
	people := []string{"alice.adams", "bob.brown", "eve.evans", "frank.foster", "grace.green", "hank.hill"}
	nobody := func(i int) string { return fmt.Sprintf("nobody%d", i) }
	wrong := "Wrong-Password-Of-The-Server-1"
	kinds := map[string]func(int) string{"a person": func(i int) string { return people[i%len(people)] }, "nobody": nobody}
	t.Run("application", func(t *testing.T) {
		dc := sourceFixture(t)
		r := startOwnAppWith(t, []string{"uid", "cn", "mail", "objectClass"}, migrationExtra(t, dc, time.Now().Add(time.Hour))+manyWrong)
		importFromSource(t, r)
		dc.SetDelay(delay)
		before, took := dc.Calls().UserBinds(), map[string][]time.Duration{}
		for i := range 8 {
			for _, kind := range []string{"a person", "nobody"} {
				start := time.Now()
				if err := r.userBind(t, kinds[kind](i), wrong); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Fatalf("%s: %v", kind, err)
				}
				took[kind] = append(took[kind], time.Since(start))
			}
		}
		if n := dc.Calls().UserBinds() - before; n != 8 {
			t.Fatalf("%d passwords checked by the server, want 8", n)
		}
		wantOneTime(t, took)
	})
	t.Run("user page", func(t *testing.T) {
		dc := sourceFixture(t)
		tokenFile := filepath.Join(t.TempDir(), "page-token")
		if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := startOwnPanelWith(t, migrationExtra(t, dc, time.Now().Add(24*time.Hour))+fmt.Sprintf(`
[[web.client]]
name = "page"
role = "portal"
token_file = %q
`, tokenFile)+manyWrong)
		importFromSource(t, p.r)
		u := openUserPage(t, p.r, p.core, tPageToken)
		dc.SetDelay(delay)
		before := dc.Calls().UserBinds()
		took := refusedPages(t, func() { p.clk.add(11 * time.Minute) }, 8, kinds, func(name string) (int, string) {
			in := u.submit(u.get("/sign-in"), url.Values{"username": {name}, "password": {wrong}})
			return in.status, in.location
		})
		if n := dc.Calls().UserBinds() - before; n != 8 {
			t.Fatalf("%d passwords checked by the server, want 8", n)
		}
		wantOneTime(t, took)
	})
}

// TestDirectoryTime is TESTING.md 648: the pages count the time of a refusal
// from the directory exactly while they may ask it for a password.
func TestDirectoryTime(t *testing.T) {
	wantTimes := func(t *testing.T, p *pageRun, when string, page, console bool) {
		t.Helper()
		if got := p.ctl.PortalDirectoryTime(); (got > 0) != page {
			t.Errorf("%s: the user page counts %s of the directory, want any: %v", when, got, page)
		}
		if got := p.ctl.AdminDirectoryTime(); (got > 0) != console {
			t.Errorf("%s: the admin panel counts %s of the directory, want any: %v", when, got, console)
		}
		// The read at the DN of the copy, the one by the identifier, the
		// bind and one request to spare (Active Directory).
		for what, got := range map[string]time.Duration{"user page": p.ctl.PortalDirectoryTime(), "admin panel": p.ctl.AdminDirectoryTime()} {
			for _, up := range p.ctl.daemon().upstreams {
				if got != 0 && got != 4*up.RequestTime() {
					t.Errorf("%s: %s counts %s, want 4 requests of %s", when, what, got, up.RequestTime())
				}
			}
		}
	}
	t.Run("own passwords", func(t *testing.T) {
		wantTimes(t, startPage(t, ""), "without a transition period", false, false)
	})
	t.Run("transition period", func(t *testing.T) {
		p := startPage(t, transition())
		wantTimes(t, p, "in the period", true, false)
		p.b.clk.add(31 * 24 * time.Hour)
		wantTimes(t, p, "after its end", false, false)
	})
	t.Run("proxy with a code", func(t *testing.T) {
		wantTimes(t, startCodePage(t, "proxy", ""), "in proxy", true, true)
	})
	t.Run("password of the directory on the page", func(t *testing.T) {
		wantTimes(t, startDirectoryPage(t, "", ""), "in vault", true, false)
	})
}
