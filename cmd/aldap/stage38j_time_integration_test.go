//go:build integration

package main

// The time of a refusal of a core with a directory that takes its time
// (Stage 38j): it tells neither that an application is closed (N121) nor
// that a name exists (N126).

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// overlap reports whether neither of two sets of durations lies apart from
// the other: p10 of each is not above p90 of the other.
func overlap(a, b []time.Duration) bool {
	quantiles := func(d []time.Duration) (p10, p90 time.Duration) {
		s := slices.Sorted(slices.Values(d))
		return s[len(s)/10], s[len(s)*9/10]
	}
	a10, a90 := quantiles(a)
	b10, b90 := quantiles(b)
	return a10 <= b90 && b10 <= a90
}

// refusalTime binds from a local address of its own and returns how long the
// refusal took.
func (r *running) refusalTime(t *testing.T, addr string, starttls bool, local, name string) time.Duration {
	t.Helper()
	from := ldap.DialWithDialer(&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}})
	var c *ldap.Conn
	var err error
	if starttls {
		if c, err = ldap.DialURL("ldap://"+addr, from); err == nil {
			err = c.StartTLS(r.tlsConfig(t))
		}
	} else {
		c, err = ldap.DialURL("ldaps://"+addr, from, ldap.DialWithTLSConfig(r.tlsConfig(t)))
	}
	if err != nil {
		t.Errorf("connect: %v", err)
		return 0
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	err = c.Bind(name, "wrong "+local)
	took := time.Since(start)
	if ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("%s: %v", name, err)
	}
	return took
}

// TestRefusals_OneTime is TESTING.md 642 on a running core: an application
// that gets no data and an open one with the same settings, a person with
// access and a name nobody has are refused at one time, with a directory that
// answers after 15 ms and with a fast one.
func TestRefusals_OneTime(t *testing.T) {
	people := []string{"alice.adams", "bob.brown", "carol.clark", "dan.davis", "eve.evans", "frank.foster", "grace.green", "hank.hill", "ivy.irwin", "jack.jones", "kate.king"}
	for _, tc := range []struct {
		auth  string
		delay time.Duration
	}{{"upstream", 15 * time.Millisecond}, {"upstream", 0}, {"local", 15 * time.Millisecond}} {
		t.Run(fmt.Sprintf("%s, %s", tc.auth, tc.delay), func(t *testing.T) {
			vaultMode(t)
			r, err := startDaemonWith(t, newStoreKeys(t).fileTOML(), "", func(s string, _ int) string {
				s = appPlace("")(s)
				s = strings.Replace(s, "bases = [\"OU=Office,DC=test,DC=aldap\"]\n", "bases = [\"OU=Office,DC=test,DC=aldap\", \"OU=Branch,DC=test,DC=aldap\"]\n", 1)
				// Without a technical login: how long one check of its password
				// takes is measured apart for each application.
				i, j := strings.Index(s, "[profile.app.client_bind]"), strings.Index(s, "[profile.app.user_bind]")
				s = s[:i] + s[j:]
				if tc.auth == "local" {
					s = strings.ReplaceAll(s, "upstream = \"ad\"\n", "upstream = \"ad\"\nauth = \"local\"\ncache = { mode = \"replica\" }\n")
				}
				return s
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.auth == "local" {
				r.syncProfile(t, "app")
				r.syncProfile(t, "plain")
			}
			r.dc.SetDelay(tc.delay)
			took := map[string][]time.Duration{}
			var mu sync.Mutex
			for i, person := range people {
				var wg sync.WaitGroup
				for j, b := range []struct {
					who, addr string
					starttls  bool
					name      string
				}{
					{"open, a person", r.plainAddr, true, person + "@test.aldap"},
					{"open, nobody", r.plainAddr, true, fmt.Sprintf("nobody%d@test.aldap", i)},
					{"closed, a person", r.ldapsAddr, false, person + "@test.aldap"},
					{"closed, nobody", r.ldapsAddr, false, fmt.Sprintf("nobody%d@test.aldap", i)},
				} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						d := r.refusalTime(t, b.addr, b.starttls, fmt.Sprintf("127.0.%d.%d", 1+i, 1+j), b.name)
						mu.Lock()
						defer mu.Unlock()
						took[b.who] = append(took[b.who], d)
					}()
				}
				wg.Wait()
			}
			for who, d := range took {
				s := slices.Sorted(slices.Values(d))
				t.Logf("%-17s p10 %s, median %s, p90 %s", who, s[len(s)/10], s[len(s)/2], s[len(s)*9/10])
				if s[0] < 250*time.Millisecond {
					t.Errorf("%s: answered after %s, before the pause ended", who, s[0])
				}
				for other, o := range took {
					if who < other && !overlap(d, o) {
						t.Errorf("the times of «%s» and «%s» lie apart", who, other)
					}
				}
			}
		})
	}
}
