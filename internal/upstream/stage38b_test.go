package upstream

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestUserBind_OneServerTakesThePassword: one sign-in is at most one bind
// in the directory (SPEC §5.2, §35.3). Another server is asked only when
// the password was not sent.
func TestUserBind_OneServerTakesThePassword(t *testing.T) {
	network := func(text string) error { return ldap.NewError(ldap.ErrorNetwork, errors.New(text)) }
	for _, tc := range []struct {
		name  string
		first error
		// binds is how many servers got the bind, ok whether it succeeded
		// on the second one, lost whether the answer counts as lost.
		binds    int
		ok, lost bool
	}{
		{"answer timed out", network("ldap: connection timed out"), 1, false, true},
		{"connection closed while it waited", network("ldap: response channel closed"), 1, false, true},
		{"broken read", errors.New("unable to read LDAP response packet: unexpected EOF"), 1, false, true},
		{"time limit of the server", ldap.NewError(ldap.LDAPResultTimeLimitExceeded, errors.New("slow")), 1, false, true},
		{"server busy", ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")), 1, false, false},
		{"server unavailable", ldap.NewError(ldap.LDAPResultUnavailable, errors.New("stopping")), 1, false, false},
		{"connection closed before it", network("ldap: connection closed"), 2, true, false},
		{"write failed", errors.New("unable to send request: write tcp 192.0.2.1:636: broken pipe"), 2, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, fss, _ := newFake(t, testConfig("ldap://a", "ldap://b"), 0, 0)
			fss[0].bindErr = tc.first
			err := u.UserBind(context.Background(), "cn=user,dc=x", "user-pw")
			total := 0
			for _, f := range fss {
				_, binds, _ := f.counts()
				total += binds
			}
			if total != tc.binds || (err == nil) != tc.ok {
				t.Errorf("binds = %d, err = %v; want %d binds, ok %v", total, err, tc.binds, tc.ok)
			}
			if errors.Is(err, ErrNoAnswer) != tc.lost || !tc.ok && !errors.Is(err, ErrUnavailable) {
				t.Errorf("err = %v, want lost %v", err, tc.lost)
			}
		})
	}
	t.Run("no server takes it twice", func(t *testing.T) {
		u, fss, _ := newFake(t, testConfig("ldap://a", "ldap://b", "ldap://c"), 0, 0, 0)
		fss[0].bindErr, fss[1].bindErr = network("ldap: connection timed out"), network("ldap: connection timed out")
		err := u.UserBind(context.Background(), "cn=user,dc=x", "wrong")
		binds := make([]int, 0, len(fss))
		for _, f := range fss {
			_, n, _ := f.counts()
			binds = append(binds, n)
		}
		if fmt.Sprint(binds) != "[1 0 0]" {
			t.Errorf("binds per server %v (err %v), want one", binds, err)
		}
	})
}
