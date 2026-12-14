package vdir

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// TestBind_UpstreamBindErrors: a bind the directory refuses for a reason of
// its own (the connection is not secure enough, the method is not taken)
// is answered as for a server that is down: unavailable, bind_fail with
// upstream_error, counted against neither the address nor the account and
// not kept in the negative cache, the LDAP result in a WARN line without the
// password (SPEC §4.3). Other refusals keep the answer of a wrong password,
// so that the state or the existence of an account is not told: a wrong
// password and an unknown account are answered as before.
func TestBind_UpstreamBindErrors(t *testing.T) {
	const attempts = 5
	ldapErr := func(code uint16, diag string) error { return ldap.NewError(code, errors.New(diag)) }
	fault := func(code uint16, diag string) error {
		return &upstream.BindError{Reason: upstream.ReasonUpstreamError, Err: ldapErr(code, diag)}
	}
	refused := func(diag string) error {
		err := ldapErr(ldap.LDAPResultInvalidCredentials, diag)
		reason, data := upstream.ClassifyBindError(err)
		return &upstream.BindError{Reason: reason, Data: data, Err: err}
	}
	for _, tc := range []struct {
		name    string
		err     error
		code    int
		reason  string
		reached int    // binds that reach the directory out of attempts
		logs    string // the WARN line names the cause
	}{
		{"strongerAuthRequired", fault(ldap.LDAPResultStrongAuthRequired, "00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking"),
			ldap.LDAPResultUnavailable, "upstream_error", attempts, "Strong Auth Required"},
		{"confidentialityRequired", fault(ldap.LDAPResultConfidentialityRequired, "Operation requires a secure connection"),
			ldap.LDAPResultUnavailable, "upstream_error", attempts, "Confidentiality Required"},
		{"authMethodNotSupported", fault(ldap.LDAPResultAuthMethodNotSupported, "simple bind not supported"),
			ldap.LDAPResultUnavailable, "upstream_error", attempts, "Auth Method Not Supported"},
		{"protocolError", fault(ldap.LDAPResultProtocolError, "decoding error"),
			ldap.LDAPResultUnavailable, "upstream_error", attempts, "Protocol Error"},
		// The reference: a server that is down.
		{"server_down", fmt.Errorf("%w: %w", upstream.ErrUnavailable, ldapErr(ldap.ErrorNetwork, "connection refused")),
			ldap.LDAPResultUnavailable, "upstream_error", attempts, "connection refused"},
		// Answers that a directory gives about the account before it checks
		// the password (389 Directory Server).
		{"unwillingToPerform", fault(ldap.LDAPResultUnwillingToPerform, "Account inactivated. Contact system administrator."),
			ldap.LDAPResultInvalidCredentials, "upstream_error", attempts, "Unwilling To Perform"},
		{"constraintViolation", fault(ldap.LDAPResultConstraintViolation, "Exceed password retry limit. Please try later."),
			ldap.LDAPResultInvalidCredentials, "upstream_error", attempts, "Constraint Violation"},
		{"noSuchObject", fault(ldap.LDAPResultNoSuchObject, "user unknown"),
			ldap.LDAPResultInvalidCredentials, "upstream_error", attempts, "No Such Object"},
		{"operationsError", fault(ldap.LDAPResultOperationsError, "Pre-bind plug-in failed"),
			ldap.LDAPResultInvalidCredentials, "upstream_error", attempts, "Operations Error"},
		// Unchanged: counted, the account is locked after three failures.
		{"wrong_password", refused("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 52e, v3839"),
			ldap.LDAPResultInvalidCredentials, "invalid_password", 3, ""},
		{"unknown_account", refused("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 525, v3839"),
			ldap.LDAPResultInvalidCredentials, "unknown_account", 3, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeUp{bindErr: tc.err, entries: fakeAlice}
			rules, err := profile.Compile("app", baseProfile(), &config.Upstream{Kind: "ad"}, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
			if err != nil {
				t.Fatal(err)
			}
			ev := &sink{}
			lb := &logBuf{}
			d := New(rules, up, Options{Logger: slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})), Events: ev,
				Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}})
			c := testConn("192.0.2.10")
			for i := range attempts {
				res := d.Bind(context.Background(), c, "alice", fmt.Appendf(nil, "Secret-pw-%d", i))
				if i >= tc.reached {
					continue // refused by the limits before the directory
				}
				if res.Code != tc.code {
					t.Fatalf("bind %d: %v, want result %d", i, res, tc.code)
				}
				if want := map[int]string{ldap.LDAPResultUnavailable: "directory unavailable"}[tc.code]; res.Diagnostic != want {
					t.Errorf("bind %d: diagnostic %q, want %q", i, res.Diagnostic, want)
				}
				if e := ev.last(events.BindFail); e == nil || e.Reason != tc.reason {
					t.Fatalf("bind %d: bind_fail %+v, want reason %s", i, e, tc.reason)
				}
			}
			if len(up.binds) != tc.reached {
				t.Errorf("binds that reached the directory: %d, want %d", len(up.binds), tc.reached)
			}
			// The same password again: a refusal of the directory's own is
			// not kept in the negative cache.
			if tc.reached == attempts {
				d.Bind(context.Background(), c, "alice", []byte("Secret-pw-0"))
				if len(up.binds) != attempts+1 {
					t.Errorf("the same password did not reach the directory again: %d binds", len(up.binds))
				}
			}
			out := lb.String()
			if strings.Contains(out, "Secret-pw-") {
				t.Fatal("password in the log")
			}
			if tc.logs != "" && (!strings.Contains(out, "level=WARN") || !strings.Contains(out, tc.logs)) {
				t.Errorf("no WARN line naming %q:\n%s", tc.logs, out)
			}
		})
	}
}
