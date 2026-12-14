package upstream

import (
	"context"
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestUserBind_DirectoryFault: a refusal that concerns the connection or the
// server is a BindError with upstream_error that DirectoryFault reports;
// a refusal that a directory may give about the account (389 Directory
// Server answers an inactivated account, a locked one and an unknown user of
// PAM pass-through with these codes) and a wrong password are not. None of
// them is retried on another server or counted against the server.
func TestUserBind_DirectoryFault(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   uint16
		reason Reason
		fault  bool
	}{
		{"protocolError", ldap.LDAPResultProtocolError, ReasonUpstreamError, true},
		{"authMethodNotSupported", ldap.LDAPResultAuthMethodNotSupported, ReasonUpstreamError, true},
		{"strongerAuthRequired", ldap.LDAPResultStrongAuthRequired, ReasonUpstreamError, true},
		{"confidentialityRequired", ldap.LDAPResultConfidentialityRequired, ReasonUpstreamError, true},
		{"operationsError", ldap.LDAPResultOperationsError, ReasonUpstreamError, false},
		{"constraintViolation", ldap.LDAPResultConstraintViolation, ReasonUpstreamError, false},
		{"noSuchObject", ldap.LDAPResultNoSuchObject, ReasonUpstreamError, false},
		{"invalidDNSyntax", ldap.LDAPResultInvalidDNSyntax, ReasonUpstreamError, false},
		{"inappropriateAuthentication", ldap.LDAPResultInappropriateAuthentication, ReasonUpstreamError, false},
		{"insufficientAccessRights", ldap.LDAPResultInsufficientAccessRights, ReasonUpstreamError, false},
		{"unwillingToPerform", ldap.LDAPResultUnwillingToPerform, ReasonUpstreamError, false},
		{"other", ldap.LDAPResultOther, ReasonUpstreamError, false},
		{"invalidCredentials", ldap.LDAPResultInvalidCredentials, ReasonInvalidPassword, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, fss, _ := newFake(t, testConfig("ldap://a", "ldap://b"))
			fss[0].bindErr, fss[1].bindErr = ldap.NewError(tc.code, errors.New("refused")), nil
			err := u.UserBind(context.Background(), "cn=user,dc=x", "user-pw")
			var be *BindError
			if !errors.As(err, &be) || be.Reason != tc.reason {
				t.Fatalf("err = %v, want a BindError with reason %s", err, tc.reason)
			}
			if be.DirectoryFault() != tc.fault {
				t.Errorf("DirectoryFault = %v, want %v", be.DirectoryFault(), tc.fault)
			}
			if _, b1, _ := fss[1].counts(); b1 != 0 {
				t.Error("retried on another server")
			}
			if st := u.Status()[0]; st.State == StateDown || st.ConsecutiveFail != 0 {
				t.Errorf("counted against the server: %+v", st)
			}
		})
	}
	// Without an LDAP result the cause is unknown: the answer stays that of
	// a wrong password.
	for _, be := range []*BindError{{Reason: ReasonUpstreamError}, {Reason: ReasonUpstreamError, Err: errors.New("weird")},
		{Reason: ReasonDisabled, Err: ldap.NewError(ldap.LDAPResultStrongAuthRequired, errors.New("x"))}} {
		if be.DirectoryFault() {
			t.Errorf("%+v: DirectoryFault", be)
		}
	}
}
