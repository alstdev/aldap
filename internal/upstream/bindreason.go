package upstream

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Reason is the bind_fail reason (SPEC §6).
type Reason string

// Bind failure reasons.
const (
	ReasonNone            Reason = ""
	ReasonInvalidPassword Reason = "invalid_password"
	ReasonUnknownAccount  Reason = "unknown_account"
	ReasonDisabled        Reason = "disabled"
	ReasonLockedInAD      Reason = "locked_in_ad"
	ReasonExpired         Reason = "expired"
	ReasonMustChange      Reason = "must_change"
	ReasonAnonymous       Reason = "anonymous"
	ReasonUpstreamError   Reason = "upstream_error"
	// ReasonBlockedLocal: the account has an ALDAP block (SPEC §17.4).
	ReasonBlockedLocal Reason = "blocked_local"
	// ReasonStoreLocked: an auth = "local" profile while the store is locked.
	ReasonStoreLocked Reason = "store_locked"
	// ReasonNoID: the entry of the account has no identifier its records
	// could be kept under, or another entry has the same one (SPEC §50.2).
	ReasonNoID Reason = "no_id"
	// ReasonNameHeld: the account has a name that belonged to another entry,
	// and an administrator has not decided yet whether it is the same person
	// (SPEC §50.3).
	ReasonNameHeld Reason = "name_held"
	// ReasonEntryGone: the person is known from a copy, and the directory
	// has no entry with the identifier of the person now; the password was
	// not sent (SPEC §50.2, rule 5).
	ReasonEntryGone Reason = "entry_gone"
	// ReasonNoLocalPassword: an auth = "local" profile and no own password.
	ReasonNoLocalPassword Reason = "no_local_password"
	// ReasonNoAppPassword: a profile with password = "per_profile" and
	// no password of the application (SPEC §31.3).
	ReasonNoAppPassword Reason = "no_app_password"
	// ReasonPasswordExpired: the own password or the password of the
	// application the profile takes is past its age (SPEC §31.9).
	ReasonPasswordExpired Reason = "password_expired"
	// ReasonTOTPNotEnrolled: a second_factor = "totp" profile and an
	// account without 2FA (SPEC §19.3).
	ReasonTOTPNotEnrolled Reason = "totp_not_enrolled"
	// ReasonTOTPInvalid: the 2FA code after the password is wrong, used
	// or missing.
	ReasonTOTPInvalid Reason = "totp_invalid"
	// ReasonTOTPNeighbor: the 2FA code is the right one of the 30 seconds
	// before or after, which totp.tolerance leaves out (SPEC §43.2). Nobody
	// guessed it: it counts against nobody.
	ReasonTOTPNeighbor Reason = "totp_neighbor"
	// ReasonTOTPReplayed: the 2FA code was used already in a profile
	// whose passwords the directory checks (SPEC §35.2); the password was
	// not checked.
	ReasonTOTPReplayed Reason = "totp_replayed"
	// ReasonBusy: no hash slot became free in time (vault.hash.max_parallel);
	// the password was not checked.
	ReasonBusy Reason = "busy"
	// ReasonStoreError: the record of the account could not be read from
	// the store; the password was not checked.
	ReasonStoreError Reason = "store_error"
	// ReasonServiceRefused: the directory refuses the service account of
	// the upstream, and nobody signs in through it (SPEC §32.4); the
	// password was not checked.
	ReasonServiceRefused Reason = "service_refused"
	// ReasonAccountInactive: the account is locked in ALDAP for
	// inactivity (SPEC §34); the password was not checked.
	ReasonAccountInactive Reason = "account_inactive"
	// The password was right in a profile that asks the person to confirm
	// the sign-in (SPEC §36): the term ended, the person denied it, too
	// many requests wait, the approvals of the account are paused, or the
	// request was canceled (the client left, an administrator, the stop
	// of the core).
	ReasonApproveTimeout  Reason = "approve_timeout"
	ReasonApproveDenied   Reason = "approve_denied"
	ReasonApproveBusy     Reason = "approve_busy"
	ReasonApprovePaused   Reason = "approve_paused"
	ReasonApproveCanceled Reason = "approve_canceled"
	// ReasonApproveWindowClosed: the password was right in a profile whose
	// sign-in people open beforehand, and it was not open (SPEC §36.5).
	ReasonApproveWindowClosed Reason = "approve_window_closed"
	// ReasonApproveNotEnrolled: such a profile and an account without 2FA,
	// which has no page to confirm on; the password was not checked.
	ReasonApproveNotEnrolled Reason = "approve_not_enrolled"
	// ReasonAppInactive: access of the account to the application was
	// taken away for inactivity (SPEC §34); the password was not checked.
	ReasonAppInactive Reason = "app_inactive"
	// ReasonRecipientClosed: the application gets no data of people, for
	// its settings do not say where it keeps them (SPEC §47.5).
	ReasonRecipientClosed Reason = "recipient_closed"
)

// adDataRe extracts the data code of an AcceptSecurityContext diagnostic.
var adDataRe = regexp.MustCompile(`AcceptSecurityContext error, data ([0-9A-Fa-f]+)`)

// adData maps AD data codes to reasons (SPEC §4.3). 530 (logon hours) and
// 531 (workstation restriction) are reported as disabled: the account cannot
// log in now and the client is told invalidCredentials either way.
var adData = map[string]Reason{
	"525": ReasonUnknownAccount,
	"52e": ReasonInvalidPassword,
	"530": ReasonDisabled,
	"531": ReasonDisabled,
	"532": ReasonExpired,
	"533": ReasonDisabled,
	"701": ReasonExpired,
	"773": ReasonMustChange,
	"775": ReasonLockedInAD,
}

// BindError is a failed user bind: the event carries Reason. The client gets
// invalidCredentials, unless DirectoryFault reports a refusal of the
// directory's own (SPEC §4.3).
type BindError struct {
	Reason Reason
	// Data is the AD data code ("52e"), "" for non-AD servers.
	Data string
	Err  error
}

// Error never includes the password. A credential failure is reported by
// its reason (and AD data code) only; a directory failure (upstream_error:
// signing required, TLS required, server error) names the LDAP result so
// an operator sees why the directory refused, not a generic word.
func (e *BindError) Error() string {
	if e.Reason == ReasonUpstreamError && e.Err != nil {
		return fmt.Sprintf("bind failed: %s: %v", e.Reason, e.Err)
	}
	if e.Data != "" {
		return fmt.Sprintf("bind failed: %s (data %s)", e.Reason, e.Data)
	}
	return fmt.Sprintf("bind failed: %s", e.Reason)
}

// Unwrap returns the underlying LDAP error.
func (e *BindError) Unwrap() error { return e.Err }

// directoryFaults are the results of a bind that concern the connection or
// the server, never the account named: the server could not read the
// request (protocolError), does not take the method (authMethodNotSupported),
// requires signing or a stronger method (strongerAuthRequired, the LDAP
// signing of Active Directory) or a TLS connection (confidentialityRequired).
var directoryFaults = map[uint16]bool{
	ldap.LDAPResultProtocolError:           true,
	ldap.LDAPResultAuthMethodNotSupported:  true,
	ldap.LDAPResultStrongAuthRequired:      true,
	ldap.LDAPResultConfidentialityRequired: true,
}

// DirectoryFault reports whether an upstream_error bind was refused for a
// reason of the directory's own, answered as for a server that is down
// (SPEC §4.3). Any other result keeps the answer of a wrong password:
// directories answer the state or the existence of an account with other
// codes before they check the password (389 Directory Server:
// unwillingToPerform for an inactivated account, constraintViolation for one
// locked by its password policy, noSuchObject for an unknown user of PAM
// pass-through), and a different answer would tell which accounts exist.
func (e *BindError) DirectoryFault() bool {
	var le *ldap.Error
	return e.Reason == ReasonUpstreamError && errors.As(e.Err, &le) && directoryFaults[le.ResultCode]
}

// Level is the event level for the reason: locked_in_ad is medium (the
// attack reached the directory), everything else low.
func (e *BindError) Level() string {
	if e.Reason == ReasonLockedInAD {
		return "medium"
	}
	return "low"
}

// ClassifyBindError maps an error returned by a simple bind to a Reason.
// nil → ReasonNone; invalidCredentials → the AD data code, or
// invalid_password when there is none; anything else → upstream_error.
func ClassifyBindError(err error) (Reason, string) {
	if err == nil {
		return ReasonNone, ""
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return ReasonUpstreamError, ""
	}
	if m := adDataRe.FindStringSubmatch(err.Error()); m != nil {
		code := strings.ToLower(m[1])
		if r, ok := adData[code]; ok {
			return r, code
		}
		return ReasonInvalidPassword, code
	}
	return ReasonInvalidPassword, ""
}

// IsCredentialFailure reports whether err is a BindError (not a transport error).
func IsCredentialFailure(err error) bool {
	var be *BindError
	return errors.As(err, &be)
}
