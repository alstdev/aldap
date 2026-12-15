package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/go-ldap/ldap/v3"
)

// Classes of the cause why a server cannot be used (SPEC §32.4).
const (
	// CauseDNS: the name of the server does not resolve.
	CauseDNS = "dns"
	// CauseConnectRefused: the server refused the TCP connection.
	CauseConnectRefused = "connect_refused"
	// CauseTimeout: no answer in time (connection, TLS, bind or search).
	CauseTimeout = "timeout"
	// CauseConnect: another failure of the connection.
	CauseConnect = "connect"
	// CauseTLS: the TLS handshake or StartTLS failed.
	CauseTLS = "tls"
	// CauseServiceBind: the directory answered the bind of the service
	// account with a result other than success.
	CauseServiceBind = "service_bind"
	// CauseStrongerAuth: the directory requires signing or TLS for the
	// bind of the service account (strongerAuthRequired,
	// confidentialityRequired).
	CauseStrongerAuth = "stronger_auth"
	// CauseError: any other failure (the root DSE or the base of the
	// health check could not be read).
	CauseError = "error"
)

// Cause tells why a server cannot be used. It never holds a DN or a
// password.
type Cause struct {
	// Class is one of the Cause* classes.
	Class string `json:"class"`
	// ResultCode is the LDAP result of a refused bind of the service
	// account; 0 for a failure without an answer.
	ResultCode int `json:"reason_code,omitempty"`
	// ADData is the data code of Active Directory ("52e") in that result.
	ADData string `json:"ad_data,omitempty"`
}

// Refusal reports an answer of the directory to the bind of the service
// account other than success: nobody signs in through the upstream
// (SPEC §32.4). A failure without an answer is not a refusal.
func (c Cause) Refusal() bool { return c.Class == CauseServiceBind || c.Class == CauseStrongerAuth }

// credentialData are the AD data codes that refuse the credentials of the
// account itself: another bind with them only counts towards a lockout of
// the account (SPEC §32.4).
var credentialData = map[string]bool{"52e": true, "525": true, "532": true, "533": true, "701": true, "773": true, "775": true}

// Credential reports a refusal of the credentials of the service account:
// invalidCredentials with one of the credential codes of Active Directory,
// or without a code (a directory other than Active Directory). The binds
// of the account stop until the secret or the configuration changes or an
// administrator asks to check again.
func (c Cause) Credential() bool {
	return c.Class == CauseServiceBind && c.ResultCode == int(ldap.LDAPResultInvalidCredentials) && (c.ADData == "" || credentialData[c.ADData])
}

// adText explains the data codes of Active Directory (SPEC §32.4).
var adText = map[string]string{
	"52e": "invalid password",
	"525": "no such account",
	"530": "sign-in not permitted at this time",
	"531": "sign-in not permitted from this workstation",
	"532": "password expired",
	"533": "account disabled",
	"701": "account expired",
	"773": "password must be changed",
	"775": "account locked out",
}

// Text describes the cause in words for the log, aldapctl and aldap check.
func (c Cause) Text() string {
	switch c.Class {
	case CauseDNS:
		return "the server name does not resolve"
	case CauseConnectRefused:
		return "the server refused the connection"
	case CauseTimeout:
		return "no answer in time"
	case CauseConnect:
		return "the connection failed"
	case CauseTLS:
		return "TLS failed"
	case CauseStrongerAuth:
		return "the directory refuses the service account: it requires LDAP signing or TLS (use ldaps:// or starttls = true)"
	case CauseServiceBind:
		what := ldap.LDAPResultCodeMap[uint16(c.ResultCode)] //nolint:gosec // G115: a result code of go-ldap
		if what == "" {
			what = fmt.Sprintf("result %d", c.ResultCode)
		}
		if t, ok := adText[c.ADData]; ok {
			what = t + " (AD " + c.ADData + ")"
		} else if c.ADData != "" {
			what += " (AD " + c.ADData + ")"
		}
		return "the directory refuses the service account: " + what
	}
	return "error"
}

// tlsFailure marks a failed TLS handshake or StartTLS of the dialer; its
// text is that of the error it wraps.
type tlsFailure struct{ err error }

func (e tlsFailure) Error() string { return e.err.Error() }
func (e tlsFailure) Unwrap() error { return e.err }

// classify returns the cause of a failure that is not an answer to the
// bind of the service account.
func classify(err error) Cause {
	var rf *RefusalError
	if errors.As(err, &rf) {
		return rf.Cause
	}
	var dnsErr *net.DNSError
	var ne net.Error
	var tf tlsFailure
	switch {
	case err == nil:
		return Cause{}
	case errors.As(err, &dnsErr):
		return Cause{Class: CauseDNS}
	case errors.Is(err, syscall.ECONNREFUSED):
		return Cause{Class: CauseConnectRefused}
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout(), ldap.IsErrorWithCode(err, ldap.LDAPResultTimeout):
		return Cause{Class: CauseTimeout}
	case errors.As(err, &tf):
		return Cause{Class: CauseTLS}
	case isConnError(err):
		return Cause{Class: CauseConnect}
	}
	return Cause{Class: CauseError}
}

// serverResult reports an LDAP result a server sends; the codes 81-97 are
// those of the client library (serverDown, timeout, connectError, ...),
// 200 and above those of go-ldap (network errors).
func serverResult(code uint16) bool {
	return code >= 1 && code <= 80 || code >= 113 && code < 200 || code == ldap.LDAPResultSyncRefreshRequired
}

// serviceBindCause classifies the result of the bind of the service
// account: an answer of the directory (any LDAP result) is a refusal, a
// failure without an answer is classified as a network failure.
func serviceBindCause(err error) (Cause, bool) {
	var le *ldap.Error
	if !errors.As(err, &le) || !serverResult(le.ResultCode) {
		return classify(err), false
	}
	c := Cause{Class: CauseServiceBind, ResultCode: int(le.ResultCode)}
	switch le.ResultCode {
	case ldap.LDAPResultStrongAuthRequired, ldap.LDAPResultConfidentialityRequired:
		c.Class = CauseStrongerAuth
	case ldap.LDAPResultInvalidCredentials:
		_, c.ADData = ClassifyBindError(err)
	}
	return c, true
}

// RefusalError reports that the directory refuses the service account of
// the upstream (SPEC §32.4): errors.Is(err, ErrServiceRefused) holds.
type RefusalError struct {
	// Server is the server that refused.
	Server string
	// Cause is the class and the codes of the refusal.
	Cause Cause
	// Suspended tells that the binds of the account are stopped.
	Suspended bool
	err       error
}

// Error names the server and the cause, never the DN or the password.
func (e *RefusalError) Error() string {
	msg := fmt.Sprintf("%s: %s", e.Server, e.Cause.Text())
	if e.Suspended {
		msg += "; binds of the service account suspended"
	}
	if e.err != nil {
		msg += ": " + e.err.Error()
	}
	return msg
}

// Is matches ErrServiceRefused.
func (e *RefusalError) Is(target error) bool { return target == ErrServiceRefused }

// Unwrap returns the LDAP error of the bind, if any.
func (e *RefusalError) Unwrap() error { return e.err }
