// Package core is the client of the web containers for the API of the
// core (SPEC §20.2). It is the only way the administrator panel and the
// user page reach the service: the web containers hold no store, no keys
// and no directory secrets, only the token of their role.
package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"aldap/internal/useragent"
)

// Request headers of the web API (docs/openapi.yaml).
const (
	headerSession     = "X-Aldap-Session"
	headerCSRF        = "X-Aldap-Csrf"
	headerClientAddr  = "X-Aldap-Client-Addr"
	headerClientProxy = "X-Aldap-Client-Proxy"
	headerClientAgent = "X-Aldap-Client-Agent"
	headerEgress      = "X-Aldap-Web-Egress"
)

// Bounds of a call.
const (
	// DefaultTimeout covers a sign-in that waits for a free password check.
	DefaultTimeout = 15 * time.Second
	maxResponse    = 4 << 20
)

// Sentinel errors of a call; test them with errors.Is.
var (
	// ErrUnavailable: the core did not answer, or answered that it cannot
	// serve the call now.
	ErrUnavailable = errors.New("core: not available")
	// ErrSession: there is no valid session; the person signs in again.
	ErrSession = errors.New("core: session required")
	// ErrCredentials: the sign-in was refused.
	ErrCredentials = errors.New("core: sign-in refused")
	// ErrBusy: too many sign-ins are being checked; the person retries.
	ErrBusy = errors.New("core: busy")
	// ErrForbidden: the role does not allow the action.
	ErrForbidden = errors.New("core: forbidden")
	// ErrRole: only an administrator changes this entry of the own
	// directory: it gives or has a role of the console.
	ErrRole = errors.New("core: only an administrator changes the entry")
	// ErrStepUp: the action needs a fresh 2FA code.
	ErrStepUp = errors.New("core: fresh 2FA code required")
	// ErrCode: the 2FA code was not accepted.
	ErrCode = errors.New("core: 2FA code not accepted")
	// ErrCodeRequired: a deletion or a mass action of the own directory
	// needs a 2FA code: the last check is older than the confirmation
	// window.
	ErrCodeRequired = errors.New("core: 2FA code required")
	// ErrLink: the name or the code of a link is not valid.
	ErrLink = errors.New("core: link not valid")
	// ErrSessionKey: the sign-in to the console came without the key the
	// page creates in the browser (SPEC §33.7), or an action of the user
	// page belongs to a session without one (SPEC §36.6).
	ErrSessionKey = errors.New("core: the browser did not create the key of the session")
	// ErrOldCookie: the signature came with a replaced cookie; the next
	// one, with the new cookie, extends the session.
	ErrOldCookie = errors.New("core: the cookie was replaced")
	// ErrChallenge: the challenge is unknown, used or too old; the page
	// asks for a new one.
	ErrChallenge = errors.New("core: ask for a new challenge")
	// ErrUnsigned: the action came without the signature of the browser
	// over a challenge that names it.
	ErrUnsigned = errors.New("core: the action needs a signature of the browser")
	// ErrAddress: the action is accepted only from the address of the
	// sign-in (SPEC §36.6).
	ErrAddress = errors.New("core: the address is not the one of the sign-in")
	// ErrApprovalGone: the request to confirm a sign-in does not wait any
	// more; ErrNoCode: the session did not pass the 2FA code.
	ErrApprovalGone = errors.New("core: the request does not wait for an answer")
	ErrNoCode       = errors.New("core: the session did not pass a 2FA code")
	// ErrApprovalsPaused: the approvals of the account are paused.
	ErrApprovalsPaused = errors.New("core: the approvals of the account are paused")
	// ErrPermit: the call needs the permission of the server (SPEC
	// §33.4).
	ErrPermit = errors.New("core: permission of the server required")
	// ErrTooManyRequests: too many requests for a permission of the
	// server wait for an answer.
	ErrTooManyRequests = errors.New("core: too many requests wait for an answer")
	// ErrCSRF: the call did not carry the token of the session.
	ErrCSRF = errors.New("core: session token mismatch")
	// ErrNotFound: the object of the call does not exist.
	ErrNotFound = errors.New("core: not found")
	// ErrInvalid: the core refused the values of the call.
	ErrInvalid = errors.New("core: invalid request")
	// ErrConflict: the state of the object does not allow the action.
	ErrConflict = errors.New("core: conflict")
	// ErrStoreLocked: the password storage is locked.
	ErrStoreLocked = errors.New("core: password storage locked")
	// ErrPolicy: the password policy refuses a new password; Error.Rules
	// names the rules.
	ErrPolicy = errors.New("core: password refused by the policy")
	// ErrStep: a step of a console link was taken out of order; the link
	// starts again from its first step.
	ErrStep = errors.New("core: start the link again")
	// ErrTOTPRequired: the password of an account with a role in the
	// console was right, but no authenticator app is connected with a
	// link from an administrator.
	ErrTOTPRequired = errors.New("core: authenticator app connected with a link required")
	// ErrRestoreByAdmin: access to the application is given back by an
	// operator or an administrator only (SPEC §34.4).
	ErrRestoreByAdmin = errors.New("core: access is given back by IT")
	// ErrNoTOTP: the action needs a 2FA code and no authenticator app is
	// connected.
	ErrNoTOTP = errors.New("core: no authenticator app connected")
	// ErrStopped: the sign-in is stopped while the directory refuses the
	// service account of ALDAP (SPEC §32.4).
	ErrStopped = errors.New("core: sign-in stopped, the directory refuses the service account")
	// ErrNotAllowed refuses a change the configuration file does not let
	// the console make (SPEC §32.11).
	ErrNotAllowed = errors.New("core: not allowed by the configuration file")
)

// Error is a refusal of the core.
type Error struct {
	Status int
	// Code is the machine-readable code of the refusal.
	Code string
	// Message is the text of the core for logs; it is never shown to a
	// person.
	Message string
	// Rules names the rules of the password policy a new password breaks
	// (ErrPolicy).
	Rules []string
	// Words are the words of the organization found in the password: only
	// the person who typed it is told them, never a log.
	Words []string
	// Field names the refused value of a change of the own directory.
	Field string
	// Profiles names the applications that search in a unit the core
	// refused to rename, move or delete (code in_use).
	Profiles []string
	// Check is the list of a mass action again, when it changed since its
	// confirmation (code confirm).
	Check *DirBulkCheck
	// Count is the number of entries with a value that a change of a
	// custom field affects (code confirm).
	Count *int
	// Import is the new check of an import whose check no longer holds
	// (codes changed and confirm).
	Import *ImportCheck
	// Line is the line of a file that does not parse (code format).
	Line int
	// Names are the names of accounts in an own hint under the user name
	// (code confirm): for the person who saves it, never for a log.
	Names []string
}

func (e *Error) Error() string {
	return fmt.Sprintf("core: %d %s: %s", e.Status, e.Code, e.Message)
}

// codeErrors maps the codes of the core to the sentinel errors.
var codeErrors = map[string]error{
	"session_required": ErrSession, "invalid_credentials": ErrCredentials, "busy": ErrBusy,
	"step_up_required": ErrStepUp, "invalid_code": ErrCode, "code_required": ErrCodeRequired, "invalid_link": ErrLink,
	"csrf_failed": ErrCSRF, "store_locked": ErrStoreLocked, "policy": ErrPolicy,
	"notice_required": ErrNoticeRequired, "notice_changed": ErrNoticeChanged, "unchanged": ErrUnchanged,
	"controller_required": ErrControllerRequired, "request_open": ErrRequestOpen, "request_closed": ErrRequestClosed,
	"no_copy": ErrNoCopy, "breach_closed": ErrBreachClosed, "link_step": ErrStep, "totp_required": ErrTOTPRequired,
	"service_refused": ErrStopped, "not_allowed": ErrNotAllowed, "restore_by_admin": ErrRestoreByAdmin, "no_totp": ErrNoTOTP,
	"no_session_key": ErrSessionKey, "old_cookie": ErrOldCookie, "challenge_invalid": ErrChallenge,
	"approval_gone": ErrApprovalGone, "approvals_paused": ErrApprovalsPaused, "session_without_code": ErrNoCode, "address_changed": ErrAddress, "action_unsigned": ErrUnsigned, "permit_required": ErrPermit, "too_many_requests": ErrTooManyRequests,
	// A refused token or source is a fault of the deployment, not of the
	// person: the page says the service is not available.
	"unauthorized": ErrUnavailable, "forbidden_source": ErrUnavailable, "wrong_role": ErrUnavailable,
}

// Is maps the refusal to the sentinel errors: by its code, else by its
// status.
func (e *Error) Is(target error) bool {
	if byCode, ok := codeErrors[e.Code]; ok {
		return target == byCode
	}
	switch target {
	case ErrRole:
		return e.Status == http.StatusForbidden && e.Code == "role_protected"
	case ErrForbidden:
		return e.Status == http.StatusForbidden && (e.Code == "forbidden" || e.Code == "wrong_step")
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	case ErrConflict:
		return e.Status == http.StatusConflict
	case ErrInvalid:
		return e.Status == http.StatusBadRequest || e.Status == http.StatusUnprocessableEntity
	case ErrUnavailable:
		return e.Status >= 500
	}
	return false
}

// Caller is the browser a call is made for.
type Caller struct {
	// Addr is the address of the person's browser.
	Addr netip.Addr
	// Proxy reports that Addr belongs to a reverse proxy of
	// trusted_proxies: the address of the person is not known.
	Proxy bool
	// Agent is the User-Agent of the browser; the core gets only the
	// names of the browser and its system (SPEC §42.14).
	Agent string
	// Session and CSRF are the session of the person and its token; empty
	// for a call without a session.
	Session string
	CSRF    string
	// Renewed gets the new identifier of the session when the core gives it
	// one with an answer (a 2FA code confirmed an action): the cookie of the
	// browser is replaced with the same page.
	Renewed func(session string)
}

// Options configure a Client.
type Options struct {
	// URL is the address of the web API of the core; https only.
	URL string
	// CA is the PEM bundle the certificate of the core is checked against;
	// no other authority is trusted.
	CA []byte
	// Token is the token of the web client.
	Token string
	// Timeout bounds one call (default DefaultTimeout).
	Timeout time.Duration
	// Strict refuses unknown fields in the answers (contract tests).
	Strict bool
}

// Client calls the web API of the core.
type Client struct {
	base   string
	token  string
	strict bool
	hc     *http.Client
	// long serves the checks and the imports of the Import page, which
	// may take up to ImportTimeout.
	long *http.Client
	// egress is what of the outgoing connections of this container is
	// limited (internal/egress); empty: not told.
	egress string
}

// SetEgress sets what every call tells the core about the limit of the
// outgoing connections of this container (SPEC §43.5). It is called before
// the first call.
func (c *Client) SetEgress(state string) { c.egress = state }

// ImportTimeout bounds a check or an import of the Import page: a
// directory server with many entries takes long to read.
const ImportTimeout = 3 * time.Minute

// New checks the options and returns a client. It does not connect.
func New(o Options) (*Client, error) {
	u, err := url.Parse(o.URL)
	if err != nil || u.Host == "" {
		return nil, errors.New("core: the address of the core is not a URL")
	}
	if u.Scheme != "https" {
		return nil, errors.New("core: the address of the core must start with https://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return nil, errors.New("core: the address of the core must be https://host:port without a path")
	}
	if o.Token == "" {
		return nil, errors.New("core: the token of the web client is empty")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(o.CA) {
		return nil, errors.New("core: the CA file holds no certificate")
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	tr := &http.Transport{
		// The token never travels through a proxy of the environment.
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	longTr := tr.Clone()
	longTr.ResponseHeaderTimeout = ImportTimeout
	// The core never redirects; a redirect would carry the token away.
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		base: "https://" + u.Host, token: o.Token, strict: o.Strict,
		hc:   &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: noRedirect},
		long: &http.Client{Transport: longTr, Timeout: ImportTimeout + 15*time.Second, CheckRedirect: noRedirect},
	}, nil
}

// do sends one call. in is encoded as the JSON body when not nil; out
// receives the JSON answer when not nil, or the answer as it is when it
// is a *[]byte.
func (c *Client) do(ctx context.Context, who Caller, method, path string, in, out any) error {
	return c.sendJSON(ctx, c.hc, who, method, path, in, out)
}

// sendJSON sends one call through hc with in as its JSON body when not nil.
func (c *Client) sendJSON(ctx context.Context, hc *http.Client, who Caller, method, path string, in, out any) error {
	var body []byte
	contentType := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("core: encode the request: %w", err)
		}
		body, contentType = b, "application/json"
	}
	return c.send(ctx, hc, who, method, path, contentType, body, out)
}

// send sends one call with body of contentType ("" for none) through hc.
func (c *Client) send(ctx context.Context, hc *http.Client, who Caller, method, path, contentType string, body []byte, out any) error {
	resp, err := c.open(ctx, hc, who, method, path, contentType, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do with a close error of a read body
	data, err := readAnswer(resp, method, path)
	if err != nil {
		return err
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if raw, ok := out.(*[]byte); ok {
		// A file the page hands over as it is (an export).
		*raw = data
		return nil
	}
	if list, ok := out.(*EventList); ok {
		list.Source = resp.Header.Get(eventsSourceHeader)
		out = &list.Records
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if c.strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%w: %s %s: decode the answer: %w", ErrUnavailable, method, path, err)
	}
	return nil
}

// readAnswer reads an answer of at most maxResponse bytes.
func readAnswer(resp *http.Response, method, path string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s %s: read the answer: %w", ErrUnavailable, method, path, err)
	}
	if len(data) > maxResponse {
		return nil, fmt.Errorf("%w: %s %s: the answer is too large", ErrUnavailable, method, path)
	}
	return data, nil
}

// open sends one call and returns the answer of a success with its body
// unread: the caller closes it. An answer of 300 or more is read and
// returned as the error.
func (c *Client) open(ctx context.Context, hc *http.Client, who Caller, method, path, contentType string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if contentType != "" {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, fmt.Errorf("core: build the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.egress != "" {
		req.Header.Set(headerEgress, c.egress)
	}
	if who.Addr.IsValid() {
		req.Header.Set(headerClientAddr, who.Addr.Unmap().String())
		if who.Proxy {
			req.Header.Set(headerClientProxy, "1")
		}
	}
	req.Header.Set(headerClientAgent, useragent.Parse(who.Agent).String())
	if who.Session != "" {
		req.Header.Set(headerSession, who.Session)
	}
	if who.CSRF != "" {
		req.Header.Set(headerCSRF, who.CSRF)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The error of net/http names the URL, never the token.
		return nil, fmt.Errorf("%w: %s %s: %w", ErrUnavailable, method, path, unwrapURL(err))
	}
	if id := resp.Header.Get(headerSession); id != "" && who.Renewed != nil {
		who.Renewed(id) // with a refusal of the action too: the code was right
	}
	if resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do with a close error of a read body
	data, err := readAnswer(resp, method, path)
	if err != nil {
		return nil, err
	}
	var e struct {
		Error    string        `json:"error"`
		Code     string        `json:"code"`
		Rules    []string      `json:"rules"`
		Words    []string      `json:"words"`
		Field    string        `json:"field"`
		Profiles []string      `json:"profiles"`
		Check    *DirBulkCheck `json:"check"`
		Count    *int          `json:"count"`
		Import   *ImportCheck  `json:"import"`
		Line     int           `json:"line"`
		Names    []string      `json:"names"`
	}
	if json.Unmarshal(data, &e) != nil || e.Code == "" {
		return nil, fmt.Errorf("%w: %s %s: status %d", ErrUnavailable, method, path, resp.StatusCode)
	}
	return nil, &Error{Status: resp.StatusCode, Code: e.Code, Message: e.Error, Rules: e.Rules, Words: e.Words, Field: e.Field, Profiles: e.Profiles, Check: e.Check, Count: e.Count, Names: e.Names,
		Import: e.Import, Line: e.Line}
}

// unwrapURL drops the *url.Error wrapper, which repeats the method and
// the address.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// seg escapes one path segment.
func seg(s string) string { return url.PathEscape(s) }
