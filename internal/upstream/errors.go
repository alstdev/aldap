package upstream

import "errors"

// Sentinel errors, matched with errors.Is.
var (
	// ErrUnavailable reports that no upstream server could serve the request.
	ErrUnavailable = errors.New("upstream unavailable")
	// ErrAbsoluteFalse reports a filter that can never match; no query is sent.
	ErrAbsoluteFalse = errors.New("filter is absolute false")
	// ErrEmptyPassword reports a user bind without a password (anonymous).
	ErrEmptyPassword = errors.New("empty password")
	// ErrClosed reports use after Close.
	ErrClosed = errors.New("upstream closed")
	// ErrPoolExhausted reports that no pooled connection became free in time.
	ErrPoolExhausted = errors.New("connection pool exhausted")
	// ErrReferral reports a referral result (code 10); referrals are never followed.
	ErrReferral = errors.New("referral not followed")
	// ErrTooLarge reports a search whose result exceeds SearchRequest.MaxBytes.
	ErrTooLarge = errors.New("the result is too large")
	// ErrConnect wraps every failure to establish a usable connection
	// (dial, TLS, StartTLS, service bind); it counts against the server.
	ErrConnect = errors.New("connect failed")
	// ErrNoAnswer reports a user bind whose password was sent and whose
	// answer never came: the directory may have checked the password and
	// counted a wrong one, so it is sent to no other server and the
	// limits count it (SPEC §5.2, §38.1).
	ErrNoAnswer = errors.New("the password was sent and no answer came")
	// errSent stops the search for another server after an answer that
	// the server is busy or unavailable: the password was sent.
	errSent = errors.New("the password was sent")
	// ErrServiceRefused reports that the directory answered the bind of
	// the service account with anything but success: nobody signs in
	// through the upstream (SPEC §32.4). It is not ErrUnavailable: a copy
	// is used only where on_service_refusal allows it.
	ErrServiceRefused = errors.New("the directory refuses the service account")
)
