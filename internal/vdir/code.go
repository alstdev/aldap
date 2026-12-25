package vdir

// This file: the second factor of a bind whose password the directory
// checks (auth = "upstream" with a second_factor, SPEC §35.2, §35.3,
// §36.1; an account without the password of ALDAP in a transition period,
// §35.7). A code is checked first: without a good one the password does
// not reach the directory, so its lockout counter does not move and the
// password cannot be tried through ALDAP. A password without a code goes
// to the directory only where the person confirms the sign-in after.

import (
	"bytes"
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// AccountCodes checks the 2FA codes of accounts (*vault.Vault).
type AccountCodes interface {
	TOTPEnrolled(key string) (bool, error)
	// LookTOTP tells what a code is without marking its step as used.
	LookTOTP(key, code string) (vault.CodeState, uint64, error)
	// UseTOTP marks the step as used; false when it was used meanwhile.
	UseTOTP(key string, step uint64) (bool, error)
}

// goodCode is a code LookTOTP accepted: the account key and the step to
// mark once the directory accepted the password.
type goodCode struct {
	key  string
	step uint64
}

// secondStep is what a bind with a password of the directory needs besides
// that password: the code to use up, or an answer of the person of the
// account key.
type secondStep struct {
	code         *goodCode
	ask          bool
	key, account string
}

// secondFirst reports whether the profile looks at its second factor
// before the directory sees the password.
func (d *Directory) secondFirst() bool {
	return d.asksSecond() && d.rules.Auth != "local"
}

// guardHash is what the guard and the detectors know the password of a
// bind by. A profile with a second factor keeps nothing derived from the
// directory password, not even a salted hash (SPEC §35.1): the hash is of
// the code alone ("" and all when the string has none), and a password the
// person confirms after has none, so nothing holds back or remembers the
// same one; nor does a profile with 2FA in a transition period in which it
// takes that password (SPEC §35.7), unless the name is of an account with a
// password of ALDAP. The technical login has no code.
func (d *Directory) guardHash(name string, password []byte) string {
	if d.clientBindName(name) || !d.secondFirst() && !d.codeFallbackName(name) {
		return d.o.Guard.HashPassword(password)
	}
	_, code, ok := d.splitDirectory(password)
	if !ok && d.asksPerson() {
		return ""
	}
	return d.o.Guard.HashPassword([]byte("2fa\x00" + code))
}

// splitDirectory splits a string typed for a password of the directory. It
// is read one way only, for at most one bind in the directory: where a
// password without a code is accepted too, a code is told only by the
// separator before it (SPEC §36.1).
func (d *Directory) splitDirectory(password []byte) (pw []byte, code string, ok bool) {
	if !config.TakesCode(d.rules.SecondFactor) {
		return nil, "", false
	}
	pw, code, ok = totp.SplitPassword(password)
	if !ok || d.asksPerson() && !bytes.HasSuffix(pw, []byte{totp.Separator}) {
		return nil, "", false
	}
	return totp.WithoutSeparator(pw), code, true
}

// codeFallbackName reports whether the password of a bind may be that of
// the directory with a 2FA code in an auth = "local" profile: the
// transition period takes it, and the name is not known to be of an
// account that has a password the profile takes.
func (d *Directory) codeFallbackName(name string) bool {
	if d.rules.Auth != "local" || !d.asksSecond() || d.o.Local == nil || !d.fromDirectory(true) {
		return false
	}
	rd, err := d.replicaData()
	if err != nil {
		return true
	}
	u := rd.find(strings.TrimSpace(name), d.rules.NormalizeBindName(name), d.rules.Kind == "ad")
	if u == nil {
		return true
	}
	lacks, err := d.lacksPassword(u.acct.Key())
	return err != nil || lacks
}

// clientBindName reports whether a bind name is the technical login of
// the profile (client_bind.dn), however it is spelled.
func (d *Directory) clientBindName(name string) bool {
	dn, err := ldapfilter.ParseDN(strings.TrimSpace(name))
	return err == nil && d.rules.IsClientBindDN(dn)
}

// lookSecond checks the code at the end of password for the account the
// bind resolved to. It returns the directory password without the code and
// the separator, and what is left to do after the bind: mark the code or
// ask the person. res is a refusal, with nothing sent to the directory.
func (d *Directory) lookSecond(b *bindCtx, password []byte) (rest []byte, next secondStep, res *listener.Result) {
	u, res := d.codeAccount(b)
	if res != nil {
		return nil, next, res
	}
	return d.checkSecondFirst(b, u, password)
}

// checkSecondFirst is lookSecond for an account of the copy.
func (d *Directory) checkSecondFirst(b *bindCtx, u *replicaUser, password []byte) (rest []byte, next secondStep, res *listener.Result) {
	key := u.acct.Key()
	enrolled, err := d.o.Codes.TOTPEnrolled(key)
	if err != nil {
		return nil, next, d.codeError(b, err)
	}
	pw, digits, ok := d.splitDirectory(password)
	if !enrolled && d.asksPerson() {
		ok = false // no code can be meant: all of it is the password
	}
	switch none, err := d.noSecond(key, enrolled, ok); {
	case err != nil:
		return nil, next, d.codeError(b, err)
	case none:
		// Counted for the address only: applications with a saved
		// password must not lock a person who has not connected 2FA yet.
		b.reason = d.notEnrolled()
		return nil, next, refusal()
	}
	if !ok && d.asksPerson() {
		return password, secondStep{ask: true, key: key, account: u.acct.Name()}, nil
	}
	if !ok || len(pw) == 0 {
		b.reason = upstream.ReasonTOTPInvalid
		return nil, next, refusal()
	}
	state, step, err := d.o.Codes.LookTOTP(key, digits)
	switch {
	case err != nil:
		return nil, next, d.codeError(b, err)
	case state == vault.CodeUsed:
		b.reason = upstream.ReasonTOTPReplayed
		return nil, next, refusal()
	case state == vault.CodeNeighbor:
		b.reason = upstream.ReasonTOTPNeighbor
		return nil, next, refusal()
	case state != vault.CodeGood:
		b.reason = upstream.ReasonTOTPInvalid
		return nil, next, refusal()
	}
	return pw, secondStep{code: &goodCode{key: key, step: step}}, nil
}

// codeAccount is the account of the directory copy the bind resolved to:
// its record key is the one the 2FA is kept under. Without the store or a
// copy nobody can be told from an account without 2FA: every name gets the
// same answer.
func (d *Directory) codeAccount(b *bindCtx) (*replicaUser, *listener.Result) {
	wait := func(r upstream.Reason) (*replicaUser, *listener.Result) {
		b.reason = r
		res := unavailable()
		return nil, &res
	}
	if d.o.Codes == nil || d.o.Store == nil || d.o.Store.Locked() {
		return wait(upstream.ReasonStoreLocked)
	}
	if d.o.Replica == nil {
		return wait(upstream.ReasonUpstreamError)
	}
	rd, err := d.replicaData()
	if err != nil {
		return wait(upstream.ReasonUpstreamError)
	}
	if d.keyScheme().Moving {
		return wait(upstream.ReasonKeysMoving)
	}
	u := rd.lookupEntry(b.guid, b.target, d.rules.Kind == "ad")
	if !b.resolved || u == nil {
		b.reason = upstream.ReasonUnknownAccount
		return nil, refusal()
	}
	return u, nil
}

// useCode marks the code as used after the directory accepted the
// password; res refuses the bind when another one used it meanwhile.
func (d *Directory) useCode(b *bindCtx, code goodCode) *listener.Result {
	ok, err := d.o.Codes.UseTOTP(code.key, code.step)
	switch {
	case err != nil:
		return d.codeError(b, err)
	case !ok:
		b.reason = upstream.ReasonTOTPReplayed
		return refusal()
	}
	return nil
}

// codeError answers a bind whose code could not be checked: 2FA reset
// meanwhile, the store locked or a record unreadable.
func (d *Directory) codeError(b *bindCtx, err error) *listener.Result {
	res := listener.Result{Code: ldap.LDAPResultInvalidCredentials}
	switch {
	case errors.Is(err, vault.ErrNotFound):
		b.reason = d.notEnrolled()
		return &res
	case errors.Is(err, store.ErrLocked):
		b.reason = upstream.ReasonStoreLocked
	default:
		b.reason = upstream.ReasonStoreError
		d.log.Error("2FA code not checked", "conn_id", b.conn.ID(), "err", err)
	}
	res = unavailable()
	return &res
}
