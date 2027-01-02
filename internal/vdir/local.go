package vdir

// This file: the user bind of an auth = "local" profile (SPEC §18.1): the
// account is looked up in the directory copy, the password is ALDAP's
// own. The upstream is asked only in the transition period, for an
// account that has no own password yet (SPEC §18.2).

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// OwnPasswords checks ALDAP's own passwords and the 2FA codes of
// applications (internal/vault).
type OwnPasswords interface {
	// Check compares the password with the hash of the account.
	Check(ctx context.Context, key string, password []byte) (vault.Outcome, error)
	// Dummy spends one hash computation: what a refusal without a hash
	// costs.
	Dummy(ctx context.Context, password []byte) error
	// DummyCost is the average time of Dummy for a password of n bytes; 0
	// before the first.
	DummyCost(n int) time.Duration
	// Has reports whether the account has an own password; it
	// computes nothing.
	Has(key string) (bool, error)
	TOTPEnrolled(key string) (bool, error)
	CheckTOTPReuse(key, scope string, bound []byte, code string, window time.Duration) (vault.CodeState, error)
	// HasApp reports whether the account has a password for the
	// application of profile; it computes nothing (SPEC §31.3).
	HasApp(key, profile string) (bool, error)
	// CheckApp compares the password with the password of the
	// application of profile, as Check does with the own password.
	CheckApp(ctx context.Context, key, profile string, password []byte) (vault.Outcome, error)
	// CheckMainOrApp compares the password with both and always spends
	// two hash computations.
	CheckMainOrApp(ctx context.Context, key, profile string, password []byte) (main, app vault.Outcome, err error)
	// TouchApp marks a sign-in with the password of the application.
	TouchApp(key, profile string)
}

// Capturer checks an account moved from another directory server
// without an own password on that server and keeps a password it accepts
// as the own password (server.mode = standalone, SPEC §26.3).
type Capturer interface {
	// Time is how long the requests of Capture to that server take at most,
	// as a rule, now; 0 once no password is kept any more. A refusal of
	// every name is counted from it (usualTime).
	Time() time.Duration
	// Applies reports whether the capture period runs and the account
	// was moved from the server. It reads memory only.
	Applies(a *dirstate.Account) bool
	// Capture checks the password on the server and keeps it. A refusal
	// of the server is its *upstream.BindError; a server that does not
	// answer, upstream.ErrUnavailable; an account the server does not
	// have or that got a password meanwhile, ErrNotCaptured.
	Capture(ctx context.Context, a *dirstate.Account, password []byte, profile string) error
}

// ErrNotCaptured is returned when the server the account was moved from
// has no entry for it, or the account got an own password while it was
// checked.
var ErrNotCaptured = errors.New("vdir: the password was not checked on the server the account was moved from")

// LocalOptions serve the binds of an auth = "local" profile.
type LocalOptions struct {
	Passwords OwnPasswords
	// Transition returns the end of the transition period of the profile
	// (the zero time: none); nil = none.
	Transition func() time.Time
	// DirectoryPage reports that the user page takes the password of the
	// directory with a 2FA code ([web.portal] password = "directory"): the
	// transition period then concerns a profile with 2FA, which takes both,
	// and one with passwords of applications alone too (SPEC §35.7); nil =
	// no.
	DirectoryPage func() bool
	// Capture keeps the passwords of accounts moved from another server
	// at their binds (server.mode = standalone); nil = none.
	Capture Capturer
	// Change lets a bound account change its own password over LDAP
	// (directory.local.ldap_password_change, SPEC §26.4); nil = refused
	// as a write.
	Change PasswordChanger
	// Activity marks a bind with the own password of the account key
	// (SPEC §32.3); nil = not marked.
	Activity func(key string)
	// Expired reports a password of the account key past its age (SPEC
	// §31.9): kind is vault.AgeMain or vault.AgeApp(profile); nil =
	// passwords have no age.
	Expired func(key, kind string) bool
	// MustChange reports a password of the account key that must be
	// changed before anything else (SPEC §31.9), refused as an expired
	// one; nil = none must.
	MustChange func(key, kind string) bool
	// SignedIn is called after a successful bind of the account key with
	// the name name, with the password of kind (vault.AgeMain,
	// vault.AgeApp(profile)) the bind presented,
	// without the 2FA code, while the bind still holds it: the core
	// checks it against the breached list (SPEC §31.9). It must not keep
	// password; nil = no check.
	SignedIn func(key, name, kind string, password []byte)
	// EndsWithSeparator is called after a successful bind of the account
	// key with the name name in a profile with 2FA whose password of kind
	// itself ends with the separator of the code (SPEC §35.3): it must be
	// changed; nil = nothing.
	EndsWithSeparator func(key, name, kind string)
	// Shadow returns the age of the password the profile accepts for
	// the account key, for the attributes of shadow(5) (SPEC §31.9);
	// false without a password; nil = no such attributes.
	Shadow func(key string) (ShadowAge, bool)
}

// ShadowAge is the age of a password in the days of shadow(5).
type ShadowAge struct {
	// LastChange counts the days since 1970-01-01; Max and Warning are
	// days, Max 0 = no limit.
	LastChange, Max, Warning int64
}

// Where a user bind was checked (bind_ok data.via).
const (
	viaLocal     = "local"
	viaDirectory = "directory"
)

// unavailable is the answer while the own passwords cannot be checked.
func unavailable() listener.Result {
	return listener.Result{Code: ldap.LDAPResultUnavailable, Diagnostic: "temporarily unavailable"}
}

// localBind checks a user bind of an auth = "local" profile. Every
// refusal after the account lookup costs one hash computation or waits as
// long as one, so the answer time tells neither whether the account exists
// nor its state.
func (d *Directory) localBind(ctx context.Context, b *bindCtx, bn profile.BindName, password []byte) listener.Result {
	if d.o.Local == nil || d.o.Store == nil || d.o.Store.Locked() {
		// Own passwords cannot be read until the second key half arrives
		// (SPEC §16.3): every account gets the same answer, known or not.
		b.reason = upstream.ReasonStoreLocked
		return unavailable()
	}
	var rd *replicaData
	if d.o.Replica != nil {
		rd, _ = d.replicaData() //nolint:errcheck // no copy is handled below
	}
	if rd == nil {
		// No copy of the directory yet (first start, no sync): nobody can
		// be told from an unknown account.
		b.reason = upstream.ReasonUpstreamError
		return unavailable()
	}
	u := d.accountNamed(rd, &rd.people, b.name, bn)
	if d.o.Closed {
		d.nameClosed(b, u)
		return d.localRefuse(ctx, b, password, b.reason)
	}
	if u == nil {
		return d.localUnknown(ctx, b, rd, bn, password)
	}
	state, err := d.localState(b, u, password)
	if err != nil {
		return d.localError(b, err)
	}
	account := ratelimit.AccountKey(u.acct.SAM)
	key := account
	if state != "" && account != "" {
		key = stateKey(account, state)
	}
	if !d.rekeyLocal(b, account, key) {
		if b.blocked.Stay {
			return d.localStay(ctx, b, password)
		}
		return *refusal()
	}
	b.target, b.resolved, b.acct = u.up, true, u.acct
	if state != "" {
		// Counted and cached as a refusal of an unknown name, under the
		// key of the state; the event keeps the reason (SPEC §18.1).
		b.guardReason = upstream.ReasonUnknownAccount
		if state == upstream.ReasonPasswordExpired || state == upstream.ReasonMustChange {
			b.password = d.ageKind(u.acct.Key())
		}
		return d.localRefuse(ctx, b, password, state)
	}
	if d.o.Access != nil {
		if r := u.acct.Refusal(d.now(), d.o.Access.RespectLockout); r != "" {
			return d.localRefuse(ctx, b, password, accessReasons[r])
		}
	}
	if d.o.Local.Change != nil {
		b.passwordSet = d.o.Local.Change.SetAt(u.acct.Key())
	}
	return d.localPassword(ctx, b, u, password)
}

// localUnknown refuses a name that nobody of the copy with a record key has.
// The event tells why where the core knows it: an account without a key (SPEC
// §50.2), or one out of the copy with traces of activity (SPEC §32.3).
func (d *Directory) localUnknown(ctx context.Context, b *bindCtx, rd *replicaData, bn profile.BindName, password []byte) listener.Result {
	reason := upstream.ReasonUnknownAccount
	if u := d.accountNamed(rd, &rd.strays, b.name, bn); u != nil {
		b.target, b.resolved, b.acct = u.up, true, u.acct
		if reason = upstream.ReasonNoID; d.blocksActive() && d.o.Blocks.BlockedAccount(&u.acct) {
			reason = upstream.ReasonBlockedLocal
		}
	} else if r := d.lostReason("", strings.TrimSpace(b.name)); r != "" {
		reason = r
	}
	if reason != upstream.ReasonUnknownAccount {
		b.guardReason = upstream.ReasonUnknownAccount
	}
	return d.localRefuse(ctx, b, password, reason)
}

// localLock is the state of an account that ALDAP locked: an ALDAP block, a
// name that waits for a decision or a lock for inactivity; decided is also true for an account the
// access state refuses (refused under its own key, no state).
func (d *Directory) localLock(b *bindCtx, u *replicaUser) (r upstream.Reason, decided bool) {
	if d.blocksActive() && d.o.Blocks.BlockedAccount(&u.acct) {
		return upstream.ReasonBlockedLocal, true
	}
	if d.waits(&u.acct) {
		return upstream.ReasonNameHeld, true
	}
	if d.o.Access != nil && u.acct.Refusal(d.now(), d.o.Access.RespectLockout) != "" {
		return "", true
	}
	if r := d.localInactive(b, u); r != "" {
		return r, true
	}
	return "", false
}

// stateKey is the key the guard counts the refusals of an account in a
// state under (SPEC §18.1: <account>:<reason>). A change of the state
// changes the key, so a pair refused in one state is not refused in the
// next.
func stateKey(account string, state upstream.Reason) string {
	return account + ":" + string(state)
}

// localState is the state of a resolved account that refuses every
// password (SPEC §18.1): an ALDAP block, a lock for inactivity (SPEC
// §34), no 2FA connected in a profile with 2FA, no own password outside
// the transition period; "" for none.
// It reads the store and computes no hash: the guard sees the key of the
// state before a hash is spent. An account the access state refuses is
// refused under its own key.
func (d *Directory) localState(b *bindCtx, u *replicaUser, password []byte) (upstream.Reason, error) {
	if r, decided := d.localLock(b, u); decided {
		return r, nil
	}
	lp := d.o.Local.Passwords
	key := u.acct.Key()
	second := d.asksSecond()
	if second {
		enrolled, err := lp.TOTPEnrolled(key)
		if err != nil {
			return "", err
		}
		_, _, coded := totp.SplitPassword(password)
		switch none, err := d.noSecond(key, enrolled, coded); {
		case err != nil:
			return "", err
		case none:
			return d.notEnrolled(), nil
		case !coded && !d.asksPerson():
			return "", nil // a wrong code: refused under the account
		}
	}
	hasApp := false
	if d.rules.Password != config.PasswordMain && d.rules.Password != "" {
		var err error
		if hasApp, err = lp.HasApp(key, d.rules.Name); err != nil {
			return "", err
		}
		if d.rules.Password == config.PasswordPerProfile {
			switch {
			case hasApp:
				return d.ageState(key, false, true), nil
			case d.opensFromDirectory(key, second):
				return "", nil // checked in the directory (SPEC §35.7)
			}
			return upstream.ReasonNoAppPassword, nil
		}
	}
	has, err := lp.Has(key)
	if err != nil {
		return "", err
	}
	if has || hasApp {
		return d.ageState(key, has, hasApp), nil
	}
	if d.mainFromDirectory(u, second) {
		return "", nil // checked in the directory (SPEC §18.2, §26.3, §35.7)
	}
	return upstream.ReasonNoLocalPassword, nil
}

// ageState is ReasonPasswordExpired or ReasonMustChange when every
// password of the account the profile takes is past its age or must be
// changed (SPEC §31.9), the reason of the first of them; else "": the
// refusals are counted under the key of the state, so an application that
// keeps sending the old password does not lock the account the person
// needs to change it.
func (d *Directory) ageState(key string, hasMain, hasApp bool) upstream.Reason {
	var first upstream.Reason
	for _, k := range []struct {
		has  bool
		kind string
	}{{hasMain, vault.AgeMain}, {hasApp, vault.AgeApp(d.rules.Name)}} {
		if !k.has {
			continue
		}
		r := d.stale(key, k.kind)
		if r == "" {
			return ""
		}
		if first == "" {
			first = r
		}
	}
	return first
}

// stale is why the password of kind of the account key is refused
// although it matches: ReasonPasswordExpired past its age,
// ReasonMustChange when it must be changed, "" when it is accepted.
func (d *Directory) stale(key, kind string) upstream.Reason {
	if d.o.Local.Expired != nil && d.o.Local.Expired(key, kind) {
		return upstream.ReasonPasswordExpired
	}
	if d.o.Local.MustChange != nil && d.o.Local.MustChange(key, kind) {
		return upstream.ReasonMustChange
	}
	return ""
}

// ageKind is the password of an account a bind with an expired state
// concerns: the one the profile takes, "" when either may have been
// sent.
func (d *Directory) ageKind(key string) string {
	switch d.rules.Password {
	case config.PasswordPerProfile:
		return vault.PasswordApp
	case config.PasswordMainOrProfile:
		hasMain, err := d.o.Local.Passwords.Has(key)
		hasApp, err2 := d.o.Local.Passwords.HasApp(key, d.rules.Name)
		switch {
		case err != nil || err2 != nil || hasMain == hasApp:
			return ""
		case hasApp:
			return vault.PasswordApp
		}
	}
	return vault.PasswordMain
}

// rekeyLocal moves the bind from the presented key to key, the key of the
// resolved account or of its state. Under the account name itself a
// refusal comes at once, as the gate refuses an unknown name it locked or
// cached. Under another name of the account (UPN, DN) a lock or a cached
// pair of the account must not show that the name is the account's: the
// guard keeps the presented key (RekeyOrStay) and the bind is answered as
// for an unknown name (localStay).
func (d *Directory) rekeyLocal(b *bindCtx, account, key string) bool {
	if key == "" || key == b.key {
		return true
	}
	if b.key == account {
		return d.rekeyTo(b, key)
	}
	v := d.o.Guard.RekeyOrStay(b.ip, b.key, key, b.pwHash)
	if v.Allowed {
		b.key = key
		return true
	}
	if !v.Stay {
		b.key = key
	}
	b.blocked = &v
	return false
}

// localStay answers a bind that RekeyOrStay refused as for an unknown name
// of the same form, without a hash: it waits as long as a placeholder hash
// takes (SPEC §18.1). Until one was computed since the start there is no
// such time, and one placeholder is computed; the attempt is counted under
// the presented name and the address like that of an unknown name.
func (d *Directory) localStay(ctx context.Context, b *bindCtx, password []byte) listener.Result {
	lp := d.o.Local.Passwords
	n := d.refusalHashes(password)
	if cost := lp.DummyCost(len(password)); cost > 0 {
		d.o.Sleep(ctx, time.Duration(n)*cost)
		return invalidCredentials
	}
	for range n {
		if err := lp.Dummy(ctx, password); err != nil {
			b.blocked = nil
			return d.localError(b, err)
		}
	}
	return invalidCredentials
}

// refusalHashes is how many hash computations a refusal of password costs:
// as many as a wrong password, so the time tells an account with a
// password from neither an account without one nor an unknown name.
func (d *Directory) refusalHashes(password []byte) int {
	return d.readingHashes() * len(d.readings(password))
}

// readingHashes is how many hash computations one reading of a password
// costs: two in a main_or_per_profile profile (SPEC §31.3).
func (d *Directory) readingHashes() int {
	if d.rules.Password == config.PasswordMainOrProfile {
		return 2
	}
	return 1
}

// reading is one own password the string of a bind may stand for: with
// the code after it ("" for none), and whether the password itself ends
// with the separator of the code.
type reading struct {
	pw        []byte
	code      string
	separator bool
}

// readings are the own passwords the string of a bind may stand for
// (SPEC §35.3, §36.1): in a profile that takes a code, without the code,
// both without and with a separator at the end; the string itself where a
// code is not required.
func (d *Directory) readings(password []byte) []reading {
	var out []reading
	if config.TakesCode(d.rules.SecondFactor) {
		if p, code, ok := totp.SplitPassword(password); ok {
			for i, pw := range totp.Readings(p) {
				out = append(out, reading{pw: pw, code: code, separator: i > 0})
			}
			if !d.asksPerson() {
				return out
			}
		}
	}
	return append(out, reading{pw: password})
}

// directoryFallback checks the password of an account without an own
// password in the directory: in the transition period, or to capture it.
// typed is the string of the bind password stands in. The directory lock
// keeps the password from the directory; the refusal looks like that of an
// unknown name and costs the same (SPEC §18.1, §38.1).
func (d *Directory) directoryFallback(ctx context.Context, b *bindCtx, u *replicaUser, typed, password []byte) listener.Result {
	if d.o.Guard.DirectoryLocked(b.key) {
		if res := d.localRefuse(ctx, b, typed, ""); res.Code != ldap.LDAPResultInvalidCredentials {
			return res
		}
		b.blocked = &ratelimit.Verdict{Reason: ratelimit.ReasonAccountLocked, Code: ldap.LDAPResultInvalidCredentials, Stay: true, Scope: ratelimit.ScopeDirectory}
		return invalidCredentials
	}
	if d.inTransition() {
		return d.transitionBind(ctx, b, password)
	}
	return d.captureBind(ctx, b, u, password)
}

// localPassword checks the own password of a resolved account and then its
// second factor: the code after the password (SPEC §19.3), or the answer of
// the person (SPEC §36.1). The password is checked first: a wrong one
// spends no code and asks nobody. A string may be read several ways
// (readings), as one attempt; every refusal costs the hashes of all.
func (d *Directory) localPassword(ctx context.Context, b *bindCtx, u *replicaUser, password []byte) listener.Result {
	second := d.asksSecond()
	if second {
		if res, done := d.typedSecond(ctx, b, u, password); done {
			return res
		}
	}
	m, res, done := d.checkReadings(ctx, b, u, password)
	switch {
	case done:
		return res
	case m.out == vault.NoPassword && !second && d.mainFromDirectory(u, false):
		return d.directoryFallback(ctx, b, u, password, password)
	case m.out == vault.NoPassword:
		return d.localRefuse(ctx, b, password, upstream.ReasonNoLocalPassword)
	case m.out != vault.OK:
		b.reason = upstream.ReasonInvalidPassword
		return invalidCredentials
	}
	if second {
		if res := d.localSecond(ctx, b, u, password, m); res != nil {
			return *res
		}
	}
	res = d.localAccepted(b, u, m.which)
	if res.Code == ldap.LDAPResultSuccess && b.approval == "" {
		d.passwordSeen(u, m.which, m.pw)
	}
	if res.Code == ldap.LDAPResultSuccess && m.separator && d.o.Local.EndsWithSeparator != nil {
		d.o.Local.EndsWithSeparator(u.acct.Key(), u.acct.Name(), passwordKind(m.which, d.rules.Name))
	}
	return res
}

// localSecond checks the second factor of a bind whose own password
// matched: its code, or the answer of the person where the string had
// none; nil when the sign-in may go on.
func (d *Directory) localSecond(ctx context.Context, b *bindCtx, u *replicaUser, password []byte, m match) *listener.Result {
	key := u.acct.Key()
	if m.code == "" {
		if res := d.refuseStale(b, key, m.which); res != nil {
			return res // nobody is asked about a sign-in that is refused anyway
		}
		// What is checked about the password is checked while it is here.
		d.passwordSeen(u, m.which, m.pw)
		return d.approval(ctx, b, password, key, u.acct.Name())
	}
	res, done := d.checkCode(b, key, password, m.code)
	if !done {
		return nil
	}
	// A wrong code after the first reading must not answer sooner than a
	// wrong password after all of them.
	for range m.unread * d.readingHashes() {
		if err := d.o.Local.Passwords.Dummy(ctx, password); err != nil {
			res = d.localError(b, err)
			break
		}
	}
	return &res
}

// typedSecond looks at the string of a profile with a second factor before
// any hash; done with res is a final answer: no 2FA, no code where one is
// required, or an account that signs in with the password of the directory
// in the transition period (SPEC §35.7).
func (d *Directory) typedSecond(ctx context.Context, b *bindCtx, u *replicaUser, password []byte) (res listener.Result, done bool) {
	key := u.acct.Key()
	enrolled, err := d.o.Local.Passwords.TOTPEnrolled(key)
	if err != nil {
		return d.localError(b, err), true
	}
	_, _, coded := totp.SplitPassword(password)
	switch none, err := d.noSecond(key, enrolled, coded); {
	case err != nil:
		return d.localError(b, err), true
	case none:
		// Also in the transition period: a profile with 2FA never accepts a
		// bind without it.
		return d.localRefuse(ctx, b, password, d.notEnrolled()), true
	case !coded && !d.asksPerson():
		return d.localRefuse(ctx, b, password, upstream.ReasonTOTPInvalid), true
	}
	if d.opensFromDirectory(key, true) {
		switch lacks, err := d.lacksPassword(key); {
		case err != nil:
			return d.localError(b, err), true
		case lacks:
			return d.secondFallback(ctx, b, u, password), true
		}
	}
	return listener.Result{}, false
}

// match is what the readings of a password came to: the reading that gave
// the outcome, which password of the account it was, and how many readings
// were left.
type match struct {
	reading
	out    vault.Outcome
	which  string
	unread int
}

// checkReadings checks the readings of password in turn, up to the first
// that is not refused as wrong; done with res is a final answer.
func (d *Directory) checkReadings(ctx context.Context, b *bindCtx, u *replicaUser, password []byte) (m match, res listener.Result, done bool) {
	readings := d.readings(password)
	for i, r := range readings {
		m = match{reading: r, unread: len(readings) - i - 1}
		if m.out, m.which, res, done = d.checkPassword(ctx, b, u, r.pw, password); done || m.out != vault.Wrong {
			break
		}
	}
	return m, res, done
}

// passwordKind is the kind of the password (vault.AgeMain,
// vault.AgeApp(profile)) that matched.
func passwordKind(which, profile string) string {
	if which == vault.PasswordApp {
		return vault.AgeApp(profile)
	}
	return vault.AgeMain
}

// localAccepted finishes a bind whose password (and code) matched: the
// state read before the hash is looked at again, then the activity is
// recorded and the password is handed to SignedIn, which compares it with
// the list of breached passwords (SPEC §31.9).
func (d *Directory) localAccepted(b *bindCtx, u *replicaUser, which string) listener.Result {
	key := u.acct.Key()
	if res := d.refuseStale(b, key, which); res != nil {
		return *res
	}
	b.upstreamDN, b.via = u.up, viaLocal
	if d.o.Local.Activity != nil {
		d.o.Local.Activity(key)
	}
	if which == vault.PasswordApp {
		d.o.Local.Passwords.TouchApp(key, d.rules.Name)
	}
	return listener.Success
}

// passwordSeen hands over an own password that was right.
func (d *Directory) passwordSeen(u *replicaUser, which string, pw []byte) {
	if d.o.Local.SignedIn != nil {
		d.o.Local.SignedIn(u.acct.Key(), u.acct.Name(), passwordKind(which, d.rules.Name), pw)
	}
}

// refuseStale refuses a password that matched but is past its age or must
// be changed. The state was read before the hash: the age ended or a
// change was asked for since, or the profile takes either password and
// this one is refused. The guard counts it as an expired one: the account
// is not locked.
func (d *Directory) refuseStale(b *bindCtx, key, which string) *listener.Result {
	r := d.stale(key, passwordKind(which, d.rules.Name))
	if r == "" {
		return nil
	}
	b.password, b.reason, b.guardReason = which, r, upstream.ReasonPasswordExpired
	return refusal()
}

// checkPassword checks pw against the passwords the profile takes (SPEC
// §31.3): the own password, the password of the application, or either.
// It returns the outcome and which password matched; done with res is a
// final answer (an error, or a refusal that spent its computations).
func (d *Directory) checkPassword(ctx context.Context, b *bindCtx, u *replicaUser, pw, password []byte) (out vault.Outcome, which string, res listener.Result, done bool) {
	lp := d.o.Local.Passwords
	key := u.acct.Key()
	second := d.asksSecond()
	switch d.rules.Password {
	case config.PasswordPerProfile:
		b.password = vault.PasswordApp
		out, err := lp.CheckApp(ctx, key, d.rules.Name, pw)
		switch {
		case err != nil:
			return out, "", d.localError(b, err), true
		case out == vault.NoPassword && d.opensFromDirectory(u.acct.Key(), second) && !second:
			b.password = ""
			return out, "", listener.Result{}, false // checked in the directory (SPEC §35.7)
		case out == vault.NoPassword:
			// Revoked since the state was read: refused as without one.
			return out, "", d.localRefuse(ctx, b, password, upstream.ReasonNoAppPassword), true
		}
		return out, vault.PasswordApp, listener.Result{}, false
	case config.PasswordMainOrProfile:
		main, app, err := lp.CheckMainOrApp(ctx, key, d.rules.Name, pw)
		switch {
		case err != nil:
			return main, "", d.localError(b, err), true
		case app == vault.OK && main != vault.OK:
			b.password = vault.PasswordApp
			return vault.OK, vault.PasswordApp, listener.Result{}, false
		case main == vault.NoPassword && app == vault.Wrong && !d.mainFromDirectory(u, second):
			return vault.Wrong, "", listener.Result{}, false // the password of the application was wrong
		case main == vault.NoPassword && app == vault.NoPassword && !d.mainFromDirectory(u, second):
			// Both hashes were spent: nothing more is computed.
			b.reason = upstream.ReasonNoLocalPassword
			return main, "", invalidCredentials, true
		case main == vault.OK:
			b.password = vault.PasswordMain
		}
		return main, vault.PasswordMain, listener.Result{}, false
	default:
		out, err := lp.Check(ctx, key, pw)
		if err != nil {
			return out, "", d.localError(b, err), true
		}
		return out, vault.PasswordMain, listener.Result{}, false
	}
}

// checkCode checks the 2FA code of a bind whose password was right; done
// with res is a refusal.
func (d *Directory) checkCode(b *bindCtx, key string, password []byte, code string) (res listener.Result, done bool) {
	state, err := d.o.Local.Passwords.CheckTOTPReuse(key, d.rules.Name+"\x00"+b.ip, password, code, d.rules.TOTPReuseWindow)
	switch {
	case errors.Is(err, vault.ErrNotFound):
		b.reason = d.notEnrolled() // reset meanwhile
		return invalidCredentials, true
	case err != nil:
		return d.localError(b, err), true
	case state == vault.CodeNeighbor:
		b.reason = upstream.ReasonTOTPNeighbor
		return invalidCredentials, true
	case state != vault.CodeGood:
		b.reason = upstream.ReasonTOTPInvalid
		return invalidCredentials, true
	}
	return listener.Result{}, false
}

// mainFromDirectory reports whether an account without an own password
// is checked in the directory: the transition period or the capture of
// a moved account (SPEC §18.2, §26.3), which takes no second factor.
func (d *Directory) mainFromDirectory(u *replicaUser, second bool) bool {
	return d.opensFromDirectory(u.acct.Key(), second) || !second && d.capturing(u) && !d.linkOnly(u.acct.Key())
}

// opensFromDirectory is fromDirectory for the account key: one that starts with
// a link alone does not (SPEC §50.3).
func (d *Directory) opensFromDirectory(key string, second bool) bool {
	return d.fromDirectory(second) && !d.linkOnly(key)
}

// fromDirectory reports whether an account without the password the
// profile takes signs in with the password of the directory now: in the
// transition period, in a profile with 2FA or with passwords of
// applications alone only where the user page takes the password of the
// directory with a code (SPEC §18.2, §31.2, §35.7).
func (d *Directory) fromDirectory(second bool) bool {
	page := d.o.Local.DirectoryPage
	return d.inTransition() && (!second && d.rules.Password != config.PasswordPerProfile || page != nil && page())
}

// lacksPassword reports whether the account has none of the passwords the
// profile takes; it computes nothing.
func (d *Directory) lacksPassword(key string) (bool, error) {
	lp := d.o.Local.Passwords
	if d.rules.Password == config.PasswordPerProfile || d.rules.Password == config.PasswordMainOrProfile {
		if has, err := lp.HasApp(key, d.rules.Name); err != nil || has {
			return false, err
		}
		if d.rules.Password == config.PasswordPerProfile {
			return true, nil
		}
	}
	has, err := lp.Has(key)
	return err == nil && !has, err
}

// secondFallback checks an account without the password a profile with 2FA
// takes in the transition period (SPEC §35.7): the code first, so a wrong
// one never reaches the directory, then the password with one bind, then
// the code is used up or, without one, the person is asked (SPEC §36.1).
// The code opens nothing a second time: the window of totp_reuse_window
// would keep a value derived from the password.
func (d *Directory) secondFallback(ctx context.Context, b *bindCtx, u *replicaUser, password []byte) listener.Result {
	if d.o.Codes == nil {
		return d.localRefuse(ctx, b, password, upstream.ReasonNoLocalPassword)
	}
	pw, next, res := d.checkSecondFirst(b, u, password)
	switch {
	case res != nil && res.Code == ldap.LDAPResultInvalidCredentials:
		return d.localRefuse(ctx, b, password, b.reason)
	case res != nil:
		return *res
	}
	if got := d.directoryFallback(ctx, b, u, password, pw); got.Code != ldap.LDAPResultSuccess {
		return got
	}
	if next.ask {
		res = d.approval(ctx, b, password, next.key, next.account)
	} else {
		res = d.useCode(b, *next.code)
	}
	if res != nil {
		return *res
	}
	return listener.Success
}

// inTransition reports whether the transition period of the profile is
// running (SPEC §18.2).
func (d *Directory) inTransition() bool {
	if d.o.Local.Transition == nil {
		return false
	}
	t := d.o.Local.Transition()
	return !t.IsZero() && d.now().Before(t)
}

// transitionBind checks an account without an own password in the
// upstream, as in proxy mode (SPEC §18.2). The password goes to the
// directory and nowhere else: nothing of it is kept.
func (d *Directory) transitionBind(ctx context.Context, b *bindCtx, password []byte) listener.Result {
	if d.up == nil {
		b.reason = upstream.ReasonNoLocalPassword
		return invalidCredentials
	}
	if err := d.bindPerson(ctx, b, password); err != nil {
		return d.bindError(b, err)
	}
	b.upstreamDN, b.via = b.target, viaDirectory
	return listener.Success
}

// capturing reports whether an account without an own password is
// checked on the server it was moved from (SPEC §26.3).
func (d *Directory) capturing(u *replicaUser) bool {
	return d.o.Local.Capture != nil && d.o.Local.Capture.Applies(&u.acct)
}

// captureBind checks an account moved from another server on that server
// and keeps the password it accepts (SPEC §26.3). The limits, the
// negative cache, lockdown and the access state have been applied before.
// The password exists in memory only for the check.
func (d *Directory) captureBind(ctx context.Context, b *bindCtx, u *replicaUser, password []byte) listener.Result {
	err := d.o.Local.Capture.Capture(ctx, &u.acct, password, d.rules.Name)
	b.directory = directoryChecked(err)
	switch {
	case errors.Is(err, ErrNotCaptured):
		b.reason = upstream.ReasonNoLocalPassword
		return invalidCredentials
	case errors.Is(err, vault.ErrBusy), errors.Is(err, store.ErrLocked):
		return d.localError(b, err)
	case err != nil:
		return d.bindError(b, err)
	}
	b.upstreamDN, b.via = u.up, viaDirectory
	return listener.Success
}

// localRefuse refuses a bind of a local profile after one hash
// computation.
func (d *Directory) localRefuse(ctx context.Context, b *bindCtx, password []byte, reason upstream.Reason) listener.Result {
	for range d.refusalHashes(password) {
		if err := d.o.Local.Passwords.Dummy(ctx, password); err != nil {
			return d.localError(b, err)
		}
	}
	b.reason = reason
	return invalidCredentials
}

// localError answers a bind whose password could not be checked: no free
// hash slot in time (busy: the client may retry), a store locked
// meanwhile, or an unreadable record. None of them is a failed attempt of
// the account.
func (d *Directory) localError(b *bindCtx, err error) listener.Result {
	switch {
	case errors.Is(err, vault.ErrBusy):
		b.reason = upstream.ReasonBusy
		return listener.Result{Code: ldap.LDAPResultBusy, Diagnostic: "busy, try again"}
	case errors.Is(err, store.ErrLocked):
		b.reason = upstream.ReasonStoreLocked
	default:
		b.reason = upstream.ReasonStoreError
		d.log.Error("Insigno password not checked", "conn_id", b.conn.ID(), "err", err)
	}
	return unavailable()
}

// accountNamed returns the one user of a copy a bind name denotes among those of
// in (SPEC §18.1), nil for none or several: a virtual DN names the user with
// that DN; DOMAIN\user and a bare name the account with that sAMAccountName
// (uid); user@domain the account with that userPrincipalName (mail), else, in
// Active Directory, the account whose sAMAccountName is user in the
// domain the DC components of its DN spell (the implicit UPN; an explicit
// userPrincipalName is preferred, MS-ADTS 5.1.1.1.1).
func (d *Directory) accountNamed(rd *replicaData, in *names, name string, bn profile.BindName) *replicaUser {
	one := func(idx []int) *replicaUser {
		if len(idx) != 1 {
			return nil
		}
		return &rd.users[idx[0]]
	}
	switch bn.Form {
	case profile.FormVirtualDN:
		dn, err := ldapfilter.ParseDN(strings.TrimSpace(name))
		if err != nil {
			return nil
		}
		if idx := in.byDN[dn.Canonical()]; len(idx) > 0 || bn.Leaf.ID == "" {
			return one(idx)
		}
		// The name a person had while others had it too.
		var match []int
		for _, idx := range in.byDN {
			for _, i := range idx {
				if u := &rd.users[i]; strings.EqualFold(u.rdn, bn.Leaf.Name) && leafID(u.guid, u.up) == bn.Leaf.ID {
					match = append(match, i)
				}
			}
		}
		return one(match)
	case profile.FormDomain, profile.FormAccount:
		return one(in.byName[strings.ToLower(bn.Account)])
	case profile.FormUPN:
		upn := strings.ToLower(bn.Upstream)
		if idx := in.byAlias[upn]; len(idx) > 0 {
			return one(idx)
		}
		at := strings.LastIndexByte(upn, '@')
		if d.rules.Kind != "ad" || at <= 0 {
			return nil
		}
		var match []int
		for _, i := range in.byName[upn[:at]] {
			if dnsDomain(rd.users[i].up) == upn[at+1:] {
				match = append(match, i)
			}
		}
		return one(match)
	default:
		// Real directory DNs are never accepted: only the virtual tree
		// exists.
		return nil
	}
}

// dnsDomain spells the DNS name of the domain a DN lies in from its DC
// components, lower-cased ("" when it has none).
func dnsDomain(dn string) string {
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return ""
	}
	var parts []string
	for _, r := range p.RDNs {
		if len(r.AVAs) == 1 && strings.EqualFold(r.AVAs[0].Type, "dc") && !r.AVAs[0].Hex {
			parts = append(parts, strings.ToLower(r.AVAs[0].Value))
		}
	}
	return strings.Join(parts, ".")
}
