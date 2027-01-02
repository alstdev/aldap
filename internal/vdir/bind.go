package vdir

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/ids"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

// invalidCredentials is the only failure clients see (SPEC §9).
var invalidCredentials = listener.Result{Code: ldap.LDAPResultInvalidCredentials}

// refusal returns a private copy of invalidCredentials.
func refusal() *listener.Result {
	r := invalidCredentials
	return &r
}

// Bind authenticates a client (SPEC §4.3): anonymous, client_bind or user.
func (d *Directory) Bind(ctx context.Context, c *listener.Conn, name string, password []byte) listener.Result {
	start := d.now()
	// A bind name longer than any real identifier is kept clipped: events,
	// logs and the guard tables must not store what the client sends.
	name = clipString(name, maxBindName)
	// Gate (SPEC §9): locks, negative cache, lockdown and rate limits answer
	// without touching the upstream.
	ip := c.ClientIP()
	acct := d.guardAccount(name)
	pwHash := d.guardHash(name, password)
	b := &bindCtx{conn: c, name: name, start: start, ip: ip, key: acct, pwHash: pwHash}
	v := d.o.Guard.PreBind(ip, acct, pwHash)
	b.slot = v.Done
	defer b.freeSlot()
	if v.Wait > 0 {
		d.o.Sleep(ctx, v.Wait)
	}
	if !v.Allowed {
		return d.blocked(b, v)
	}
	res := d.bind(ctx, b, password)
	if b.blocked != nil && b.blocked.Stay {
		// Another name of a locked account in an auth = "local" profile:
		// counted under the presented name and the address and answered
		// after the delay of an unknown name (SPEC §18.1). A password the
		// directory lock kept from the directory is counted for the
		// address only: the account is locked already (SPEC §38.1).
		reason := upstream.ReasonUnknownAccount
		if b.blocked.Scope == ratelimit.ScopeDirectory {
			reason = upstream.Reason(ratelimit.ReasonAccountLocked)
		}
		wait := d.failWait(ratelimit.Outcome{IP: ip, Account: b.key, PwHash: pwHash, Reason: string(reason), Elapsed: d.now().Sub(start), Usual: d.usualTime(b, password)})
		if wait > 0 {
			d.o.Sleep(ctx, wait)
		}
		return d.blocked(b, *b.blocked)
	}
	if b.blocked != nil {
		// The resolved account turned out to be locked (or cached): the
		// guard released the reservation, nothing is recorded.
		return d.blocked(b, *b.blocked)
	}
	ok := res.Code == ldap.LDAPResultSuccess
	if b.kind == listener.BindClient && d.o.ClientBinds != nil && b.reason != upstream.ReasonRecipientClosed {
		chars := 0
		if ok {
			chars = utf8.RuneCount(password)
		}
		d.o.ClientBinds.ClientBind(d.rules.Name, ip, ok, chars, d.now())
	}
	// The time a person took to answer says nothing about the core.
	elapsed := d.now().Sub(start) - b.held
	guardReason := b.reason
	if b.guardReason != "" {
		guardReason = b.guardReason
	}
	wait := d.failWait(ratelimit.Outcome{IP: ip, Account: b.key, PwHash: pwHash, OK: ok, Reason: string(guardReason), Directory: b.directory,
		Forget: b.directory && d.asksSecond(), Elapsed: elapsed, Usual: d.usualTime(b, password), Released: b.released})
	if ok {
		d.o.Metrics.Bind(d.rules.Name, "ok", elapsed)
	} else {
		d.o.Metrics.Bind(d.rules.Name, "fail", elapsed)
	}
	if d.o.Observer != nil && b.kind != listener.BindAnonymous && !b.personRefused() {
		d.o.Observer.Bind(ids.BindObs{Profile: d.rules.Name, IP: ip, KnownSource: d.knownSource(c), ConnID: c.ID(), Account: b.key, PwHash: pwHash, OK: ok, Reason: string(b.reason)})
	}
	if wait > 0 {
		d.o.Sleep(ctx, wait)
	}
	if ok {
		c.SetBound(listener.Bound{Kind: b.kind, Name: name, UpstreamDN: b.upstreamDN, Password: b.password, Key: b.acct.Key(), PasswordSet: b.passwordSet})
		d.bindOK(b, start)
		d.markBound(b)
		return res
	}
	d.bindFail(b, res, start)
	return res
}

// bindFail sends bind_fail and logs the failed bind; a bind refused before
// the password is looked at, for inactivity (SPEC §34) or for an application
// that gets no data (SPEC §47.5), is told as bind_blocked.
func (d *Directory) bindFail(b *bindCtx, res listener.Result, start time.Time) {
	if inactiveReason(b.reason) || b.reason == upstream.ReasonRecipientClosed {
		d.blockedEvent(b, ratelimit.Verdict{Reason: string(b.reason)})
		return
	}
	c := b.conn
	level := events.LevelLow
	if b.reason == upstream.ReasonLockedInAD {
		level = events.LevelMedium // the attacker reached the directory's lockout
	}
	ev := c.Event(events.BindFail, level)
	ev.Account, ev.Key = b.account, d.recordKey(b)
	ev.Reason = string(b.reason)
	ev.Upstream, ev.UpstreamServer = d.upstreamName(), b.server
	ev.Duration = d.now().Sub(start)
	ev.Data = map[string]any{"bind_kind": string(b.kind), "form": string(b.form)}
	if b.data != "" {
		ev.Data["ad_data"] = b.data
	}
	if b.password != "" {
		ev.Data["password"] = b.password
	}
	d.ev.Emit(ev)
	d.log.Info("bind failed", "conn_id", c.ID(), "client_ip", c.ClientIP(), "account", b.account, "reason", string(b.reason), "result", res.Code)
}

// bindOK sends bind_ok and logs the successful bind.
func (d *Directory) bindOK(b *bindCtx, start time.Time) {
	c := b.conn
	ev := c.Event(events.BindOK, events.LevelLow)
	ev.Account, ev.Key = b.account, d.recordKey(b)
	ev.Upstream, ev.UpstreamServer = d.upstreamName(), b.server
	ev.Duration = d.now().Sub(start)
	ev.Data = map[string]any{"bind_kind": string(b.kind)}
	if b.via != "" {
		ev.Data["via"] = b.via
	}
	if b.password != "" {
		ev.Data["password"] = b.password
	}
	if b.upstreamDN != "" {
		ev.Data["upstream_dn"] = b.upstreamDN
	}
	if b.approval != "" {
		ev.Data["approval"] = b.approval
	}
	d.ev.Emit(ev)
	d.log.Info("bind ok", "conn_id", c.ID(), "client_ip", c.ClientIP(), "account", b.account, "bind_kind", string(b.kind))
}

// usualTime is how long a refusal of this bind takes at most, as a rule,
// before the pause, whatever the name and its account are: as many requests
// to the directory as the longest path of a name of this form makes, or the
// hashes of a refusal, and never less than one check of the password of the
// technical login. The answer to every refusal is counted from it, so its
// time tells neither whether the name exists nor why it was refused (SPEC
// §3.4, §9, §18.1, §47.5).
func (d *Directory) usualTime(b *bindCtx, password []byte) time.Duration {
	if b.kind == listener.BindAnonymous {
		return 0
	}
	usual := time.Duration(0)
	if b.form != "" {
		usual = d.formTime(b.form, password)
	}
	return max(usual, d.rules.ClientVerifyCost())
}

// formTime is usualTime for a user bind with a name of the form.
func (d *Directory) formTime(form profile.BindForm, password []byte) time.Duration {
	if d.rules.Auth == "local" {
		if d.o.Local == nil {
			return 0
		}
		usual := time.Duration(d.refusalHashes(password)) * d.o.Local.Passwords.DummyCost(len(password))
		if d.fromDirectory(d.asksSecond()) {
			// The bind, what finds the entry before it (bindPerson) and one
			// request to spare.
			p := upstream.Person{Scheme: d.keys(), Bases: d.rules.AccountBases()}
			usual += time.Duration(p.Requests()+1) * d.requestTime()
		}
		if d.o.Local.Capture != nil && !d.asksSecond() {
			usual += d.o.Local.Capture.Time()
		}
		return usual
	}
	n := d.lookups(form)
	if n == 0 {
		return 0
	}
	n += 2 // the bind and one request to spare
	if d.rules.Disabled != nil {
		n++
	}
	if d.rules.UserBind.RequireMembership {
		n += len(d.rules.Sources())
	}
	return time.Duration(n) * d.requestTime()
}

// lookups is how many searches it takes to look up a bind name of this form
// that the directory does not know (bindTarget): one for each subtree it
// looks in.
func (d *Directory) lookups(form profile.BindForm) int {
	switch form {
	case profile.FormVirtualDN:
		return len(d.rules.Sources())
	case profile.FormDomain, profile.FormAccount:
		return len(d.rules.AccountBases())
	case profile.FormUPN:
		return len(d.rules.Bases()) + len(d.identityFallback())
	default: // FormOtherDN is refused without a search
		return 0
	}
}

// requestTime is how long the directory takes to answer one request of a
// bind; 0 when it is not known.
func (d *Directory) requestTime() time.Duration {
	if d.o.RequestTime == nil {
		return 0
	}
	return d.o.RequestTime()
}

// failWait records the outcome of an admitted bind with the guard and
// returns how long to delay the answer. A failed bind on client_bind.dn
// costs one argon2id verification; every other failure is padded to it so
// timing does not tell the service DN from an unknown one (SPEC §9), without
// constant_time_bind_fail too.
func (d *Directory) failWait(o ratelimit.Outcome) time.Duration {
	wait := d.o.Guard.Record(o)
	if !o.OK {
		if floor := d.rules.ClientVerifyCost(); floor > 0 && o.Elapsed+wait < floor {
			wait = floor - o.Elapsed
		}
	}
	return wait
}

// guardAccount is the account key the guard counts failures under before
// the account is resolved: the normalized bare account (user@domain,
// DOMAIN\user and user count as one, ratelimit.AccountKey), or the canonical
// client_bind.dn for client binds — however the client spells it.
func (d *Directory) guardAccount(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if dn, err := ldapfilter.ParseDN(name); err == nil && d.rules.IsClientBindDN(dn) {
		return d.rules.TechnicalLogin()
	}
	return ratelimit.AccountKey(d.rules.NormalizeBindName(name).Account)
}

// blocked answers a bind the guard refused: bind_blocked event, the
// detectors still see the attempt, the configured lock response.
func (d *Directory) blocked(b *bindCtx, v ratelimit.Verdict) listener.Result {
	c := b.conn
	d.o.Metrics.Bind(d.rules.Name, "blocked", d.now().Sub(b.start))
	d.blockedEvent(b, v)
	if d.o.Observer != nil && b.key != "" {
		// The detectors see the attempt even though it was refused.
		d.o.Observer.Bind(ids.BindObs{Profile: d.rules.Name, IP: b.ip, KnownSource: d.knownSource(c), ConnID: c.ID(), Account: b.key, PwHash: b.pwHash, OK: false, Reason: v.Reason, Blocked: v.Reason == ratelimit.ReasonIPLocked})
	}
	return listener.Result{Code: v.Code}
}

// blockedEvent sends bind_blocked and logs the refusal.
func (d *Directory) blockedEvent(b *bindCtx, v ratelimit.Verdict) {
	c := b.conn
	ev := c.Event(events.BindBlocked, events.LevelMedium)
	ev.Account, ev.Key = strings.TrimSpace(b.name), d.recordKey(b)
	ev.Reason = v.Reason
	ev.Data = map[string]any{"reason": v.Reason}
	if d.clientBindName(b.name) {
		// Only the role admin of the console sees technical logins.
		ev.Data["bind_kind"] = string(listener.BindClient)
	}
	if v.Scope != "" {
		ev.Data["scope"] = v.Scope
		if v.Scope == ratelimit.ScopeApp {
			ev.Data["profile"] = d.rules.Name
		}
	}
	d.ev.Emit(ev)
	d.log.Info("bind blocked", "conn_id", c.ID(), "client_ip", b.ip, "reason", v.Reason, "scope", v.Scope)
}

// identityAttr is the upstream attribute whose value is the canonical
// account key: every bind form of one user resolves to it.
func (d *Directory) identityAttr() string {
	if d.rules.Kind == "ad" {
		return "sAMAccountName"
	}
	return "uid"
}

// rekey switches the guard to the canonical key of the resolved user (its
// sAMAccountName or uid) so that UPN, DOMAIN\user, bare and virtual-DN forms
// share one failure budget. It reports false when the resolved account is
// locked or cached; b.blocked then carries the verdict.
func (d *Directory) rekey(b *bindCtx, e *upstream.Entry) bool {
	if e == nil {
		return true
	}
	return d.rekeyTo(b, ratelimit.AccountKey(e.First(d.identityAttr())))
}

// rekeyTo switches the guard to a canonical account key (see rekey).
func (d *Directory) rekeyTo(b *bindCtx, key string) bool {
	if key == "" || key == b.key {
		return true
	}
	v := d.o.Guard.Rekey(b.ip, b.key, key, b.pwHash)
	b.key = key
	if v.Allowed {
		return true
	}
	b.blocked = &v
	return false
}

// resolveIdentity looks the presented UPN/account up through the service
// account to learn its canonical key; failures and unknown names leave the
// presented key in place. Where nothing is kept about people the answer only
// names the limits, and it is remembered for a few minutes; else it says who
// signs in, and every bind asks (SPEC §50.2, rule 7).
func (d *Directory) resolveIdentity(ctx context.Context, b *bindCtx, bn profile.BindName) *upstream.Entry {
	if d.up == nil || bn.Account == "" {
		return nil
	}
	ck := strings.ToLower(bn.Upstream + "\x00" + bn.Account)
	remember := d.keys() == identity.None
	if remember {
		if e, ok := d.identityCached(ck); ok {
			return e
		}
	}
	id := d.identityAttr()
	terms := []*ldapfilter.Filter{{Kind: ldapfilter.Equality, Attr: id, Value: bn.Account}}
	if d.rules.Kind == "ad" {
		terms = append(terms, &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "userPrincipalName", Value: bn.Upstream})
	} else {
		terms = append(terms, &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "mail", Value: bn.Upstream})
	}
	f := &ldapfilter.Filter{Kind: ldapfilter.Or, Children: terms}
	// The rate-limit key, not an authorization: every subtree of the
	// profile, without its filters, so that one account keeps one failure
	// budget across bind forms whether the profile exports it or not; an
	// account found in none of them is looked up where DOMAIN\user and
	// bare names are pinned (AccountBases), so that it keeps one budget
	// across the UPN and DOMAIN\user forms too.
	found, ok := d.identityIn(ctx, b, d.rules.Bases(), f, id)
	if ok && found == nil {
		found, ok = d.identityIn(ctx, b, d.identityFallback(), f, id)
	}
	if !ok {
		return nil
	}
	if remember {
		d.identityStore(ck, found)
	}
	return found
}

// identityIn looks f up in bases: the one entry found (nil for none) and
// true, or false when a lookup failed or several entries match (the
// presented key is kept).
func (d *Directory) identityIn(ctx context.Context, b *bindCtx, bases []string, f *ldapfilter.Filter, id string) (*upstream.Entry, bool) {
	var found *upstream.Entry
	for _, bs := range bases {
		r, err := d.up.Search(ctx, upstream.SearchRequest{Base: bs, Scope: upstream.ScopeSub, Filter: f, Attrs: d.accountAttrs(id), SizeLimit: 2, OfBind: true})
		if err != nil {
			d.log.Debug("identity lookup failed", "conn_id", b.conn.ID(), "err", err)
			b.lookupErr = err
			return nil, false
		}
		if len(r.Entries) > 1 || (found != nil && len(r.Entries) == 1) {
			return nil, false
		}
		if len(r.Entries) == 1 {
			e := r.Entries[0]
			found, b.read = &e, r.Server
		}
	}
	return found, true
}

// identityFallback lists the AccountBases that are not subtrees of the
// profile (searched first by resolveIdentity).
func (d *Directory) identityFallback() []string {
	var out []string
	for _, ab := range d.rules.AccountBases() {
		abDN, err := ldapfilter.ParseDN(ab)
		if err != nil {
			continue
		}
		dup := false
		for _, src := range d.rules.Sources() {
			if abDN.Equal(src.DN) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, ab)
		}
	}
	return out
}

const (
	identityTTL        = 5 * time.Minute
	identityMaxEntries = 10000
)

type identityEntry struct {
	e   *upstream.Entry
	exp time.Time
}

func (d *Directory) identityCached(key string) (*upstream.Entry, bool) {
	d.idMu.Lock()
	defer d.idMu.Unlock()
	ie, ok := d.ids[key]
	if !ok || d.now().After(ie.exp) {
		delete(d.ids, key)
		return nil, false
	}
	return ie.e, true
}

func (d *Directory) identityStore(key string, e *upstream.Entry) {
	d.idMu.Lock()
	defer d.idMu.Unlock()
	if d.ids == nil || len(d.ids) >= identityMaxEntries {
		d.ids = map[string]identityEntry{}
	}
	d.ids[key] = identityEntry{e: e, exp: d.now().Add(identityTTL)}
}

// bindCtx carries one bind through the pipeline.
type bindCtx struct {
	conn  *listener.Conn
	name  string
	start time.Time
	// ip, key and pwHash are what the guard counts under; key is replaced
	// by the canonical account once the user is resolved.
	ip, key, pwHash string
	// blocked is set when the guard refused the resolved account.
	blocked *ratelimit.Verdict
	// target is the DN of the resolved account in the directory, acct the
	// account as its entry tells it; resolved is false when the bind name
	// was not pinned to one entry. lookupErr keeps the error of a failed
	// identity lookup.
	target   string
	resolved bool
	// read is the server that told the entry of the account in this bind, ""
	// for an account of a copy.
	read string
	acct dirstate.Account
	// passwordSet is when the own password was set, read before it is
	// checked: one set meanwhile counts as another password.
	passwordSet time.Time
	lookupErr   error
	kind        listener.BindKind
	form        profile.BindForm
	account     string
	reason      upstream.Reason
	// guardReason, when set, is the reason the guard records instead of
	// reason (an auth = "local" refusal counted as an unknown name).
	guardReason upstream.Reason
	data        string
	upstreamDN  string
	server      string
	// via is where a user bind of an auth = "local" profile was checked
	// (local, directory); empty otherwise.
	via string
	// password is which password a user bind of a profile with
	// password ≠ "main" was checked against (SPEC §31.3): main or app;
	// empty otherwise.
	password string
	// directory marks a password the directory (or the server an account
	// moves from) checked or may have checked (directoryChecked): its
	// failure counts towards account_directory (SPEC §38.1).
	directory bool
	// inactiveKey is the account key the lock for inactivity knows the
	// resolved account by (SPEC §34); "" when it is not known.
	inactiveKey string
	// approval is how the person confirmed the sign-in (bind_ok
	// data.approval), "" without; held is how long the bind waited for the
	// answer and released that the guard has its reservation back.
	approval string
	held     time.Duration
	released bool
	// slot frees the slot of the delay the guard asked for; nil: none.
	slot func()
}

// freeSlot frees the slot of the delay, once.
func (b *bindCtx) freeSlot() {
	if b.slot != nil {
		b.slot()
		b.slot = nil
	}
}

// anonymousBind handles empty names or passwords: an anonymous bind is
// accepted only with anonymous_bind = true; a name without a password is
// an unauthenticated bind (RFC 4513 §5.1.2), refused like anonymous.
func (d *Directory) anonymousBind(b *bindCtx, name string, password []byte) (listener.Result, bool) {
	if name != "" && len(password) > 0 {
		return listener.Result{}, false
	}
	b.kind = listener.BindAnonymous
	if name == "" && len(password) == 0 && d.rules.AnonymousBind {
		return listener.Success, true
	}
	b.reason = upstream.ReasonAnonymous
	return invalidCredentials, true
}

func (d *Directory) bind(ctx context.Context, b *bindCtx, password []byte) listener.Result {
	name := strings.TrimSpace(b.name)
	b.account = name
	d.probeTrap(b, name, password)
	if res, done := d.anonymousBind(b, name, password); done {
		return res
	}
	if d.rules.Mode == "honeypot" {
		// The whole profile is a trap (SPEC §4.5): every bind is a hit.
		b.kind = listener.BindUser
		b.reason = upstream.ReasonUnknownAccount
		d.honeytokenHit(b.conn, "bind", name, "")
		return invalidCredentials
	}
	if dn, err := ldapfilter.ParseDN(name); err == nil && d.rules.IsClientBindDN(dn) {
		b.kind = listener.BindClient
		if d.o.Closed {
			return d.closedClient(b)
		}
		if d.rules.VerifyClientPassword(password) {
			return listener.Success
		}
		b.reason = upstream.ReasonInvalidPassword
		return invalidCredentials
	}
	b.kind = listener.BindUser
	if !d.rules.UserBind.Allow {
		b.reason = upstream.ReasonUnknownAccount
		return invalidCredentials
	}
	bn := d.rules.NormalizeBindName(name)
	b.form, b.account = bn.Form, bn.Account
	if h := d.rules.MatchHoneytoken(bn.Account); h != nil && bn.Form != profile.FormOtherDN {
		b.reason = upstream.ReasonUnknownAccount
		d.honeytokenHit(b.conn, "bind", h.Account, "")
		return invalidCredentials
	}
	if d.serviceRefused() {
		// The directory refuses the service account: nobody signs in
		// through this upstream, whatever form of the name (SPEC §32.4).
		b.reason = upstream.ReasonServiceRefused
		return unavailable()
	}
	if d.rules.Auth == "local" {
		return d.localBind(ctx, b, bn, password)
	}
	return d.directoryBind(ctx, b, bn, password)
}

// directoryBind checks a user bind in the upstream (auth = "upstream");
// in a profile with a second factor the 2FA code comes first (SPEC §35.2),
// an approval of the person last (SPEC §36.1).
func (d *Directory) directoryBind(ctx context.Context, b *bindCtx, bn profile.BindName, password []byte) listener.Result {
	if d.up == nil {
		b.reason = upstream.ReasonUnknownAccount
		return invalidCredentials
	}
	if d.o.Closed {
		return d.closedUpstream(ctx, b, bn)
	}
	realDN, res := d.bindTarget(ctx, b, &bn)
	if res != nil {
		return *res
	}
	if res := d.localChecks(b); res != nil {
		return *res
	}
	if res := d.disabledCheck(ctx, b); res != nil {
		return *res
	}
	var second secondStep
	if d.secondFirst() {
		if password, second, res = d.lookSecond(b, password); res != nil {
			return *res
		}
	}
	var err error
	if d.keys() == identity.None {
		err = d.up.UserBind(ctx, bn.Upstream, string(password))
		b.directory = directoryChecked(err)
	} else {
		err = d.bindPerson(ctx, b, password)
		realDN = b.target
	}
	if err != nil {
		return d.bindError(b, err)
	}
	if second.code != nil {
		if res := d.useCode(b, *second.code); res != nil {
			return *res
		}
	}
	b.upstreamDN = realDN
	if d.rules.UserBind.RequireMembership {
		if res := d.requireMembership(ctx, b, bn, realDN); res != nil {
			return *res
		}
	}
	if second.ask {
		if res := d.approval(ctx, b, password, second.key, second.account); res != nil {
			return *res
		}
	}
	return listener.Success
}

// errEntryBlocked refuses the entry of a person, as the directory has it now,
// for a block of Insigno.
var errEntryBlocked = errors.New("the entry of the account has a block")

// bindPerson sends the password of the directory to the entry of the account
// the bind resolved to, which is the one with the identifier its records are
// kept under, wherever it lies now, and to no other (SPEC §50.2, rule 5).
func (d *Directory) bindPerson(ctx context.Context, b *bindCtx, password []byte) error {
	p := upstream.Person{DN: b.target, Server: b.read, Bases: d.rules.AccountBases(), Attrs: []string{d.identityAttr()},
		Refuse: func(e upstream.Entry) error {
			if d.blockedEntry(e) {
				return errEntryBlocked
			}
			return nil
		}}
	p.Scheme, p.ID = b.acct.Identifier()
	e, err := d.up.BindPerson(ctx, p, string(password))
	b.directory = directoryChecked(err)
	if err == nil {
		b.target = e.DN
	}
	return err
}

// directoryChecked reports whether a password was checked by the directory,
// or may have been: it was sent and no answer came. A server that is down or
// refuses every bind checked nothing (SPEC §38.1).
func directoryChecked(err error) bool {
	if err == nil || errors.Is(err, upstream.ErrNoAnswer) {
		return true
	}
	var be *upstream.BindError
	return errors.As(err, &be) && be.Reason != upstream.ReasonUpstreamError
}

// probeTrap counts an unauthenticated probe of a trap (a name without a
// password) as a hit like any bind (SPEC §4.5), although it is answered as
// anonymous.
func (d *Directory) probeTrap(b *bindCtx, name string, password []byte) {
	if name == "" || len(password) != 0 {
		return
	}
	switch bn := d.rules.NormalizeBindName(name); {
	case d.rules.Mode == "honeypot":
		d.honeytokenHit(b.conn, "bind", name, "")
	case bn.Form != profile.FormOtherDN:
		if h := d.rules.MatchHoneytoken(bn.Account); h != nil {
			d.honeytokenHit(b.conn, "bind", h.Account, "")
		}
	}
}

// bindTarget resolves the upstream identity a user bind is forwarded to
// (bn.Upstream) and re-keys the limiter to the canonical account. It returns
// the real DN when the bind name was a virtual DN, or a client result when
// the bind must be refused.
func (d *Directory) bindTarget(ctx context.Context, b *bindCtx, bn *profile.BindName) (string, *listener.Result) {
	switch bn.Form {
	case profile.FormVirtualDN:
		e, res := d.lookupUser(ctx, b, &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: d.rules.RDNAttr, Value: bn.Leaf.Name}, "", bn.Leaf.ID)
		if res != nil {
			return "", res
		}
		bn.Upstream = e.DN
		if !d.rekey(b, e) {
			return "", refusal()
		}
		d.setTarget(b, e)
		return e.DN, nil
	case profile.FormDomain, profile.FormAccount:
		return d.pinAccount(ctx, b, bn)
	case profile.FormUPN:
		e := d.resolveIdentity(ctx, b, *bn)
		if !d.rekey(b, e) {
			return "", refusal()
		}
		if !d.pinsUPN() {
			return "", nil
		}
		// The bind goes to the one account everything else is checked on,
		// like DOMAIN\user and bare names: a UPN that resolves to none or
		// several is refused.
		if e == nil {
			if b.lookupErr != nil {
				res := d.bindError(b, fmt.Errorf("account lookup: %w", b.lookupErr))
				return "", &res
			}
			b.reason = upstream.ReasonUnknownAccount
			return "", refusal()
		}
		d.setTarget(b, e)
		bn.Upstream = e.DN
		return e.DN, nil
	default:
		// Real directory DNs are never accepted: only the virtual tree exists.
		b.reason = upstream.ReasonUnknownAccount
		return "", refusal()
	}
}

// pinsUPN reports whether a user@domain name is resolved to one account
// before its password goes to the directory (bindTarget): always where
// records of people are kept (SPEC §50.2, rule 2).
func (d *Directory) pinsUPN() bool {
	return d.keys() != identity.None || d.rules.Disabled != nil || d.secondFirst()
}

// pinAccount resolves a DOMAIN\user or bare bind name to the one account
// whose identity attribute (sAMAccountName, uid) is the name, under
// AccountBases and without the profile filters (require_membership checks
// the selection after the bind), and binds with that account's DN.
// Rewritten to user@domain, or sent as DOMAIN\user, the name could reach
// another account than the one the session, the events and
// require_membership are about: Active Directory prefers an explicit
// userPrincipalName over the one sAMAccountName implies (MS-ADTS
// 5.1.1.1.1), and DOMAIN may be a trusted domain. No account or several:
// the bind is refused before a password reaches the upstream.
func (d *Directory) pinAccount(ctx context.Context, b *bindCtx, bn *profile.BindName) (string, *listener.Result) {
	id := d.identityAttr()
	if bn.Account == "" {
		b.reason = upstream.ReasonUnknownAccount
		return "", refusal()
	}
	f := &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: id, Value: bn.Account}
	seen := map[string]bool{}
	var found []upstream.Entry
	for _, base := range d.rules.AccountBases() {
		r, err := d.up.Search(ctx, upstream.SearchRequest{Base: base, Scope: upstream.ScopeSub, Filter: f, Attrs: d.accountAttrs(id), SizeLimit: 2, OfBind: true})
		if err != nil {
			res := d.bindError(b, fmt.Errorf("account lookup: %w", err))
			return "", &res
		}
		b.server = r.Server
		if len(r.Entries) > 0 {
			b.read = r.Server
		}
		for _, e := range r.Entries {
			key := e.DN
			if dn, err := ldapfilter.ParseDN(e.DN); err == nil && len(dn.RDNs) > 0 {
				key = dn.Canonical()
			}
			if !seen[key] {
				seen[key] = true
				found = append(found, e)
			}
		}
	}
	if len(found) != 1 || !strings.EqualFold(found[0].First(id), bn.Account) {
		if len(found) > 1 {
			d.log.Warn("bind name matches several accounts", "conn_id", b.conn.ID(), "account", b.account)
		}
		b.reason = upstream.ReasonUnknownAccount
		return "", refusal()
	}
	e := found[0]
	if _, err := ldapfilter.ParseDN(e.DN); err != nil || e.DN == "" {
		b.reason = upstream.ReasonUnknownAccount
		return "", refusal()
	}
	if !d.rekey(b, &e) {
		return "", refusal()
	}
	d.setTarget(b, &e)
	bn.Upstream = e.DN
	return e.DN, nil
}

// accountAttrs lists the attributes of an account lookup: the identity
// attribute and the identifier its records are kept under.
func (d *Directory) accountAttrs(id string) []string {
	return append([]string{id}, d.keyAttrs()...)
}

// setTarget records the account a user bind resolved to.
func (d *Directory) setTarget(b *bindCtx, e *upstream.Entry) {
	b.target, b.resolved, b.acct = e.DN, true, d.entryAccount(*e)
	if !b.acct.NoID && d.o.Repeated != nil && d.o.Repeated(&b.acct) {
		b.acct.Share(true)
	}
}

// blocksActive reports whether at least one ALDAP block exists.
func (d *Directory) blocksActive() bool {
	return d.o.Blocks != nil && d.o.Blocks.Any()
}

// blockedUser reports whether a user of a copy has an ALDAP block.
func (d *Directory) blockedUser(u *replicaUser) bool {
	return d.blocksActive() && d.o.Blocks.BlockedAccount(&u.acct)
}

// recordKey is the record key of the account the bind resolved (Event.Key);
// "" when it resolved none.
func (d *Directory) recordKey(b *bindCtx) string {
	if !b.resolved {
		return ""
	}
	return b.acct.Key()
}

// blockedEntry reports whether an upstream user entry has an ALDAP block.
func (d *Directory) blockedEntry(e upstream.Entry) bool {
	if !d.blocksActive() {
		return false
	}
	a := d.entryAccount(e)
	return d.o.Blocks.BlockedAccount(&a)
}

// noID refuses an account without a record key of its own (SPEC §50.2, rules 2
// and 6): for the limits, like a name nobody has.
func (b *bindCtx) noID() *listener.Result {
	b.reason, b.guardReason = upstream.ReasonNoID, upstream.ReasonUnknownAccount
	return refusal()
}

// localChecks applies what ALDAP decides itself before the password goes
// to the upstream: an ALDAP block (SPEC §17.4), a record key the account does
// not have (SPEC §50.2) and the access state of the directory copy (SPEC
// §17.2).
func (d *Directory) localChecks(b *bindCtx) *listener.Result {
	if d.blocksActive() {
		if !b.resolved {
			// Not pinned to one account: the blocks cannot be checked.
			b.reason = upstream.ReasonUnknownAccount
			return refusal()
		}
		if d.o.Blocks.BlockedAccount(&b.acct) {
			b.reason = upstream.ReasonBlockedLocal
			return refusal()
		}
	}
	if d.keys() != identity.None {
		if !b.resolved {
			b.reason = upstream.ReasonUnknownAccount
			return refusal()
		}
		if b.acct.NoID {
			return b.noID()
		}
	}
	if res := d.accessCheck(b); res != nil {
		return res
	}
	return d.inactiveCheck(b)
}

// disabledCheck applies [upstream] disabled_filter (kind = generic, SPEC
// §3) to a user bind without a directory copy (proxy mode, or vault mode
// before the first sync): the directory evaluates the filter on the one
// account the bind resolved to, before the password goes to it. With a
// copy the copy decides (accessCheck).
func (d *Directory) disabledCheck(ctx context.Context, b *bindCtx) *listener.Result {
	if d.rules.Disabled == nil || d.accessActive() {
		return nil
	}
	if !b.resolved {
		b.reason = upstream.ReasonUnknownAccount
		return refusal()
	}
	r, err := d.up.Search(ctx, upstream.SearchRequest{Base: b.target, Scope: upstream.ScopeBase, Filter: d.rules.Disabled, Attrs: []string{"1.1"}, SizeLimit: 1, OfBind: true})
	switch {
	case err != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		b.reason = upstream.ReasonUnknownAccount
		return refusal()
	case err != nil:
		res := d.bindError(b, fmt.Errorf("disabled_filter: %w", err))
		return &res
	case len(r.Entries) > 0:
		b.reason = upstream.ReasonDisabled
		return refusal()
	}
	return nil
}

// serviceRefused reports a refusal of the service account that this
// profile does not work around with its copy (SPEC §32.4).
func (d *Directory) serviceRefused() bool {
	return d.o.Service != nil && !d.o.UseCopy && d.o.Service.Refused()
}

// bindError maps an upstream bind failure (SPEC §4.3).
func (d *Directory) bindError(b *bindCtx, err error) listener.Result {
	var be *upstream.BindError
	switch {
	case errors.As(err, &be):
		b.reason, b.data = be.Reason, be.Data
		if be.Reason == upstream.ReasonUpstreamError {
			// The LDAP result names the cause; the password is never in it.
			d.log.Warn("upstream bind error", "conn_id", b.conn.ID(), "err", err)
		}
		if be.DirectoryFault() {
			// Not a wrong password: the directory refuses every bind on
			// this connection, whatever the account.
			return listener.Result{Code: ldap.LDAPResultUnavailable, Diagnostic: "directory unavailable"}
		}
		return invalidCredentials
	case errors.Is(err, upstream.ErrNotThere):
		b.reason, b.guardReason = upstream.ReasonEntryGone, upstream.ReasonUnknownAccount
		return invalidCredentials
	case errors.Is(err, errEntryBlocked):
		b.reason = upstream.ReasonBlockedLocal
		return invalidCredentials
	case errors.Is(err, upstream.ErrUnavailable), errors.Is(err, upstream.ErrClosed):
		b.reason = upstream.ReasonUpstreamError
		d.log.Warn("upstream unavailable for bind", "conn_id", b.conn.ID(), "err", err)
		return listener.Result{Code: ldap.LDAPResultUnavailable, Diagnostic: "directory unavailable"}
	case errors.Is(err, upstream.ErrServiceRefused):
		// Refused between the check of the bind and the request: the
		// same answer as a refusal seen before it (SPEC §32.4).
		b.reason = upstream.ReasonServiceRefused
		d.log.Warn("bind refused: the directory refuses the service account", "conn_id", b.conn.ID(), "err", err)
		return unavailable()
	default:
		b.reason = upstream.ReasonUpstreamError
		d.log.Warn("bind failed", "conn_id", b.conn.ID(), "err", err)
		return invalidCredentials
	}
}

// lookupUser finds exactly one user of the profile selection matching f
// (each source with its mandatory filter), in every source or at base alone
// when given. id, when given, picks one of several people of one name
// (profile.Leaf). It returns a client result on failure.
func (d *Directory) lookupUser(ctx context.Context, b *bindCtx, f *ldapfilter.Filter, base, id string) (*upstream.Entry, *listener.Result) {
	scope := upstream.ScopeSub
	if base != "" {
		scope = upstream.ScopeBase
	}
	reqs, err := d.scopedTarget(ctx, base, scope, f)
	if err != nil {
		res := d.bindError(b, fmt.Errorf("lookup: %w", err))
		return nil, &res
	}
	var found []upstream.Entry
	limit := 2
	if id != "" {
		limit = d.rules.Limits.MaxResultSize
	}
	for _, rq := range reqs {
		r, err := d.up.Search(ctx, upstream.SearchRequest{Base: rq.base, Scope: rq.scope, Filter: rq.filter, Attrs: withAttrs([]string{d.rules.RDNAttr, attrObjectGUID, d.identityAttr()}, d.keyAttrs()), SizeLimit: limit, OfBind: true})
		if err != nil {
			res := d.bindError(b, fmt.Errorf("lookup: %w", err))
			return nil, &res
		}
		b.server = r.Server
		es, err := d.dropFiltered(ctx, rq.src, r.Entries)
		if err != nil {
			res := d.bindError(b, fmt.Errorf("lookup: %w", err))
			return nil, &res
		}
		if id != "" {
			es = slices.DeleteFunc(es, func(e upstream.Entry) bool { return leafID(e.First(attrObjectGUID), e.DN) != id })
		}
		if len(es) > 0 {
			b.read = r.Server
		}
		found = append(found, es...)
		if len(found) > 1 {
			break
		}
	}
	switch len(found) {
	case 1:
		return &found[0], nil
	case 0:
		b.reason = upstream.ReasonUnknownAccount
	default:
		d.log.Warn("bind name matches several accounts", "conn_id", b.conn.ID(), "account", b.account)
		b.reason = upstream.ReasonUnknownAccount
	}
	res := invalidCredentials
	return nil, &res
}

// requireMembership checks that the authenticated user is in the profile
// selection (user_bind.require_membership): the DN the bind was made with
// when the name was resolved to one, else (a UPN) the account with that
// userPrincipalName, which Active Directory prefers for the bind.
func (d *Directory) requireMembership(ctx context.Context, b *bindCtx, bn profile.BindName, realDN string) *listener.Result {
	var f *ldapfilter.Filter
	base := ""
	switch {
	case realDN != "":
		f, base = ldapfilter.True(), realDN
	case bn.Form == profile.FormUPN:
		f = &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "userPrincipalName", Value: bn.Upstream}
	default:
		b.reason = "not_member"
		return refusal()
	}
	e, res := d.lookupUser(ctx, b, f, base, "")
	if res != nil {
		if b.reason == upstream.ReasonUnknownAccount {
			b.reason = "not_member"
		}
		return res
	}
	b.upstreamDN = e.DN
	return nil
}
