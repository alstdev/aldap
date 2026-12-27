package vdir

// This file: the change of the own password over LDAP (SPEC §26.4). An
// account bound in an auth = "local" profile of server.mode = standalone
// changes its own password, over TLS, when
// directory.local.ldap_password_change is on; everything else stays
// refused as a write.

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// PasswordChanger sets a new own password of an account (internal/vault):
// as a change, so the policy, the breached list and the history apply
// (*vault.PolicyError names the broken rules).
type PasswordChanger interface {
	// ChangeOwn replaces the password that was set at the time set and
	// returns when the new one was; with another one in force the error is
	// vault.ErrOtherPassword.
	ChangeOwn(ctx context.Context, a *dirstate.Account, password []byte, set time.Time, profile string) (time.Time, error)
	// SetAt is when the own password of the account key was set; zero
	// without one and when it cannot be read.
	SetAt(key string) time.Time
	// NeedsCode reports an account that changes its password with a 2FA
	// code only: one with a role in the console or with 2FA connected.
	NeedsCode(key string) (bool, error)
}

// Reasons of a refused change (op_denied data.reason).
const (
	changeTOTP          = "totp"
	changeNoTLS         = "no_tls"
	changeService       = "service_account"
	changeNotBound      = "not_bound"
	changeOtherAccount  = "other_account"
	changeNoAccess      = "no_access"
	changeNoPassword    = "no_password"
	changeNoNewPassword = "no_new_password"
	changeWrongPassword = "wrong_password"
	changeRateLimited   = "rate_limited"
	// changeOtherPassword: the password was set again after the connection
	// was opened, by whoever.
	changeOtherPassword = "other_password"
	// changeAppPassword: a profile with password = "per_profile", whose
	// binds never use the own password, or a connection opened with the
	// password of the application (SPEC §31.3).
	changeAppPassword = "app_password"
)

// ChangePassword implements listener.PasswordChanger: the change is
// offered only by an auth = "local" profile with LocalOptions.Change.
// The bound account changes its own password and nothing else, and only
// while the password that opened the connection, or that was set over it, is
// in force: the client binds again otherwise. With Password Modify an old
// password, when sent, is checked behind the same limits as a bind.
func (d *Directory) ChangePassword(ctx context.Context, c *listener.Conn, req *listener.PasswordChange) (listener.Result, bool) {
	if d.rules.Auth != "local" || d.o.Local == nil || d.o.Local.Change == nil {
		return listener.Result{}, false
	}
	if res, refused := d.refuseEarly(c, req); refused {
		return res, true
	}
	u, res, ok := d.changeAccount(c, req)
	if !ok {
		return res, true
	}
	key, set := u.acct.Key(), c.Bound().PasswordSet
	if res, ok := d.changePassword(c, req, key, set); !ok {
		return res, true
	}
	if req.Old != nil {
		if res, ok := d.checkOld(ctx, c, req, key, ratelimit.AccountKey(u.acct.SAM)); !ok {
			return res, true
		}
	}
	changed, err := d.o.Local.Change.ChangeOwn(ctx, &u.acct, req.New, set, d.rules.Name)
	var pe *vault.PolicyError
	switch {
	case errors.Is(err, vault.ErrOtherPassword):
		return d.refuseOther(c, req), true
	case errors.As(err, &pe):
		rules := make([]string, 0, len(pe.Rules))
		for _, r := range pe.Rules {
			rules = append(rules, string(r))
		}
		return d.refuseChange(c, req, ldap.LDAPResultConstraintViolation, "the new password breaks the password policy: "+strings.Join(rules, ", "), "policy"), true
	case err != nil:
		return d.changeError(c, err), true
	}
	c.PasswordChanged(key, set, changed)
	d.log.Info("password changed over LDAP", "conn_id", c.ID(), "client_ip", c.ClientIP(), "op", req.Op)
	return listener.Success, true
}

// refuseEarly refuses what needs no record: a profile with 2FA, a
// connection opened with the password of an application, which stands for
// that application only, no TLS, a connection not bound as a user, no new
// password.
func (d *Directory) refuseEarly(c *listener.Conn, req *listener.PasswordChange) (listener.Result, bool) {
	bound := c.Bound()
	switch {
	case d.asksSecond():
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "change the password on the user page", changeTOTP), true
	case d.rules.Password == config.PasswordPerProfile || bound.Password == vault.PasswordApp:
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "change the password of the application on the user page", changeAppPassword), true
	case !c.TLS():
		return d.refuseChange(c, req, ldap.LDAPResultConfidentialityRequired, "TLS required", changeNoTLS), true
	case bound.Kind == listener.BindClient:
		return d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "a service account changes no password", changeService), true
	case bound.Kind != listener.BindUser:
		return d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "bind as the account first", changeNotBound), true
	case req.New == nil:
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "a new password is required", changeNoNewPassword), true
	}
	return listener.Result{}, false
}

// changeAccount returns the bound account when the request names it (or
// no one) and it has access; ok is false with the answer otherwise.
func (d *Directory) changeAccount(c *listener.Conn, req *listener.PasswordChange) (*replicaUser, listener.Result, bool) {
	if d.o.Store == nil || d.o.Store.Locked() || d.o.Replica == nil {
		return nil, unavailable(), false
	}
	rd, err := d.replicaData()
	if err != nil {
		return nil, unavailable(), false
	}
	// By its key: the name the client sent may be of another person by now.
	key := c.Bound().Key
	u := rd.lookup(key)
	if key == "" || u == nil {
		return nil, d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "bind as the account first", changeNotBound), false
	}
	if req.Identity != "" {
		t := rd.find(strings.TrimSpace(req.Identity), d.rules.NormalizeBindName(req.Identity), d.rules.Kind == "ad")
		if t == nil || t.acct.Key() != u.acct.Key() {
			return nil, d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "only the own password can be changed", changeOtherAccount), false
		}
	}
	if d.o.Closed || (d.blocksActive() && d.o.Blocks.BlockedAccount(&u.acct)) || (d.o.Access != nil && u.acct.Refusal(d.now(), d.o.Access.RespectLockout) != "") ||
		(d.o.Inactive != nil && d.inactiveRefusal(&u.acct) != "") {
		return nil, d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "", changeNoAccess), false
	}
	return u, listener.Result{}, true
}

// changePassword reports whether the account key may change its password
// over this connection: it needs no 2FA code for that, it has a password,
// the one in force opened the connection (set tells which), and an
// application accepts it still. ok is false with the answer otherwise.
func (d *Directory) changePassword(c *listener.Conn, req *listener.PasswordChange, key string, set time.Time) (listener.Result, bool) {
	switch code, err := d.o.Local.Change.NeedsCode(key); {
	case err != nil:
		return d.changeError(c, err), false
	case code:
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "change the password on the user page", changeTOTP), false
	}
	switch has, err := d.o.Local.Passwords.Has(key); {
	case err != nil:
		return d.changeError(c, err), false
	case !has:
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "the account has no own password to change", changeNoPassword), false
	}
	if set.IsZero() || !d.o.Local.Change.SetAt(key).Equal(set) {
		return d.refuseOther(c, req), false
	}
	if r := d.stale(key, vault.AgeMain); r != "" {
		return d.refuseChange(c, req, ldap.LDAPResultUnwillingToPerform, "change the password on the user page", string(r)), false
	}
	return listener.Result{}, true
}

// refuseOther refuses a change over a connection that another password
// opened.
func (d *Directory) refuseOther(c *listener.Conn, req *listener.PasswordChange) listener.Result {
	return d.refuseChange(c, req, ldap.LDAPResultInsufficientAccessRights, "bind again with the password in force", changeOtherPassword)
}

// checkOld checks the old password of Password Modify behind the limits
// of a bind of the account: a wrong one counts as a failed bind, under
// the same guard key (guard) as a bind of the account. key is the key of
// its own password.
func (d *Directory) checkOld(ctx context.Context, c *listener.Conn, req *listener.PasswordChange, key, guard string) (listener.Result, bool) {
	start := d.now()
	ip := c.ClientIP()
	pwHash := d.o.Guard.HashPassword(req.Old)
	v := d.o.Guard.PreBind(ip, guard, pwHash)
	if v.Done != nil {
		defer v.Done()
	}
	if v.Wait > 0 {
		d.o.Sleep(ctx, v.Wait)
	}
	if !v.Allowed {
		return d.refuseChange(c, req, v.Code, "", changeRateLimited), false
	}
	out, err := d.o.Local.Passwords.Check(ctx, key, req.Old)
	if err != nil {
		d.failWait(ratelimit.Outcome{IP: ip, Account: guard, PwHash: pwHash, Reason: string(upstream.ReasonStoreError), Elapsed: d.now().Sub(start)})
		return d.changeError(c, err), false
	}
	ok := out == vault.OK
	reason := upstream.Reason("")
	if !ok {
		reason = upstream.ReasonInvalidPassword
	}
	if wait := d.failWait(ratelimit.Outcome{IP: ip, Account: guard, PwHash: pwHash, OK: ok, Reason: string(reason), Elapsed: d.now().Sub(start)}); wait > 0 {
		d.o.Sleep(ctx, wait)
	}
	if !ok {
		return d.refuseChange(c, req, ldap.LDAPResultInvalidCredentials, "", changeWrongPassword), false
	}
	return listener.Success, true
}

// refuseChange answers a refused change with op_denied.
func (d *Directory) refuseChange(c *listener.Conn, req *listener.PasswordChange, code int, diag, reason string) listener.Result {
	ev := c.Event(events.OpDenied, events.LevelMedium)
	ev.Data = map[string]any{"op": req.Op, "reason": reason}
	d.ev.Emit(ev)
	d.log.Info("password change refused", "conn_id", c.ID(), "client_ip", c.ClientIP(), "op", req.Op, "reason", reason)
	return listener.Result{Code: code, Diagnostic: diag}
}

// changeError answers a change whose password could not be checked or
// kept: a busy hash queue, a locked store, an unreadable record.
func (d *Directory) changeError(c *listener.Conn, err error) listener.Result {
	switch {
	case errors.Is(err, vault.ErrBusy):
		return listener.Result{Code: ldap.LDAPResultBusy, Diagnostic: "busy, try again"}
	case errors.Is(err, store.ErrLocked):
	default:
		d.log.Error("own password not changed", "conn_id", c.ID(), "err", err)
	}
	return unavailable()
}
