package vdir

import (
	"aldap/internal/dirstate"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// inactiveReason reports a refusal for inactivity (SPEC §34).
func inactiveReason(r upstream.Reason) bool {
	return r == upstream.ReasonAccountInactive || r == upstream.ReasonAppInactive
}

// inactiveActive reports whether the lock for inactivity needs to know the
// account of a bind.
func (d *Directory) inactiveActive() bool {
	return d.o.Inactive != nil && d.o.Inactive.Active(d.rules.Name)
}

// inactiveRefusal is the reason the lock for inactivity refuses the account
// by; "" for none.
func (d *Directory) inactiveRefusal(a *dirstate.Account) upstream.Reason {
	return upstream.Reason(d.o.Inactive.Refusal(a.OwnKey(), d.rules.Name))
}

// inactiveCheck refuses a user bind of an account locked for inactivity,
// or whose access to this application was taken away for it, before the
// password goes to the directory (SPEC §34). While the lock is in use an
// account it cannot look up is refused as unknown.
func (d *Directory) inactiveCheck(b *bindCtx) *listener.Result {
	if !d.inactiveActive() {
		return nil
	}
	if b.inactiveKey = b.acct.Key(); !b.resolved || b.inactiveKey == "" {
		b.reason = upstream.ReasonUnknownAccount
		return refusal()
	}
	if r := d.inactiveRefusal(&b.acct); r != "" {
		b.reason = r
		return refusal()
	}
	return nil
}

// localInactive is the state of an account of an auth = "local" profile
// locked for inactivity: account_inactive, app_inactive or "" (SPEC §34).
// Like the other states it is told from an unknown name by neither the
// answer nor its time (SPEC §18.1).
func (d *Directory) localInactive(b *bindCtx, u *replicaUser) upstream.Reason {
	if d.o.Inactive == nil {
		return ""
	}
	b.inactiveKey = u.acct.Key()
	return d.inactiveRefusal(&u.acct)
}

// markBound tells the lock for inactivity about a successful bind of a
// person: the activity of the account in this application (SPEC §34.1).
// Technical logins are not counted (SPEC §34.2).
func (d *Directory) markBound(b *bindCtx) {
	if d.o.Inactive == nil || b.kind != listener.BindUser || b.inactiveKey == "" {
		return
	}
	if err := d.o.Inactive.Bound(b.inactiveKey, d.rules.Name); err != nil {
		d.log.Debug("bind not marked for the lock for inactivity", "conn_id", b.conn.ID(), "err", err)
	}
}
