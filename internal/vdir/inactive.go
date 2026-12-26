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

// storedKey is the key the store has the records of the account under now:
// the former one until they moved to new keys (SPEC §16.1).
func (d *Directory) storedKey(a *dirstate.Account) string {
	if d.keyScheme().Moving && a.PrevKey != "" {
		return a.PrevKey
	}
	return a.Key()
}

// inactiveRefusal is the reason the lock for inactivity refuses the
// account by: its key, the former one while the records move (told by its
// entry or by the last copy), a key noted for its entry, the one a former
// version gave its DN, or a key of an earlier scheme the lock stayed under
// (SPEC §16.1).
func (d *Directory) inactiveRefusal(a *dirstate.Account) upstream.Reason {
	keys := []string{a.OwnKey(), a.PrevKey, a.LastKey}
	if d.o.Noted != nil {
		keys = append(keys, d.o.Noted(a)...)
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if r := d.o.Inactive.Refusal(key, d.rules.Name); r != "" {
			return upstream.Reason(r)
		}
	}
	if a.GUID != "" {
		return ""
	}
	if key := dirstate.FormerDNKey(a.DN); key != "" {
		if r := d.o.Inactive.Refusal(key, d.rules.Name); r != "" {
			return upstream.Reason(r)
		}
	}
	for _, key := range append([]string{dirstate.AccountKey("", a.DN)}, a.LeftKeys...) {
		if r := d.o.Inactive.LeftRefusal(key, d.rules.Name); r != "" {
			return upstream.Reason(r)
		}
	}
	return ""
}

// locksUnread reports that nobody can be told from a blocked person or one
// locked for inactivity: the locked store does not say by what it keys the
// records of this directory, and it has such a lock (SPEC §16.1). Known or
// not, everybody gets the same answer then.
func (d *Directory) locksUnread() bool {
	if !d.keyScheme().Unknown {
		return false
	}
	return d.blocksActive() && d.o.Blocks.Unread() || d.o.Inactive != nil && d.o.Inactive.Unread(d.rules.Name)
}

// inactiveCheck refuses a user bind of an account locked for inactivity,
// or whose access to this application was taken away for it, before the
// password goes to the directory (SPEC §34). While the lock is in use an
// account it cannot look up, not resolved or without a value of
// id_attribute, is refused as unknown. So is one whose former key nobody
// can tell while the locked store has such locks (SPEC §16.1).
func (d *Directory) inactiveCheck(b *bindCtx) *listener.Result {
	if !d.inactiveActive() {
		return nil
	}
	a := d.boundAccount(b)
	if !b.resolved || a.Key() == "" && a.PrevKey == "" {
		b.reason = upstream.ReasonUnknownAccount
		return refusal()
	}
	b.inactiveKey = d.storedKey(&a)
	if r := d.inactiveRefusal(&a); r != "" {
		b.reason = r
		return refusal()
	}
	if a.FormerUnknown && a.LastKey == "" && d.o.Inactive.Unread(d.rules.Name) {
		b.reason = upstream.ReasonStoreLocked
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
	b.inactiveKey = d.storedKey(&u.acct)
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
