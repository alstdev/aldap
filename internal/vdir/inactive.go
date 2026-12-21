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

// inactiveKey is the key the lock for inactivity knows the account a bind
// resolved by: the key of the account in the copy, or, without a copy,
// the key of its objectGUID or DN. A copy keyed by the value of
// id_attribute knows an entry it does not hold by no key.
func (d *Directory) inactiveKey(b *bindCtx) string {
	if !b.resolved {
		return ""
	}
	if d.o.Replica != nil {
		if rd, err := d.replicaData(); err == nil {
			if u := rd.lookupEntry(b.guid, b.target, d.rules.Kind == "ad"); u != nil {
				return u.acct.Key()
			}
		}
	}
	if d.keyScheme().Attr != "" {
		return ""
	}
	guid := b.guid
	if d.rules.Kind != "ad" {
		guid = ""
	}
	return dirstate.AccountKey(guid, b.target)
}

// inactiveCheck refuses a user bind of an account locked for inactivity,
// or whose access to this application was taken away for it, before the
// password goes to the directory (SPEC §34).
func (d *Directory) inactiveCheck(b *bindCtx) *listener.Result {
	if d.o.Inactive == nil {
		return nil
	}
	b.inactiveKey = d.inactiveKey(b)
	if r := d.o.Inactive.Refusal(b.inactiveKey, d.rules.Name); r != "" {
		b.reason = upstream.Reason(r)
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
	return upstream.Reason(d.o.Inactive.Refusal(b.inactiveKey, d.rules.Name))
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
