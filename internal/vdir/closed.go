package vdir

// This file: an application that gets no data of people, for its settings do
// not say where it keeps them (SPEC §47.5). Its binds and searches answer as
// for a person without access to it and as late, the directory is not asked,
// and no attempt is counted as a wrong password. Only the event and the
// sign-in history name the cause.

import (
	"context"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// refusedClosed counts a refusal of the closed application.
func (d *Directory) refusedClosed() {
	if d.o.Refusals != nil {
		d.o.Refusals()
	}
}

// closedClient refuses the technical login: its password is not looked at.
// The answer waits as long as one check of it takes (Directory.failWait).
func (d *Directory) closedClient(b *bindCtx) listener.Result {
	b.reason = upstream.ReasonRecipientClosed
	d.refusedClosed()
	return invalidCredentials
}

// nameClosed gives the refusal its reason and, from the copy of the
// directory, the account it is about: the sign-in history of the person
// shows it. u is nil for a name the copy does not know.
func (d *Directory) nameClosed(b *bindCtx, u *replicaUser) {
	if u != nil {
		b.guid, b.target, b.resolved, b.acct = u.acct.GUID, u.up, true, u.acct
	}
	b.reason = upstream.ReasonRecipientClosed
	d.refusedClosed()
}

// closedUpstream refuses a bind of an auth = "upstream" profile. A person
// without access costs searches in the directory: the bind waits as long as
// they take in place of making them. The answer comes at the time of every
// other refusal (usualTime).
func (d *Directory) closedUpstream(ctx context.Context, b *bindCtx, bn profile.BindName) listener.Result {
	var u *replicaUser
	if d.o.Replica != nil {
		if rd, err := d.replicaData(); err == nil && rd != nil {
			u = rd.find(b.name, bn, d.rules.Kind == "ad")
		}
	}
	d.nameClosed(b, u)
	n := d.lookups(bn.Form)
	if bn.Form == profile.FormUPN && !d.pinsUPN() {
		n++ // the directory is asked to bind a name nobody has
	}
	if wait := time.Duration(n) * d.requestTime(); wait > 0 {
		d.o.Sleep(ctx, wait)
	}
	return invalidCredentials
}

// closedSearch answers a search of the virtual tree without a bind
// (anonymous_bind = true): nobody is found.
func (d *Directory) closedSearch(sc *searchCtx, kind profile.BaseKind) listener.Result {
	d.refusedClosed()
	d.log.Info("search refused: the application gets no data of people", "conn_id", sc.conn.ID())
	if kind == profile.BaseUser || kind == profile.BaseGroup {
		return listener.Result{Code: ldap.LDAPResultNoSuchObject}
	}
	return listener.Success
}
