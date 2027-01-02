package main

// This file: the decision of an administrator about an account with a name that
// belonged to another entry of the directory (SPEC §50.3). «Same person» writes
// the block and the lock for inactivity of the former entry under the new key
// too; its password of Insigno and 2FA do not pass: the person starts with a
// link. «Other person» gives nothing. Nothing else gives a record by a name.

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// whatName names a decision about a name in the log of actions with personal
// data, whatRole the confirmed loss of a role of the admin panel.
const (
	whatName = "name"
	whatRole = "role"
)

// HeldNames implements api.HeldNames and webapi.Panel.
func (c *controller) HeldNames() ([]api.HeldName, error) {
	v, err := c.vault()
	if err != nil {
		return nil, err
	}
	if v.Locked() {
		return nil, api.ErrStoreLocked
	}
	out := []api.HeldName{}
	for _, h := range v.names.holds.List() {
		if h.Pending {
			continue // its record cannot be read, which the log named at the start
		}
		n := api.HeldName{Account: cmp.Or(h.Account.Name(), h.Key), Key: h.Key, DN: h.Account.DN, Upstream: h.Upstream, Since: h.Since.UTC()}
		for _, f := range h.Of {
			e, err := v.formerEntry(f)
			if err != nil {
				return nil, vaultAPIError(err)
			}
			n.Former = append(n.Former, e)
		}
		out = append(out, n)
	}
	return out, nil
}

// formerEntry is what the store has under the key of a former holder of a name.
func (v *vaultState) formerEntry(f dirstate.Former) (api.FormerEntry, error) {
	out := api.FormerEntry{Key: f.Key, Unasked: f.Unasked, Erased: v.names.linkOnly(f.Key), Inactive: len(v.inactive.LocksOf(f.Key)) > 0}
	if b, ok := v.blocks.Find(f.Key); ok {
		out.Account = b.Account
		if v.blocks.Active(f.Key) {
			out.Blocked, out.Reason = true, b.Reason
			if !b.Until.IsZero() {
				until := b.Until.UTC()
				out.Until = &until
			}
		}
	}
	lost, ok, err := dirstate.LoadLost(v.st, f.Key)
	if err != nil {
		return out, err
	}
	if ok {
		out.Account, out.Role = cmp.Or(lost.Account.Name(), out.Account), lost.Role
	}
	if out.Account == "" {
		out.Account = v.lastLogin(f.Key)
	}
	if out.Password, err = v.twofa.Has(f.Key); err != nil {
		return out, err
	}
	out.TOTP, err = v.twofa.TOTPEnrolled(f.Key)
	return out, err
}

// lastLogin is the latest login kept of an account without other records, else
// its UPN; "" when nothing is kept.
func (v *vaultState) lastLogin(key string) string {
	var login, upn string
	names, _ := v.logins.Names(key)
	for _, n := range names {
		switch {
		case strings.Contains(n, "="): // a DN
		case strings.Contains(n, "@"):
			upn = n
		default:
			login = n
		}
	}
	return cmp.Or(login, upn)
}

// DecideNames implements api.HeldNames and webapi.Panel.
func (c *controller) DecideNames(ctx context.Context, d api.NameDecision, by, source string) (api.NamesDecided, error) {
	v, err := c.vault()
	if err != nil {
		return api.NamesDecided{}, err
	}
	if v.Locked() {
		return api.NamesDecided{}, api.ErrStoreLocked
	}
	out := api.NamesDecided{As: d.As, Decided: []api.NameDecided{}, Waiting: []string{}, Links: []string{}}
	for _, n := range d.Names {
		done, err := v.names.decide(n.Key, n.Former, d.As == api.NameSame, by, source)
		for _, former := range done.formers {
			out.Decided = append(out.Decided, api.NameDecided{Account: done.account, Key: n.Key, Former: former})
		}
		if done.blocked {
			c.daemon().recordData(ctx, n.Key, privacy.LogEntry{Action: privacy.ActRestrict, What: []string{whatBlock}})
		}
		if len(done.formers) > 0 {
			c.daemon().recordData(ctx, n.Key, privacy.LogEntry{Action: privacy.ActChange, What: []string{whatName}})
			if v.names.linkOnly(n.Key) && !slices.Contains(out.Links, n.Key) {
				out.Links = append(out.Links, n.Key)
			}
		}
		if err != nil {
			return out, vaultAPIError(err)
		}
	}
	if len(out.Decided) == 0 {
		return out, api.ErrNotWaiting
	}
	for _, p := range out.Decided {
		if v.names.held(p.Key) && !slices.Contains(out.Waiting, p.Key) {
			out.Waiting = append(out.Waiting, p.Key)
		}
	}
	return out, nil
}

// nameDecided is what a decision did: the entries an account does not wait
// because of any more, and whether it got the block of one.
type nameDecided struct {
	account string
	formers []string
	blocked bool
}

// decide settles the account key and the entry former, or every entry it waits
// because of with "": nothing when it does not wait because of it. What the
// account gets is written before it stops waiting, so a decision that was cut
// short is made once more.
func (w *nameWatch) decide(key, former string, same bool, by, source string) (nameDecided, error) {
	v := w.v
	var out nameDecided
	w.mu.Lock()
	defer w.mu.Unlock()
	h, ok := w.holds.Find(key)
	switch {
	case !ok || former != "" && !h.Has(former):
		return out, nil
	case h.Pending:
		return out, store.ErrLocked
	}
	out.account = cmp.Or(h.Account.Name(), key)
	formers := []string{former}
	if former == "" {
		formers = nil
		for _, f := range h.Of {
			formers = append(formers, f.Key)
		}
	}
	if same {
		for _, f := range formers {
			blocked, err := w.pass(f, &h, by, source)
			out.blocked = out.blocked || blocked
			if err != nil {
				return out, err
			}
		}
	}
	if err := v.logins.Decide(key, formers...); err != nil {
		return out, err
	}
	if err := w.holds.Settle(key, formers...); err != nil {
		return out, err
	}
	out.formers = formers
	as := events.AdmittedOther
	if same {
		as = events.AdmittedSame
	}
	v.ev.Emit(events.Event{Event: events.AccountAdmitted, Level: events.LevelMedium, Upstream: h.Upstream, Account: h.Account.Name(),
		Data: map[string]any{"upstream": h.Upstream, "as": as, "by": by}})
	v.logger().Info("an administrator decided about an account with a name of another entry", "upstream", h.Upstream, "as", as, "by", by)
	return out, nil
}

// pass writes what the entry former stops its person with for the account h as
// well: the block with its reason and its end, and the locks for inactivity. A
// password of Insigno or 2FA of former leaves the account with a link alone. A
// block the account has already stays only when it ends later. blocked reports a
// new block. The caller holds mu.
func (w *nameWatch) pass(former string, h *dirstate.Hold, by, source string) (blocked bool, err error) {
	v := w.v
	if b, ok := v.blocks.Find(former); ok && v.blocks.Active(former) {
		if b.Pending {
			return false, store.ErrLocked
		}
		err := v.blocks.Pass(dirstate.Block{Key: h.Key, Account: cmp.Or(h.Account.Name(), b.Account), DN: h.Account.DN, Upstream: h.Upstream, ID: h.Account.ID,
			Reason: b.Reason, Until: b.Until, By: by, Source: source, Role: b.Role})
		if err != nil && !errors.Is(err, dirstate.ErrBlocked) {
			return false, err
		}
		blocked = err == nil
	}
	if err := v.inactive.Copy(former, h.Key); err != nil {
		return blocked, err
	}
	needs, err := v.hadSecrets(former)
	if err != nil || !needs {
		return blocked, err
	}
	return blocked, w.links.Add(h.Key)
}

// hadSecrets reports whether the account key has a password of Insigno or 2FA,
// or had one that was deleted by its term.
func (v *vaultState) hadSecrets(key string) (bool, error) {
	if v.names.links.Has(key) {
		return true, nil
	}
	for _, has := range []func(string) (bool, error){v.twofa.Has, v.twofa.TOTPEnrolled} {
		if ok, err := has(key); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}
