package main

import (
	"errors"
	"slices"

	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// errEntryBlocked refuses the entry of a person, as the directory has it now,
// for a block of Insigno.
var errEntryBlocked = errors.New("the entry of the account has a block")

// errNameHeld refuses it for a name that belonged to another entry.
var errNameHeld = errors.New("the name of the account belonged to another entry")

// unboundReason is why the password of a person went to no entry of the
// directory, as the reason of a refused sign-in on a page; "" for any other
// outcome of Upstream.BindPerson.
func unboundReason(err error) string {
	switch {
	case errors.Is(err, upstream.ErrNotThere):
		return webapi.ReasonEntryGone
	case errors.Is(err, errEntryBlocked):
		return webapi.ReasonNoAccess
	case errors.Is(err, errNameHeld):
		return webapi.ReasonNameHeld
	}
	return ""
}

// entryOf is the entry of an account of a copy in the directory uname, for the
// check of its password there: the one with the identifier its records are
// kept under, wherever it lies now (SPEC §50.2, rule 5).
func (d *daemon) entryOf(uname string, a *dirstate.Account) upstream.Person {
	p := upstream.Person{DN: a.DN}
	p.Scheme, p.ID = a.Identifier()
	p.Bases = d.entryBases(uname)
	v := d.state.vault
	if v == nil || v.blocks == nil {
		return p
	}
	login, upn := dirstate.AttrSAMAccountName, dirstate.AttrUserPrincipalName
	if p.Scheme == identity.UUID {
		login, upn = "uid", "mail"
	}
	p.Attrs = []string{login, upn}
	p.Refuse = func(e upstream.Entry, has upstream.Has) error {
		now := dirstate.Account{DN: e.DN, SAM: e.First(login), UPN: e.First(upn)}
		now.Identify(p.Scheme, e.Get)
		if v.blocks.BlockedAccount(&now) {
			return errEntryBlocked
		}
		held, err := v.names.look(uname, &now, has)
		if held {
			return errNameHeld
		}
		return err
	}
	return p
}

// entryBases are the subtrees a person of the directory uname may lie in: its
// base_dn and what the applications serve outside it, none inside another.
func (d *daemon) entryBases(uname string) []string {
	all := d.accountSubtrees(uname)
	if cfg := d.cfg.Upstreams[uname]; cfg != nil && cfg.BaseDN != "" {
		if dn, err := ldapfilter.ParseDN(cfg.BaseDN); err == nil {
			all = append(all, dn)
		}
	}
	slices.SortStableFunc(all, func(a, b *ldapfilter.DN) int { return a.Depth() - b.Depth() })
	var bases []*ldapfilter.DN
	for _, dn := range all {
		if !slices.ContainsFunc(bases, dn.IsUnder) {
			bases = append(bases, dn)
		}
	}
	out := make([]string, 0, len(bases))
	for _, dn := range bases {
		out = append(out, dn.String())
	}
	return out
}
