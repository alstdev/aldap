package vdir

// This file: an account with a name that belonged to another entry of the
// directory (SPEC §50.3) does not exist for the applications until an
// administrator decides whether it is the same person.

import (
	"errors"

	"aldap/internal/dirstate"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// NameGuard stops the accounts with a name that belonged to another entry.
type NameGuard interface {
	// Held reports whether the account key waits for a decision.
	Held(key string) bool
	// Known reports whether the core knows the account by every name it has.
	Known(a *dirstate.Account) bool
	// Look looks at an account just read from the directory, before its
	// password goes there; has asks the directory about other entries. An
	// error means that the directory did not answer, and nothing is decided.
	Look(a *dirstate.Account, has upstream.Has) (held bool, err error)
}

// errNameHeld refuses the entry of a person, as the directory has it now, for
// a name that belonged to another entry.
var errNameHeld = errors.New("the name of the account belonged to another entry")

// nameAttrs are the attributes with the login and the UPN of an entry; none
// when nothing is kept about people.
func (d *Directory) nameAttrs() []string {
	if len(d.keyAttrs()) == 0 {
		return nil
	}
	if d.rules.Kind != "ad" {
		return []string{attrUID, attrMail}
	}
	return []string{dirstate.AttrSAMAccountName, dirstate.AttrUserPrincipalName}
}

// waits reports whether an account waits for a decision about its name.
func (d *Directory) waits(a *dirstate.Account) bool {
	return d.o.Names != nil && d.o.Names.Held(a.Key())
}

// hides reports whether an account is out of every answer: it has an ALDAP
// block (SPEC §17.4) or waits for a decision about its name.
func (d *Directory) hides(a *dirstate.Account) bool {
	return d.blocksActive() && d.o.Blocks.BlockedAccount(a) || d.waits(a)
}

// nameHeld refuses an account that waits: for the limits, like a name nobody
// has.
func (b *bindCtx) nameHeld() *listener.Result {
	b.reason, b.guardReason = upstream.ReasonNameHeld, upstream.ReasonUnknownAccount
	return refusal()
}

// person is the entry of the account the bind resolved to.
func (d *Directory) person(b *bindCtx) upstream.Person {
	p := upstream.Person{DN: b.target, Bases: d.rules.AccountBases(), Attrs: withAttrs([]string{d.identityAttr()}, d.nameAttrs())}
	p.Scheme, p.ID = b.acct.Identifier()
	return p
}

// refuseEntry looks at the entry a password is about to go to, as the
// directory has it now: it may have a block, or a name it did not have.
func (d *Directory) refuseEntry(e upstream.Entry, has upstream.Has) error {
	a := d.entryAccount(e)
	if d.blocksActive() && d.o.Blocks.BlockedAccount(&a) {
		return errEntryBlocked
	}
	if d.o.Names == nil {
		return nil
	}
	held, err := d.o.Names.Look(&a, has)
	if held {
		return errNameHeld
	}
	return err
}

// linkOnly reports whether the account starts with a link of an administrator
// alone: the password of the directory does not stand in for what it lacks.
func (d *Directory) linkOnly(key string) bool {
	return d.o.LinkOnly != nil && d.o.LinkOnly(key)
}
