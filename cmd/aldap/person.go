package main

// This file: the one lookup of a person for the section of personal data
// (SPEC §27.3, §27.4, §27.6): the log on the card, a request by letter, the
// list of requests and the copy of data. A user of the own directory marked
// for deletion is kept whole until the term ends, so such a person is found
// like any other.

import (
	"context"
	"errors"
	"fmt"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
)

// person is an account a request or the log names.
type person struct {
	key, account, name, dirID string
}

// personOf resolves a name: an account of the copies or of the own
// directory first, then the directories, so an account without access is
// found too.
func (d *daemon) personOf(ctx context.Context, name string) (person, error) {
	v := d.state.vault
	ca, err := d.findCopyAccount(name)
	switch {
	case err == nil:
		return d.personOfAccount(&ca.acct), nil
	case !errors.Is(err, api.ErrNotFound):
		return person{}, err
	case v != nil && v.dir != nil:
		return v.markedPerson(name)
	}
	ra, err := d.resolveAccount(ctx, name)
	if err != nil {
		return person{}, err
	}
	if ra.key == "" {
		return person{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	}
	if err := v.refuseShared(ra.key, name); err != nil {
		return person{}, err
	}
	return person{key: ra.key, account: ra.account}, nil
}

// knownPerson is personOf, else an account that left the copies of the
// directory while the store keeps its records.
func (d *daemon) knownPerson(ctx context.Context, name string) (person, error) {
	p, err := d.personOf(ctx, name)
	if err == nil || !errors.Is(err, api.ErrNotFound) {
		return p, err
	}
	v := d.state.vault
	a, ok, lostErr := v.lostNamed(name)
	if lostErr != nil {
		return person{}, vaultAPIError(lostErr)
	}
	if !ok {
		return person{}, err
	}
	if err := v.refuseShared(a.Key(), name); err != nil {
		return person{}, err
	}
	return person{key: a.Key(), account: a.Name()}, nil
}

// refuseShared refuses a key that stands in two places (SPEC §50.2, rule 6).
func (v *vaultState) refuseShared(key, name string) error {
	if v != nil && v.places.holds(key) {
		return fmt.Errorf("%w: another entry has the same identifier as account %q, so the records may be of either", api.ErrBadRequest, name)
	}
	return nil
}

func (d *daemon) personOfAccount(a *dirstate.Account) person {
	p := person{key: a.Key(), account: a.Name()}
	if v := d.state.vault; v != nil && v.dir != nil && a.ID != "" {
		p.dirID = a.ID
		if u, err := v.dir.User(a.ID); err == nil {
			p.name = shownName(&u)
		}
	}
	return p
}

// personOfKey finds the person of a key: the zero person when nobody has
// it, an error when the own directory cannot tell.
func (d *daemon) personOfKey(key string) (person, error) {
	if ca, ok := d.copyOfKey(key); ok {
		return d.personOfAccount(&ca.acct), nil
	}
	v := d.state.vault
	if v == nil || v.dir == nil || key == "" {
		return person{}, nil
	}
	if !v.dir.Loaded() {
		return person{}, errOwnUnread
	}
	id := v.dir.UserID(func(id string) bool { return identity.UUIDKey(id) == key })
	if id == "" {
		return person{}, nil
	}
	u, err := v.dir.User(id)
	if errors.Is(err, directory.ErrNotFound) {
		return person{}, nil
	}
	if err != nil {
		return person{}, errOwnUnread
	}
	return ownPerson(&u), nil
}

// errOwnUnread: what the own directory keeps of the person is not known.
var errOwnUnread = fmt.Errorf("%w: the own directory cannot be read", api.ErrUnavailable)

// markedPerson finds the user marked for deletion a name denotes: the
// snapshot of the own directory has all the others.
func (v *vaultState) markedPerson(name string) (person, error) {
	match := accountMatcher(name)
	var found []person
	for q := (directory.Query{Marked: directory.OnlyMarked, Limit: directory.MaxLimit}); ; q.Offset += q.Limit {
		us, total, err := v.dir.Users(q)
		if err != nil {
			return person{}, errOwnUnread
		}
		for i := range us {
			if a := userAccount(&us[i]); match(&a) {
				found = append(found, ownPerson(&us[i]))
			}
		}
		if q.Offset+q.Limit >= total {
			break
		}
	}
	switch len(found) {
	case 0:
		return person{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	case 1:
		return found[0], nil
	}
	return person{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

func ownPerson(u *directory.User) person {
	return person{key: identity.UUIDKey(u.ID), account: u.UID, name: shownName(u), dirID: u.ID}
}

// shownName is the name of a user for people.
func shownName(u *directory.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.CN
}
