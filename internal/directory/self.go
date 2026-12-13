package directory

import (
	"fmt"
	"slices"
	"strings"

	"aldap/internal/events"
)

// The changes a user makes on the user page (SPEC §25.5, §25.6). Each one
// reads the entry and changes it under one lock, so a change an
// administrator made meanwhile is kept.

// KeyChange adds the SSH key line Add or removes the key whose SHA256
// fingerprint is Remove; exactly one of them is set.
type KeyChange struct {
	Add    string
	Remove string
}

// ChangeSSHKey adds one SSH key of a user or removes one. A key the user
// has already, whatever its comment, is refused with ErrExists on
// sshPublicKey; a fingerprint the user has no key with, with ErrNotFound.
// confirm is as in UpdateUserAfter.
func (d *Directory) ChangeSSHKey(id string, ch KeyChange, by string, confirm func() error) (User, error) {
	d.mu.Lock()
	u, evs, err := d.changeSSHKey(id, ch, by, confirm)
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

func (d *Directory) changeSSHKey(id string, ch KeyChange, by string, confirm func() error) (User, []events.Event, error) {
	e, err := d.live(id, KindUser)
	if err != nil {
		return User{}, nil, err
	}
	lines := slices.Clone(e.User.SSHPublicKey)
	add, remove := strings.TrimSpace(ch.Add), strings.TrimSpace(ch.Remove)
	switch {
	case add != "" && remove == "":
		_, blob, err := normalizeSSHKey(add)
		if err != nil {
			return User{}, nil, err
		}
		for _, l := range lines {
			if _, b, err := normalizeSSHKey(l); err == nil && b == blob {
				return User{}, nil, &FieldError{Field: "sshPublicKey", Msg: "the user has this key already", Err: ErrExists}
			}
		}
		lines = append(lines, add)
	case remove != "" && add == "":
		at := slices.IndexFunc(lines, func(l string) bool {
			_, _, fp, ok := keyFingerprint(l)
			return ok && fp == remove
		})
		if at < 0 {
			return User{}, nil, fmt.Errorf("ssh key: %w", ErrNotFound)
		}
		lines = slices.Delete(lines, at, at+1)
	default:
		return User{}, nil, invalid("sshPublicKey", "add one key or remove one")
	}
	return d.updateUser(id, UserInput{SSHPublicKey: &lines}, by, confirm)
}

// UpdateOwnFields changes the custom fields a user changes on the user
// page: every name is a field of users marked SelfService, any other is
// refused with ErrInvalid. version is the version of the entry the page
// showed. confirm is as in UpdateUserAfter.
func (d *Directory) UpdateOwnFields(id string, fields map[string][]string, version *int64, by string, confirm func() error) (User, error) {
	d.mu.Lock()
	u, evs, err := d.updateOwnFields(id, fields, version, by, confirm)
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

func (d *Directory) updateOwnFields(id string, fields map[string][]string, version *int64, by string, confirm func() error) (User, []events.Event, error) {
	if !d.loaded {
		return User{}, nil, ErrUnavailable
	}
	if len(fields) == 0 {
		return User{}, nil, invalid("fields", "names no field")
	}
	for name := range fields {
		if f := d.def(name); f == nil || f.Kind != KindUser || !f.SelfService {
			return User{}, nil, invalid(name, "the user does not change this field")
		}
	}
	return d.updateUser(id, UserInput{Fields: fields, Version: version}, by, confirm)
}
