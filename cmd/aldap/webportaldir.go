package main

// This file: the changes of the own entry on the user page in
// server.mode = standalone (SPEC §25.5, §25.6): the own SSH keys with
// [directory.posix] self_service_keys and the custom fields marked «the
// user changes it». The history of the entry names the account as the
// author of each change.

import (
	"context"
	"errors"
	"fmt"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/webapi"
)

// portalEntry returns the entry of the own directory of a user of the
// page; ok is false outside server.mode = standalone and for an account
// that is no live user of the own directory.
func portalEntry(v *vaultState, u *portalUser) (e directory.User, ok bool, err error) {
	if v.dir == nil || u.acct.ID == "" {
		return directory.User{}, false, nil
	}
	e, err = v.dir.User(u.acct.ID)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		return directory.User{}, false, nil
	case errors.Is(err, directory.ErrUnavailable):
		return directory.User{}, false, fmt.Errorf("own directory: %w", api.ErrUnavailable)
	case err != nil:
		return directory.User{}, false, err
	}
	if e.Deleted != nil || canonDN(e.DN) != canonDN(u.acct.DN) {
		return directory.User{}, false, nil
	}
	return e, true, nil
}

// portalDirectory is the own entry the account screen shows; nil outside
// server.mode = standalone.
func (c *controller) portalDirectory(v *vaultState, u *portalUser) (*webapi.PortalDirectory, error) {
	e, ok, err := portalEntry(v, u)
	if err != nil || !ok {
		return nil, err
	}
	name := e.DisplayName
	if name == "" {
		name = e.CN
	}
	out := &webapi.PortalDirectory{Name: name, Version: e.Version, Keys: c.daemon().cfg.Directory.Posix.SelfServiceKeys}
	if out.Keys {
		out.SSHKeys = e.SSHKeys
	}
	fields, err := v.dir.Fields(directory.KindUser)
	if err != nil {
		return nil, fmt.Errorf("own directory: %w", api.ErrUnavailable)
	}
	for _, f := range fields {
		if f.Deleted != nil || !f.SelfService {
			continue
		}
		out.Fields = append(out.Fields, webapi.PortalField{Name: f.Name, Labels: f.Labels, Type: f.Type, Multi: f.Multi,
			Required: f.Required, MaxLength: f.MaxLength, Values: e.Fields[f.Name]})
	}
	return out, nil
}

// portalOwn returns the own entry of a signed-in user for a change; a
// user without one gets api.ErrNotFound, as outside standalone.
func (c *controller) portalOwn(key string) (*vaultState, *portalUser, directory.User, error) {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return nil, nil, directory.User{}, err
	}
	e, ok, err := portalEntry(v, u)
	switch {
	case err != nil:
		return nil, nil, directory.User{}, err
	case !ok:
		return nil, nil, directory.User{}, fmt.Errorf("own entry: %w", api.ErrNotFound)
	}
	return v, u, e, nil
}

// PortalKeys implements webapi.Portal: the password and the code are
// checked before the key, and the code is used up only for a key that
// is stored.
func (c *controller) PortalKeys(ctx context.Context, key, password, code string, ch directory.KeyChange) error {
	if !c.daemon().cfg.Directory.Posix.SelfServiceKeys {
		return fmt.Errorf("own ssh keys: %w", api.ErrNotFound)
	}
	v, u, e, err := c.portalOwn(key)
	if err != nil {
		return err
	}
	confirm, err := portalConfirm(ctx, v, key, password, code)
	if err != nil {
		return err
	}
	_, err = v.dir.ChangeSSHKey(e.ID, ch, u.acct.Name(), confirm)
	return err
}

// PortalDetails implements webapi.Portal as PortalKeys, for the custom
// fields the person changes.
func (c *controller) PortalDetails(ctx context.Context, key, password, code string, fields map[string][]string, version *int64) error {
	v, u, e, err := c.portalOwn(key)
	if err != nil {
		return err
	}
	confirm, err := portalConfirm(ctx, v, key, password, code)
	if err != nil {
		return err
	}
	_, err = v.dir.UpdateOwnFields(e.ID, fields, version, u.acct.Name(), confirm)
	return err
}
