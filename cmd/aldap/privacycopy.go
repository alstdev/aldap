package main

// This file: the copy of data of a person (SPEC §27.3): what the daemon
// reads for it from the own directory, the copies of the directory and the
// vault records. internal/privacy forms, keeps and hands it over.

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/privacy"
	"aldap/internal/vdir"
)

// FormCopy implements api.Privacy and webapi.Privacy.
func (c *controller) FormCopy(ctx context.Context, id, lang, by string) (api.DataRequest, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return api.DataRequest{}, err
	}
	if v.priv == nil {
		return api.DataRequest{}, api.ErrNotVault
	}
	r, err := v.priv.Request(id)
	if err != nil {
		return api.DataRequest{}, privacyAPIError(err)
	}
	d := c.daemon()
	var data privacy.CopyData
	// A closed request or one of another type is refused by FormCopy:
	// its data are not read.
	if r.Open() && r.Type == privacy.ReqCopy {
		if data, err = d.copyData(ctx, v, &r); err != nil {
			return api.DataRequest{}, err
		}
	}
	out, err := v.priv.FormCopy(ctx, id, lang, by, data)
	if err != nil {
		return api.DataRequest{}, privacyAPIError(err)
	}
	return d.requestView(&out), nil
}

// CopyFile implements api.Privacy and webapi.Privacy.
func (c *controller) CopyFile(ctx context.Context, id, by string) ([]byte, error) {
	p, err := c.privacyService()
	if err != nil {
		return nil, err
	}
	out, err := p.ReadCopy(ctx, id, by)
	return out, privacyAPIError(err)
}

// PortalCopy implements webapi.Privacy: the password and the 2FA code are
// checked only for a copy that waits, so a code is not spent for
// nothing.
func (c *controller) PortalCopy(ctx context.Context, key, id, password, code string) ([]byte, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return nil, err
	}
	if v.priv == nil {
		return nil, api.ErrNotVault
	}
	r, err := v.priv.AccountRequest(key, id)
	if errors.Is(err, privacy.ErrNotFound) || (err == nil && (r.Source != privacy.SourcePage || r.Copy != privacy.CopyReady)) {
		return nil, privacy.ErrNoCopy
	}
	if err != nil {
		return nil, privacyAPIError(err)
	}
	confirm, err := portalConfirm(ctx, v, key, password, code)
	if err != nil {
		return nil, err
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return nil, err
		}
	}
	out, err := v.priv.TakeCopy(key, id)
	return out, privacyAPIError(err)
}

// copyData reads what the copy of the person of a request holds besides
// the records of the section.
func (d *daemon) copyData(_ context.Context, v *vaultState, r *privacy.Request) (privacy.CopyData, error) {
	p := d.personOfKey(r.Key)
	if p.key == "" {
		p = person{key: r.Key, account: r.Account}
	}
	out := privacy.CopyData{Name: p.name, Access: privacy.AccessNone}
	if page, err := v.pw.Page(); err == nil {
		out.Org = page.OrgName
	}
	if out.Org == "" {
		out.Org = v.privacyTerms(d.cfg).ControllerName
	}
	var err error
	if v.dir != nil && p.dirID != "" {
		err = d.ownCopyFields(v, p.dirID, &out)
	} else {
		d.vaultCopyFields(r.Key, &out)
	}
	if err != nil {
		return privacy.CopyData{}, err
	}
	if b, ok := v.blocks.Find(r.Key); ok {
		blk := privacy.CopyBlock{Reason: b.Reason, From: b.Created}
		if !b.Until.IsZero() {
			until := b.Until
			blk.Until = &until
		}
		out.Blocks = append(out.Blocks, blk)
	}
	out.Inactivity = d.copyInactivity(v, r.Key)
	t, ok, err := v.pw.PasswordSetAt(r.Key)
	if err != nil {
		return privacy.CopyData{}, vaultAPIError(err)
	}
	if ok {
		out.PasswordSet = &t
	}
	if out.TOTP, err = v.pw.TOTPEnrolled(r.Key); err != nil {
		return privacy.CopyData{}, vaultAPIError(err)
	}
	if out.AppPasswords, err = d.copyAppPasswords(v, r.Key); err != nil {
		return privacy.CopyData{}, err
	}
	if out.Entries, err = d.dataEntries(v, p); err != nil {
		return privacy.CopyData{}, err
	}
	return out, nil
}

// copyAppPasswords lists the passwords of applications of the account for
// the copy (SPEC §31.7): the application by its name for people, when
// the password was set and last used.
func (d *daemon) copyAppPasswords(v *vaultState, key string) ([]privacy.CopyAppPassword, error) {
	list, err := v.pw.AppPasswords(key)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	out := make([]privacy.CopyAppPassword, 0, len(list))
	for _, a := range list {
		c := privacy.CopyAppPassword{App: a.Profile, Set: a.Set}
		if p := d.cfg.Profiles[a.Profile]; p != nil && p.Title != "" {
			c.App = p.Title
		}
		if !a.Last.IsZero() {
			last := a.Last
			c.Last = &last
		}
		out = append(out, c)
	}
	return out, nil
}

// accessOf maps the access state of an account to the copy.
func accessOf(refusal string) string {
	switch refusal {
	case "":
		return privacy.AccessActive
	case api.AccessDisabled:
		return privacy.AccessDisabled
	case api.AccessExpired:
		return privacy.AccessExpired
	case api.AccessLockedAD:
		return privacy.AccessLocked
	}
	return privacy.AccessNone
}

// one is the value of a single-valued field, none when empty.
func one(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

// ownCopyFields reads the record of a user of the own directory: the
// built-in fields, the custom fields, the Linux data, the unit, the groups
// and the SSH keys.
func (d *daemon) ownCopyFields(v *vaultState, id string, out *privacy.CopyData) error {
	u, err := v.dir.User(id)
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	if err != nil {
		return privacyAPIError(err)
	}
	out.Fields = []privacy.CopyField{
		{Attr: "givenName", Values: one(u.GivenName)}, {Attr: "sn", Values: one(u.SN)}, {Attr: "cn", Values: one(u.CN)},
		{Attr: "displayName", Values: one(u.DisplayName)}, {Attr: "uid", Values: one(u.UID)}, {Attr: "mail", Values: one(u.Mail)},
		{Attr: "telephoneNumber", Values: u.TelephoneNumber}, {Attr: "mobile", Values: u.Mobile}, {Attr: "title", Values: one(u.Title)},
		{Attr: "departmentNumber", Values: one(u.DepartmentNumber)}, {Attr: "o", Values: one(u.O)},
		{Attr: "employeeNumber", Values: one(u.EmployeeNumber)}, {Attr: "preferredLanguage", Values: one(u.PreferredLanguage)},
		{Attr: "dateOfBirth", Values: one(u.DateOfBirth)}, {Attr: "description", Values: one(u.Description)},
	}
	fields, err := v.dir.Fields(directory.KindUser)
	if err != nil {
		return privacyAPIError(err)
	}
	for _, f := range fields {
		if f.Deleted == nil {
			out.Fields = append(out.Fields, privacy.CopyField{Attr: f.Name, Labels: privacy.Lang{EN: f.Labels.EN, UK: f.Labels.UK}, Values: u.Fields[f.Name]})
		}
	}
	posix := d.cfg.Directory.Posix.Enabled
	if posix && u.UIDNumber > 0 {
		out.Fields = append(out.Fields, privacy.CopyField{Attr: "uidNumber", Values: []string{strconv.FormatInt(u.UIDNumber, 10)}},
			privacy.CopyField{Attr: "homeDirectory", Values: one(u.HomeDirectory)}, privacy.CopyField{Attr: "loginShell", Values: one(u.LoginShell)})
	}
	if ou, err := v.dir.OU(u.Parent); err == nil {
		out.Fields = append(out.Fields, privacy.CopyField{Attr: "parent", Values: one(ou.Name)})
	}
	var groups []string
	for _, g := range u.Groups {
		if !g.Deleted {
			if name := rdnOf(g.DN); name != "" {
				groups = append(groups, name)
			}
		}
	}
	slices.Sort(groups)
	out.Fields = append(out.Fields, privacy.CopyField{Attr: "memberOf", Values: groups})
	out.SSH = posix
	for _, k := range u.SSHKeys {
		out.Keys = append(out.Keys, privacy.CopyKey{Type: k.Type, Comment: k.Comment, Added: k.Added})
	}
	out.Access = privacy.AccessActive
	if u.Disabled {
		out.Access = privacy.AccessDisabled
	} else if u.Expires != nil && !v.now().Before(*u.Expires) {
		out.Access = privacy.AccessExpired
	}
	return nil
}

// rdnOf is the value of the first RDN of a DN.
func rdnOf(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, val, _ := strings.Cut(first, "=")
	return val
}

// vaultCopyFields reads the record of an account of the copies of the
// directory: the account name, the sign-in name and the entry, and the
// attributes the profiles give to applications, in their order.
func (d *daemon) vaultCopyFields(key string, out *privacy.CopyData) {
	var ca *copyAccount
	accts := d.copyAccounts()
	for i := range accts {
		if accts[i].acct.Key() == key {
			ca = &accts[i]
			break
		}
	}
	if ca == nil {
		return
	}
	a := ca.acct
	out.Fields = []privacy.CopyField{{Attr: "uid", Values: one(a.Name())}, {Attr: "userPrincipalName", Values: one(a.UPN)}, {Attr: "dn", Values: one(a.DN)}}
	shown := map[string]bool{"uid": true, "samaccountname": true, "userprincipalname": true, "dn": true, "distinguishedname": true}
	if v := d.state.vault; v != nil {
		out.Access = accessOf(a.Refusal(v.now(), d.cfg.Directory.RespectLockout))
	}
	for _, sp := range d.profiles {
		if !slices.Contains(ca.profiles, sp.name) || sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		attrs, ok := vdir.ReplicaUserAttrs(data, key)
		if !ok {
			continue
		}
		values := make(map[string][]string, len(attrs))
		for _, at := range attrs {
			values[strings.ToLower(at.Name)] = at.Values
		}
		for _, name := range sp.cfg.Attrs.Allow {
			k := strings.ToLower(name)
			if shown[k] {
				continue
			}
			shown[k] = true
			out.Fields = append(out.Fields, privacy.CopyField{Attr: name, Values: values[k]})
		}
	}
}
