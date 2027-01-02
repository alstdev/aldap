package main

// This file: the copy of data of a person (SPEC §27.3): what the daemon
// reads for it from the own directory, the copies of the directory and the
// vault records. internal/privacy forms, keeps and hands it over.

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/signin"
	"aldap/internal/vdir"
)

// FormCopy implements api.Privacy and webapi.Privacy.
func (c *controller) FormCopy(ctx context.Context, id, lang, by string) (api.DataRequest, error) {
	v, p, err := c.privacyStore()
	if err != nil {
		return api.DataRequest{}, err
	}
	r, err := p.Request(id)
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
	out, err := p.FormCopy(ctx, id, lang, by, data)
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
	v, p, err := c.privacyStore()
	if err != nil {
		return nil, err
	}
	r, err := p.AccountRequest(key, id)
	if errors.Is(err, privacy.ErrNotFound) || (err == nil && (r.Source != privacy.SourcePage || r.Copy != privacy.CopyReady)) {
		return nil, privacy.ErrNoCopy
	}
	if err != nil {
		return nil, privacyAPIError(err)
	}
	if err := c.copyConfirm(ctx, v, key, password, code); err != nil {
		return nil, err
	}
	out, err := p.TakeCopy(key, id)
	return out, privacyAPIError(err)
}

// copyConfirm checks the password and the 2FA code of the person a copy
// of data is handed over to and uses the code up.
func (c *controller) copyConfirm(ctx context.Context, v *vaultState, key, password, code string) error {
	_, u, err := c.portalPerson(key)
	if err != nil {
		return err
	}
	confirm, err := c.confirmSelf(ctx, v, u, password, code)
	if err != nil || confirm == nil {
		return err
	}
	return confirm()
}

// copyData reads what the copy of the person of a request holds besides
// the records of the section.
func (d *daemon) copyData(_ context.Context, v *vaultState, r *privacy.Request) (privacy.CopyData, error) {
	p, err := d.personOfKey(r.Key)
	if err != nil {
		return privacy.CopyData{}, err // the copy would say that nothing is kept
	}
	if p.key == "" {
		p = person{key: r.Key, account: r.Account}
	}
	out := privacy.CopyData{Name: p.name, Access: privacy.AccessNone}
	if page, err := v.twofa.Page(); err == nil {
		out.Org = page.OrgName
	}
	if out.Org == "" {
		out.Org = v.privacyTerms(d.cfg).ControllerName
	}
	if v.dir != nil && p.dirID != "" {
		err = d.ownCopyFields(v, p.dirID, &out)
	} else {
		err = d.vaultCopyFields(v, r.Key, &out)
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
	if err := d.copyUse(v, r.Key, &out); err != nil {
		return privacy.CopyData{}, err
	}
	if out.TOTP, err = v.twofa.TOTPEnrolled(r.Key); err != nil {
		return privacy.CopyData{}, vaultAPIError(err)
	}
	if err := d.copyPasswords(v, r.Key, &out); err != nil {
		return privacy.CopyData{}, err
	}
	if out.Entries, err = d.dataEntries(v, p); err != nil {
		return privacy.CopyData{}, err
	}
	if err := v.copyBrowsers(r.Key, &out); err != nil {
		return privacy.CopyData{}, vaultAPIError(err)
	}
	if err := d.copySystems(v, r.Key, &out); err != nil {
		return privacy.CopyData{}, err
	}
	if err := d.copySignins(v, &p, &out); err != nil {
		return privacy.CopyData{}, vaultAPIError(err)
	}
	if v.dir != nil && p.dirID != "" {
		if err := v.copyValues(p.dirID, &out); err != nil {
			return privacy.CopyData{}, privacyAPIError(err)
		}
	}
	return out, nil
}

// copyUse adds when the account and its applications were last used, and
// what is kept of an administrator.
func (d *daemon) copyUse(v *vaultState, key string, out *privacy.CopyData) error {
	m, ok, err := v.activity.Get(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if ok {
		out.LastAction = &m.Last
	}
	if h, ok := v.names.holds.Find(key); ok {
		out.HeldSince = &h.Since
	}
	out.LinkOnly = v.names.linkOnly(key)
	binds, err := v.inactive.BindsOf(key)
	if err != nil {
		return vaultAPIError(err)
	}
	for _, name := range slices.Sorted(maps.Keys(binds)) {
		app := name
		if p := d.cfg.Profiles[name]; p != nil && p.Title != "" {
			app = p.Title
		}
		out.AppUses = append(out.AppUses, privacy.CopyAppUse{App: app, Last: binds[name]})
	}
	admins, err := v.selection()
	if err != nil {
		return vaultAPIError(err)
	}
	if i := slices.IndexFunc(admins, func(a dirstate.Admin) bool { return a.Account.Key() == key }); i >= 0 {
		out.Role = admins[i].Role
	}
	t, ok, err := v.twofa.ConsolePasswordSetAt(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if ok {
		out.ConsolePasswordSet = &t
	}
	return nil
}

// maxCopyValues bounds the changes of data in a copy.
const maxCopyValues = 5000

// copyValues fills the section of the data before and after its changes
// (SPEC §42.3): the records of the log of values of the user id, without
// who made the change.
func (v *vaultState) copyValues(id string, out *privacy.CopyData) error {
	list, more, err := v.dir.Values(id, "", maxCopyValues)
	if err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			return nil
		}
		return err
	}
	fields, err := v.dir.Fields(directory.KindUser)
	if err != nil {
		return err
	}
	labels := make(map[string]privacy.Lang, len(fields))
	for i := range fields {
		labels[fields[i].Name] = privacy.Lang{EN: fields[i].Labels.EN, UK: fields[i].Labels.UK}
	}
	if v.values != nil {
		out.ValueDays = int(max(v.values.days.Load(), 0))
	}
	out.ValuesCut = more
	for _, e := range slices.Backward(list) {
		out.Values = append(out.Values, privacy.CopyValue{At: e.At, Attr: e.Field, Labels: labels[e.Field], From: e.From, To: e.To, Secret: e.Secret})
	}
	return nil
}

// maxCopySignins bounds the entries of the sign-in history in a copy, so
// that the page can hand the file over.
const maxCopySignins = 5000

// copySignins fills the section «Your sign-ins» of the copy and the one of the
// other events (SPEC §27.3, §38.5, §47.6): the records of the store about this
// person only, within privacy.signin_history_days; the records of a day that
// differ in the time only are one entry.
func (d *daemon) copySignins(v *vaultState, p *person, out *privacy.CopyData) error {
	if v.history == nil || !v.history.h.Kept() {
		return nil
	}
	out.SigninDays, out.Logins = v.signinDays(), v.logins.Of(p.key)
	// A name alone does not tell whose a record is: the login may have
	// been another person's.
	q := signin.Query{All: true, Keys: []string{p.key}, Keyed: true, Since: v.now().Add(-time.Duration(out.SigninDays) * 24 * time.Hour)}
	type entryKey struct {
		day string
		privacy.CopySignin
	}
	seen := map[entryKey]int{}
	others := map[eventOfDay]int{}
	return v.history.h.Each(q, func(r *events.Record) bool {
		if signin.ResultOf(r.Event) == "" {
			return d.copyEvent(r, others, out)
		}
		s, first, last, n := d.copySignin(r)
		k := entryKey{day: first.Local().Format(time.DateOnly), CopySignin: s}
		// A lock is an entry of its own: its end tells it from another.
		if i, ok := seen[k]; ok && s.Until == nil {
			e := &out.SignIns[i]
			e.Count += n
			if first.Before(e.First) {
				e.First = first
			}
			if last.After(e.Last) {
				e.Last = last
			}
			return true
		}
		if len(out.SignIns) >= maxCopySignins {
			out.SigninsCut = true
			return false
		}
		seen[k] = len(out.SignIns)
		s.First, s.Last, s.Count = first, last, n
		out.SignIns = append(out.SignIns, s)
		return true
	})
}

// eventOfDay is what the records of one entry of the other events share.
type eventOfDay struct{ day, kind, app string }

// copyEvent adds a record that is no sign-in; false: there is no room. Who
// did it, and from which address, belongs to an administrator and stays out.
func (d *daemon) copyEvent(r *events.Record, seen map[eventOfDay]int, out *privacy.CopyData) bool {
	first, last := signin.Span(r)
	n := signin.CountOf(r)
	app := r.Profile
	if p := d.cfg.Profiles[r.Profile]; p != nil && p.Title != "" {
		app = p.Title
	}
	k := eventOfDay{first.Local().Format(time.DateOnly), r.Event, app}
	if i, ok := seen[k]; ok {
		e := &out.Events[i]
		e.Count += n
		if first.Before(e.First) {
			e.First = first
		}
		if last.After(e.Last) {
			e.Last = last
		}
		return true
	}
	if len(out.Events) >= maxCopySignins {
		out.SigninsCut = true
		return false
	}
	seen[k] = len(out.Events)
	out.Events = append(out.Events, privacy.CopyEvent{First: first, Last: last, Count: n, Kind: r.Event, App: app})
	return true
}

// copySignin is the entry of a record of the history without its times
// and count, which it returns apart.
func (d *daemon) copySignin(r *events.Record) (s privacy.CopySignin, first, last time.Time, n int) {
	text := func(key string) string {
		t, _ := r.Data[key].(string) //nolint:errcheck // "" for another type
		return t
	}
	s = privacy.CopySignin{App: r.Profile, Address: r.ClientIP, Result: signin.ResultOf(r.Event)}
	if p := d.cfg.Profiles[r.Profile]; p != nil && p.Title != "" {
		s.App = p.Title
	}
	if r.Profile == "" {
		s.Page = text("app")
	}
	switch s.Result {
	case signin.ResultFail, signin.ResultBlocked:
		s.Reason = r.Reason
	case signin.ResultLock:
		if t, err := time.Parse(time.RFC3339Nano, text("until")); err == nil {
			s.Until = &t
		}
	}
	switch scope := text("scope"); scope {
	case ratelimit.ScopeAll, ratelimit.ScopeDirectory, ratelimit.ScopeApp:
		s.Scope = scope
	}
	first, last = signin.Span(r)
	return s, first, last, signin.CountOf(r)
}

// copyAccountOf is the account of the copies of the directory with this
// key; nil for none.
func (d *daemon) copyAccountOf(key string) *copyAccount {
	accts := d.copyAccounts()
	for i := range accts {
		if accts[i].acct.Key() == key {
			return &accts[i]
		}
	}
	return nil
}

// copyPasswords adds when the own password was set and the passwords of
// applications; nothing where nobody has an own password.
func (d *daemon) copyPasswords(v *vaultState, key string, out *privacy.CopyData) error {
	if v.pw == nil {
		return nil
	}
	t, ok, err := v.pw.PasswordSetAt(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if ok {
		out.PasswordSet = &t
	}
	out.AppPasswords, err = d.copyAppPasswords(v, key)
	return err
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
	switch {
	case u.Deleted != nil:
		out.Access = privacy.AccessMarked
	case u.Disabled:
		out.Access = privacy.AccessDisabled
	case u.Expires != nil && !v.now().Before(*u.Expires):
		out.Access = privacy.AccessExpired
	default:
		out.Access = privacy.AccessActive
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
// attributes the profiles give to applications, in their order. Of an
// account that left the directory the store keeps the names and the entry.
func (d *daemon) vaultCopyFields(v *vaultState, key string, out *privacy.CopyData) error {
	names := func(a *dirstate.Account) []privacy.CopyField {
		return []privacy.CopyField{{Attr: "uid", Values: one(a.Name())}, {Attr: "userPrincipalName", Values: one(a.UPN)}, {Attr: "dn", Values: one(a.DN)}}
	}
	ca := d.copyAccountOf(key)
	if ca == nil {
		lost, err := v.lostRecords()
		if err != nil {
			return vaultAPIError(err)
		}
		if r, ok := lost[key]; ok {
			out.Fields = names(&r.Account)
		}
		return nil
	}
	a := ca.acct
	out.Fields = names(&a)
	shown := map[string]bool{"uid": true, "samaccountname": true, "userprincipalname": true, "dn": true, "distinguishedname": true}
	out.Access = accessOf(a.Refusal(v.now(), d.cfg.Directory.RespectLockout))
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
	return nil
}
