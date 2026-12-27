package directory

import (
	"slices"
	"strings"
	"time"

	"aldap/internal/events"
)

// defaultCN is the common name made of the given name and the surname
// (SPEC §25.3).
func defaultCN(u *userData) string {
	return strings.TrimSpace(u.GivenName + " " + u.SN)
}

// applyUser sets the fields of in on u and returns the names of the fields
// whose value changed.
func applyUser(u *userData, in UserInput, now time.Time) ([]string, error) {
	var changed []string
	str := func(name string, p *string, dst *string) {
		if p == nil {
			return
		}
		if v := strings.TrimSpace(*p); v != *dst {
			*dst = v
			changed = append(changed, name)
		}
	}
	list := func(name string, p *[]string, dst *[]string) {
		if p == nil {
			return
		}
		if v := trimList(p); !slices.Equal(v, *dst) {
			*dst = v
			changed = append(changed, name)
		}
	}
	oldDefault := u.CN == defaultCN(u)
	str("givenName", in.GivenName, &u.GivenName)
	str("sn", in.SN, &u.SN)
	namesChanged := len(changed) > 0
	str("cn", in.CN, &u.CN)
	// cn follows the names unless it was set by hand.
	if (in.CN != nil && u.CN == "") || (in.CN == nil && namesChanged && oldDefault) {
		if v := defaultCN(u); v != u.CN {
			u.CN = v
			if !slices.Contains(changed, "cn") {
				changed = append(changed, "cn")
			}
		}
	}
	str("displayName", in.DisplayName, &u.DisplayName)
	str("mail", in.Mail, &u.Mail)
	list("telephoneNumber", in.TelephoneNumber, &u.TelephoneNumber)
	list("mobile", in.Mobile, &u.Mobile)
	str("title", in.Title, &u.Title)
	str("departmentNumber", in.DepartmentNumber, &u.DepartmentNumber)
	str("o", in.O, &u.O)
	str("employeeNumber", in.EmployeeNumber, &u.EmployeeNumber)
	str("description", in.Description, &u.Description)
	str("preferredLanguage", in.PreferredLanguage, &u.PreferredLanguage)
	dates, err := applyDates(u, in, now)
	if err != nil {
		return nil, err
	}
	changed = append(changed, dates...)
	str("homeDirectory", in.HomeDirectory, &u.HomeDirectory)
	str("loginShell", in.LoginShell, &u.LoginShell)
	if in.SSHPublicKey != nil {
		keys, err := normalizeSSHKeys(trimList(in.SSHPublicKey))
		if err != nil {
			return nil, err
		}
		if !slices.Equal(keys, u.SSHPublicKey) {
			u.SSHPublicKey = keys
			if len(keys) == 0 {
				u.SSHPublicKey = nil
			}
			changed = append(changed, "sshPublicKey")
		}
	}
	return changed, nil
}

// applyDates sets the date of birth and the end of access of in on u and
// returns the names of those that changed.
func applyDates(u *userData, in UserInput, now time.Time) ([]string, error) {
	var changed []string
	if in.DateOfBirth != nil {
		v, err := parseBirth(strings.TrimSpace(*in.DateOfBirth), now)
		if err != nil {
			return nil, err
		}
		if v != u.DateOfBirth {
			u.DateOfBirth = v
			changed = append(changed, "dateOfBirth")
		}
	}
	if in.Expires != nil {
		t, err := parseExpires(strings.TrimSpace(*in.Expires))
		if err != nil {
			return nil, err
		}
		if !sameTime(t, u.Expires) {
			u.Expires = t
			changed = append(changed, "expires")
		}
	}
	return changed, nil
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// checkUnique refuses a login or a mail address another user has. The
// caller holds mu.
func (d *Directory) checkUnique(id, uid, mail string) error {
	if other, ok := d.uids[fold(uid)]; ok && other != id {
		return &FieldError{Field: "uid", Msg: "another user has this login", Err: ErrExists}
	}
	if d.o.UniqueMail && mail != "" {
		e := d.entries[id]
		kept := e != nil && e.User.Mail == mail
		for _, other := range d.mails[fold(mail)] {
			if kept && strings.ToLower(d.entries[other].User.Mail) != strings.ToLower(mail) { //nolint:staticcheck // EqualFold takes the letters for one
				continue // of a directory written before they were one address
			}
			if other != id {
				return &FieldError{Field: "mail", Msg: "another user has this address", Err: ErrExists}
			}
		}
	}
	return nil
}

// CreateUser creates a user (SPEC §25.3). A new user has no password.
func (d *Directory) CreateUser(in UserInput, by string) (User, error) {
	d.mu.Lock()
	u, evs, err := d.createUser(in, by)
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

func (d *Directory) createUser(in UserInput, by string) (User, []events.Event, error) {
	if !d.loaded {
		return User{}, nil, ErrUnavailable
	}
	uid := trim(in.UID)
	if uid == "" {
		return User{}, nil, invalid("uid", "is required")
	}
	parent, err := requireParent(in.Parent)
	if err != nil {
		return User{}, nil, err
	}
	u := &userData{}
	if _, err := applyUser(u, in, d.o.Now()); err != nil {
		return User{}, nil, err
	}
	stampKeys(u, nil, d.o.Now())
	if u.CN == "" {
		u.CN = defaultCN(u)
	}
	if in.Disabled != nil {
		u.Disabled = *in.Disabled
	}
	if err := checkUser(uid, u); err != nil {
		return User{}, nil, err
	}
	if err := checkPlain("mail", u.Mail); err != nil {
		return User{}, nil, err
	}
	if err := d.checkParent(parent); err != nil {
		return User{}, nil, err
	}
	if err := d.checkUnique("", uid, u.Mail); err != nil {
		return User{}, nil, err
	}
	id, err := d.newID()
	if err != nil {
		return User{}, nil, err
	}
	now := d.o.Now().UTC()
	e := &entry{ID: id, Kind: KindUser, Name: uid, Parent: parent, Created: now, Modified: now, Version: 1, User: u, Source: in.source}
	_, nums, err := d.extras(e, in.Fields, in.UIDNumber)
	if err != nil {
		return User{}, nil, err
	}
	c := change{nums: nums}
	c.create(e, by)
	evs, err := d.commit(c)
	if err != nil {
		return User{}, nil, err
	}
	return d.userView(d.entries[id]), evs, nil
}

// UpdateUser changes, renames, moves, enables or disables a user. The
// entryUUID stays; a new login or unit changes the DN (SPEC §25.2). A
// change that sets every field to its value is no change.
func (d *Directory) UpdateUser(id string, in UserInput, by string) (User, error) {
	return d.UpdateUserAfter(id, in, by, nil)
}

// UpdateUserAfter is UpdateUser that runs confirm once the change passed
// every check and before it is stored; an error of confirm stores
// nothing and is returned. The user page confirms its changes with a 2FA
// code this way: a refused value does not use the code up.
func (d *Directory) UpdateUserAfter(id string, in UserInput, by string, confirm func() error) (User, error) {
	d.mu.Lock()
	u, evs, err := d.updateUser(id, in, by, confirm)
	d.mu.Unlock()
	d.emit(evs)
	return u, err
}

func (d *Directory) updateUser(id string, in UserInput, by string, confirm func() error) (User, []events.Event, error) {
	e, err := d.live(id, KindUser)
	if err != nil {
		return User{}, nil, err
	}
	if err := checkVersion(e, in.Version); err != nil {
		return User{}, nil, err
	}
	n := e.clone()
	if in.UID != nil {
		n.Name = strings.TrimSpace(*in.UID)
	}
	if in.Parent != nil {
		n.Parent = strings.TrimSpace(*in.Parent)
		if err := d.checkParent(n.Parent); err != nil {
			return User{}, nil, err
		}
	}
	updated, err := applyUser(n.User, in, d.o.Now())
	if err != nil {
		return User{}, nil, err
	}
	stampKeys(n.User, e.User.SSHPublicKey, d.o.Now())
	if in.Disabled != nil {
		n.User.Disabled = *in.Disabled
	}
	if err := checkUser(n.Name, n.User); err != nil {
		return User{}, nil, err
	}
	if err := d.checkNewNames(e, n); err != nil {
		return User{}, nil, err
	}
	extra, nums, err := d.extras(n, in.Fields, in.UIDNumber)
	if err != nil {
		return User{}, nil, err
	}
	updated = append(updated, extra...)
	c := change{put: []*entry{n}, nums: nums}
	c.placeChanges(e, n, by)
	if n.User.Disabled != e.User.Disabled {
		action := ActionEnable
		if n.User.Disabled {
			action = ActionDisable
		}
		c.record(n, action, []string{"disabled"}, by)
	}
	if len(updated) > 0 {
		c.record(n, ActionUpdate, updated, by)
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return User{}, nil, err
		}
	}
	if len(c.hist) == 0 {
		if bindSource(n, in.source) {
			return bindOnly(d, n, d.userView)
		}
		return d.userView(e), nil, nil
	}
	bindSource(n, in.source)
	d.touch(n)
	evs, err := d.commit(c)
	if err != nil {
		return User{}, nil, err
	}
	return d.userView(d.entries[id]), evs, nil
}

// checkNewNames refuses a mail address of the changed user n that LDAP would
// read as another one, unless the entry e had it before, and a name another
// entry has. The caller holds mu.
func (d *Directory) checkNewNames(e, n *entry) error {
	if n.User.Mail != e.User.Mail {
		if err := checkPlain("mail", n.User.Mail); err != nil {
			return err
		}
	}
	return d.checkUnique(e.ID, n.Name, n.User.Mail)
}

// User returns one user with the history.
func (d *Directory) User(id string) (User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, err := d.get(id, KindUser)
	if err != nil {
		return User{}, err
	}
	v := d.userView(e)
	if v.History, err = d.history(id); err != nil {
		return User{}, err
	}
	return v, nil
}

// ShownName is the name of a user for people: the display name, else the
// common name; "" for an unknown one.
func (d *Directory) ShownName(id string) string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, err := d.get(id, KindUser)
	if err != nil {
		return ""
	}
	if e.User.DisplayName != "" {
		return e.User.DisplayName
	}
	return e.User.CN
}

// userView is the API form of e. The caller holds mu.
func (d *Directory) userView(e *entry) User {
	u := e.User
	v := User{
		ID: e.ID, DN: d.dnOf(e), UID: e.Name, GivenName: u.GivenName, SN: u.SN, CN: u.CN, DisplayName: u.DisplayName,
		Mail: u.Mail, TelephoneNumber: slices.Clone(u.TelephoneNumber), Mobile: slices.Clone(u.Mobile), Title: u.Title,
		DepartmentNumber: u.DepartmentNumber, O: u.O, EmployeeNumber: u.EmployeeNumber, Description: u.Description,
		PreferredLanguage: u.PreferredLanguage, DateOfBirth: u.DateOfBirth, Disabled: u.Disabled, Parent: e.Parent,
		UIDNumber: u.UIDNumber, HomeDirectory: u.HomeDirectory, LoginShell: u.LoginShell,
		SSHPublicKey: slices.Clone(u.SSHPublicKey), SSHKeys: sshKeys(u), Fields: d.fieldValues(e),
		Groups: d.refs(d.memberOf[e.ID]), Created: e.Created, Modified: e.Modified, Version: e.Version,
	}
	if u.Expires != nil {
		t := *u.Expires
		v.Expires = &t
	}
	if e.marked() {
		t := *e.Deleted
		v.Deleted = &t
	}
	return v
}

// refs names entries by id, kind and DN, sorted by DN. The caller holds
// mu.
func (d *Directory) refs(ids []string) []Ref {
	out := make([]Ref, 0, len(ids))
	for _, id := range ids {
		if e := d.entries[id]; e != nil {
			out = append(out, Ref{ID: id, Kind: e.Kind, DN: d.dnOf(e), Deleted: e.marked()})
		}
	}
	slices.SortFunc(out, func(a, b Ref) int { return compareDN(a.DN, b.DN) })
	return out
}
