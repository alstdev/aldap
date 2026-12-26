// Package directory is the own directory of server.mode = standalone
// (SPEC §25): organizational units, users and groups with nested members,
// kept in directory.db of the store. Every entry has an immutable
// entryUUID, its key in the store; the DN is built from the tree and
// changes when an entry is renamed or moved. Every change is written with
// its history record in one transaction and reported as dir_changed with
// the names of the fields, never their values.
//
// The whole directory is held in memory once the store is unlocked; the
// file is read only by Load. Names, mail addresses and other values never
// appear in clear in the file: record keys are entryUUIDs, and the values
// are sealed by internal/store.
package directory

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"aldap/internal/ldapfilter"
)

// Kinds of entries.
const (
	KindOU    = "ou"
	KindUser  = "user"
	KindGroup = "group"
	// KindField is the kind of the events of custom field definitions.
	KindField = "field"
)

// Actions of dir_changed and of the history (SPEC §29.1).
const (
	ActionCreate  = "create"
	ActionUpdate  = "update"
	ActionMove    = "move"
	ActionRename  = "rename"
	ActionEnable  = "enable"
	ActionDisable = "disable"
	ActionDelete  = "delete"
	ActionRestore = "restore"
)

// entry is one stored entry. Parent is the entryUUID of its organizational
// unit, "" for the root (directory.local.base_dn).
type entry struct {
	ID       string     `json:"id"`
	Kind     string     `json:"kind"`
	Name     string     `json:"name"`
	Parent   string     `json:"parent,omitempty"`
	Created  time.Time  `json:"created"`
	Modified time.Time  `json:"modified"`
	Version  int64      `json:"version"`
	User     *userData  `json:"user,omitempty"`
	Group    *groupData `json:"group,omitempty"`
	// Fields are the values of the custom fields by the name of their
	// definition (SPEC §25.5).
	Fields map[string][]string `json:"fields,omitempty"`
	// Deleted is when a user or group was marked for deletion (SPEC
	// §25.9): it is kept whole but no application sees it.
	Deleted *time.Time `json:"deleted,omitempty"`
	// Source is the stable identifier of the entry in the directory it
	// was imported from (objectGUID or entryUUID there, SPEC §26.2).
	Source string `json:"source,omitempty"`
}

// userData are the attributes of a user (SPEC §25.3); the login is
// entry.Name.
type userData struct {
	GivenName         string   `json:"givenName,omitempty"`
	SN                string   `json:"sn"`
	CN                string   `json:"cn"`
	DisplayName       string   `json:"displayName,omitempty"`
	Mail              string   `json:"mail,omitempty"`
	TelephoneNumber   []string `json:"telephoneNumber,omitempty"`
	Mobile            []string `json:"mobile,omitempty"`
	Title             string   `json:"title,omitempty"`
	DepartmentNumber  string   `json:"departmentNumber,omitempty"`
	O                 string   `json:"o,omitempty"`
	EmployeeNumber    string   `json:"employeeNumber,omitempty"`
	Description       string   `json:"description,omitempty"`
	PreferredLanguage string   `json:"preferredLanguage,omitempty"`
	// DateOfBirth is YYYY-MM-DD; the profiles show it as YYYYMMDD.
	DateOfBirth string     `json:"dateOfBirth,omitempty"`
	Disabled    bool       `json:"disabled,omitempty"`
	Expires     *time.Time `json:"expires,omitempty"`
	// UIDNumber is given once and never again to another user; empty
	// HomeDirectory and LoginShell follow the templates of
	// [directory.posix] (SPEC §25.6).
	UIDNumber     int64    `json:"uidNumber,omitempty"`
	HomeDirectory string   `json:"homeDirectory,omitempty"`
	LoginShell    string   `json:"loginShell,omitempty"`
	SSHPublicKey  []string `json:"sshPublicKey,omitempty"`
	// SSHKeyAdded is when each key was added, by its SHA256 fingerprint;
	// a key added before it was kept has no date.
	SSHKeyAdded map[string]time.Time `json:"sshKeyAdded,omitempty"`
}

// groupData are the attributes of a group (SPEC §25.4); the name is
// entry.Name. Members are entryUUIDs of users and groups.
type groupData struct {
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members,omitempty"`
	GIDNumber   int64    `json:"gidNumber,omitempty"`
}

func (e *entry) clone() *entry {
	c := *e
	if e.User != nil {
		u := *e.User
		u.TelephoneNumber = slices.Clone(e.User.TelephoneNumber)
		u.Mobile = slices.Clone(e.User.Mobile)
		if e.User.Expires != nil {
			t := *e.User.Expires
			u.Expires = &t
		}
		u.SSHPublicKey = slices.Clone(e.User.SSHPublicKey)
		u.SSHKeyAdded = maps.Clone(e.User.SSHKeyAdded)
		c.User = &u
	}
	if e.Group != nil {
		g := *e.Group
		g.Members = slices.Clone(e.Group.Members)
		c.Group = &g
	}
	if e.Fields != nil {
		c.Fields = make(map[string][]string, len(e.Fields))
		for k, v := range e.Fields {
			c.Fields[k] = slices.Clone(v)
		}
	}
	if e.Deleted != nil {
		t := *e.Deleted
		c.Deleted = &t
	}
	return &c
}

// marked reports whether e is marked for deletion.
func (e *entry) marked() bool { return e.Deleted != nil }

// rdnAttr is the attribute of the RDN of an entry of kind.
func rdnAttr(kind string) string {
	switch kind {
	case KindUser:
		return "uid"
	case KindGroup:
		return "cn"
	}
	return "ou"
}

// fold is the form names are compared in: the one LDAP compares the values
// of a DN in, so two names are one here exactly when they are one to an
// application and to the role groups of [web.admin] (SPEC §25.2).
func fold(s string) string { return ldapfilter.CanonValue(s) }

// plain reports whether v is written in the letters LDAP reads: only its
// case differs from the form it is compared in. A full-width letter or a
// long s is another way to write a name somebody has.
func plain(v string) bool { return fold(v) == strings.ToLower(v) }

// Ref names an entry in another entry: a member of a group, a group of a
// user.
type Ref struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	DN   string `json:"dn"`
	// Deleted marks an entry marked for deletion.
	Deleted bool `json:"deleted,omitempty"`
}

// Change is one record of the history of an entry (SPEC §25.8): who,
// when, what and which fields; never a value.
type Change struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Action string    `json:"action"`
	Fields []string  `json:"fields"`
}

// OU is an organizational unit as the API shows it.
type OU struct {
	ID       string    `json:"id"`
	DN       string    `json:"dn"`
	Name     string    `json:"ou"`
	Parent   string    `json:"parent"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"modified"`
	Version  int64     `json:"version"`
	// Entries counts the entries directly under the unit.
	Entries int      `json:"entries"`
	History []Change `json:"history,omitempty"`
}

// User is a user as the API shows it. It carries no password, hash or
// secret: those are not part of the directory.
type User struct {
	ID                string   `json:"id"`
	DN                string   `json:"dn"`
	UID               string   `json:"uid"`
	GivenName         string   `json:"givenName,omitempty"`
	SN                string   `json:"sn"`
	CN                string   `json:"cn"`
	DisplayName       string   `json:"displayName,omitempty"`
	Mail              string   `json:"mail,omitempty"`
	TelephoneNumber   []string `json:"telephoneNumber,omitempty"`
	Mobile            []string `json:"mobile,omitempty"`
	Title             string   `json:"title,omitempty"`
	DepartmentNumber  string   `json:"departmentNumber,omitempty"`
	O                 string   `json:"o,omitempty"`
	EmployeeNumber    string   `json:"employeeNumber,omitempty"`
	Description       string   `json:"description,omitempty"`
	PreferredLanguage string   `json:"preferredLanguage,omitempty"`
	// DateOfBirth is YYYY-MM-DD, empty without one.
	DateOfBirth string     `json:"dateOfBirth,omitempty"`
	Disabled    bool       `json:"disabled"`
	Expires     *time.Time `json:"expires,omitempty"`
	// UIDNumber is the number of the user; HomeDirectory and LoginShell
	// are set for this user only, empty when they follow the templates
	// of [directory.posix].
	UIDNumber     int64    `json:"uidNumber"`
	HomeDirectory string   `json:"homeDirectory,omitempty"`
	LoginShell    string   `json:"loginShell,omitempty"`
	SSHPublicKey  []string `json:"sshPublicKey,omitempty"`
	// SSHKeys describe the keys of SSHPublicKey in the same order.
	SSHKeys []SSHKey `json:"sshKeys,omitempty"`
	// Fields are the values of the custom fields that are not deleted.
	Fields map[string][]string `json:"fields,omitempty"`
	Parent string              `json:"parent"`
	// Deleted is when the user was marked for deletion.
	Deleted *time.Time `json:"deleted,omitempty"`
	// Groups are the groups that name the user as a member directly.
	Groups   []Ref     `json:"groups"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"modified"`
	Version  int64     `json:"version"`
	History  []Change  `json:"history,omitempty"`
}

// SSHKey describes one SSH key of a user: its type as the key line names
// it (ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa, the security-key types
// with their OpenSSH suffix, ...), its comment, its SHA256 fingerprint and
// when it was added (absent when not known).
type SSHKey struct {
	Type        string     `json:"type"`
	Comment     string     `json:"comment,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Added       *time.Time `json:"added,omitempty"`
}

// Group is a group as the API shows it.
type Group struct {
	ID          string `json:"id"`
	DN          string `json:"dn"`
	CN          string `json:"cn"`
	Description string `json:"description,omitempty"`
	GIDNumber   int64  `json:"gidNumber"`
	// Fields are the values of the custom fields that are not deleted.
	Fields map[string][]string `json:"fields,omitempty"`
	Parent string              `json:"parent"`
	// Deleted is when the group was marked for deletion.
	Deleted *time.Time `json:"deleted,omitempty"`
	// Members are the direct members, users and groups.
	Members []Ref `json:"members"`
	// Groups are the groups that name the group as a member directly.
	Groups   []Ref     `json:"groups"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"modified"`
	Version  int64     `json:"version"`
	History  []Change  `json:"history,omitempty"`
}

// OUInput creates or changes an organizational unit. On create Name and
// Parent are required ("" is the root); on change only the fields set
// change. Version, when set, must be the version of the entry now.
type OUInput struct {
	Name    *string `json:"ou,omitempty"`
	Parent  *string `json:"parent,omitempty"`
	Version *int64  `json:"version,omitempty"`
	// source binds the entry to an entry of another directory; only an
	// import sets it (Tx).
	source string
}

// Empty reports whether the input names no field of the unit.
func (in OUInput) Empty() bool {
	in.Version = nil
	return in == OUInput{}
}

// UserInput creates or changes a user. On create UID, SN and Parent are
// required; CN defaults to the given name and the surname. On change only
// the fields set change; an empty string or list clears an optional
// field. Expires is RFC 3339, "" for never. UIDNumber sets the number by
// hand; without it a new user gets the next free one. Fields sets the
// custom fields it names; an empty list clears one.
type UserInput struct {
	UID               *string   `json:"uid,omitempty"`
	GivenName         *string   `json:"givenName,omitempty"`
	SN                *string   `json:"sn,omitempty"`
	CN                *string   `json:"cn,omitempty"`
	DisplayName       *string   `json:"displayName,omitempty"`
	Mail              *string   `json:"mail,omitempty"`
	TelephoneNumber   *[]string `json:"telephoneNumber,omitempty"`
	Mobile            *[]string `json:"mobile,omitempty"`
	Title             *string   `json:"title,omitempty"`
	DepartmentNumber  *string   `json:"departmentNumber,omitempty"`
	O                 *string   `json:"o,omitempty"`
	EmployeeNumber    *string   `json:"employeeNumber,omitempty"`
	Description       *string   `json:"description,omitempty"`
	PreferredLanguage *string   `json:"preferredLanguage,omitempty"`
	// DateOfBirth takes YYYY-MM-DD or YYYYMMDD; empty clears it.
	DateOfBirth   *string             `json:"dateOfBirth,omitempty"`
	Disabled      *bool               `json:"disabled,omitempty"`
	Expires       *string             `json:"expires,omitempty"`
	UIDNumber     *int64              `json:"uidNumber,omitempty"`
	HomeDirectory *string             `json:"homeDirectory,omitempty"`
	LoginShell    *string             `json:"loginShell,omitempty"`
	SSHPublicKey  *[]string           `json:"sshPublicKey,omitempty"`
	Fields        map[string][]string `json:"fields,omitempty"`
	Parent        *string             `json:"parent,omitempty"`
	Version       *int64              `json:"version,omitempty"`
	source        string
}

// Empty reports whether the input names no field of the user.
func (in UserInput) Empty() bool {
	in.Version = nil
	if len(in.Fields) == 0 {
		in.Fields = nil
	}
	return reflect.ValueOf(in).IsZero()
}

// GroupInput creates or changes a group. On create CN and Parent are
// required. Members replaces the members; AddMembers and RemoveMembers
// change them (entryUUIDs of users and groups). GIDNumber and Fields are
// as in UserInput.
type GroupInput struct {
	CN            *string             `json:"cn,omitempty"`
	Description   *string             `json:"description,omitempty"`
	GIDNumber     *int64              `json:"gidNumber,omitempty"`
	Fields        map[string][]string `json:"fields,omitempty"`
	Parent        *string             `json:"parent,omitempty"`
	Members       *[]string           `json:"members,omitempty"`
	AddMembers    []string            `json:"add_members,omitempty"`
	RemoveMembers []string            `json:"remove_members,omitempty"`
	Version       *int64              `json:"version,omitempty"`
	source        string
}

// Empty reports whether the input names no field of the group.
func (in GroupInput) Empty() bool {
	in.Version = nil
	if len(in.Fields) == 0 {
		in.Fields = nil
	}
	if len(in.AddMembers)+len(in.RemoveMembers) == 0 {
		in.AddMembers, in.RemoveMembers = nil, nil
	}
	return reflect.ValueOf(in).IsZero()
}
