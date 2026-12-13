package core

// This file: the calls of the own directory of server.mode = standalone
// (SPEC §25.8). Outside standalone every one of them answers ErrNotFound.

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Kinds of an entry of the own directory.
const (
	DirKindOU    = "ou"
	DirKindUser  = "user"
	DirKindGroup = "group"
)

// Filters of the entries of a unit.
const (
	ShowAll    = "all"
	ShowUsers  = "users"
	ShowGroups = "groups"
	ShowMarked = "marked"
)

// Mass actions over users.
const (
	BulkDisable = "disable"
	BulkDelete  = "delete"
)

// Types of a custom field.
const (
	FieldString  = "string"
	FieldText    = "text"
	FieldInteger = "integer"
	FieldBoolean = "boolean"
	FieldDate    = "date"
	FieldEmail   = "email"
	FieldPhone   = "phone"
	FieldURL     = "url"
)

// DirInfo are the settings of the own directory the pages need.
type DirInfo struct {
	BaseDN    string   `json:"base_dn"`
	GraceDays int      `json:"grace_days"`
	MassGuard int      `json:"mass_guard"`
	Posix     DirPosix `json:"posix"`
}

// DirPosix is [directory.posix]: the templates a user follows when its
// own values are empty.
type DirPosix struct {
	Enabled      bool   `json:"enabled"`
	PrimaryGroup string `json:"primary_group"`
	Home         string `json:"home"`
	Shell        string `json:"shell"`
}

// DirRef names an entry.
type DirRef struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	DN      string `json:"dn"`
	Deleted bool   `json:"deleted,omitempty"`
}

// DirChange is one record of the history of an entry: the names of the
// fields, never their values.
type DirChange struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Action string    `json:"action"`
	Fields []string  `json:"fields"`
}

// Actions of a DirChange.
const (
	ChangeCreate  = "create"
	ChangeUpdate  = "update"
	ChangeMove    = "move"
	ChangeRename  = "rename"
	ChangeEnable  = "enable"
	ChangeDisable = "disable"
	ChangeDelete  = "delete"
	ChangeRestore = "restore"
)

// DirOU is an organizational unit.
type DirOU struct {
	ID       string    `json:"id"`
	DN       string    `json:"dn"`
	Name     string    `json:"ou"`
	Parent   string    `json:"parent"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"modified"`
	Version  int64     `json:"version"`
	// Entries counts the entries directly in the unit.
	Entries int         `json:"entries"`
	History []DirChange `json:"history,omitempty"`
}

// DirSSHKey describes one SSH key of a user.
type DirSSHKey struct {
	Type        string     `json:"type"`
	Comment     string     `json:"comment,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Added       *time.Time `json:"added,omitempty"`
}

// DirUser is a user of the own directory; never a password.
type DirUser struct {
	ID                string              `json:"id"`
	DN                string              `json:"dn"`
	UID               string              `json:"uid"`
	GivenName         string              `json:"givenName,omitempty"`
	SN                string              `json:"sn"`
	CN                string              `json:"cn"`
	DisplayName       string              `json:"displayName,omitempty"`
	Mail              string              `json:"mail,omitempty"`
	TelephoneNumber   []string            `json:"telephoneNumber,omitempty"`
	Mobile            []string            `json:"mobile,omitempty"`
	Title             string              `json:"title,omitempty"`
	DepartmentNumber  string              `json:"departmentNumber,omitempty"`
	O                 string              `json:"o,omitempty"`
	EmployeeNumber    string              `json:"employeeNumber,omitempty"`
	Description       string              `json:"description,omitempty"`
	PreferredLanguage string              `json:"preferredLanguage,omitempty"`
	Disabled          bool                `json:"disabled"`
	Expires           *time.Time          `json:"expires,omitempty"`
	UIDNumber         int64               `json:"uidNumber"`
	HomeDirectory     string              `json:"homeDirectory,omitempty"`
	LoginShell        string              `json:"loginShell,omitempty"`
	SSHPublicKey      []string            `json:"sshPublicKey,omitempty"`
	SSHKeys           []DirSSHKey         `json:"sshKeys,omitempty"`
	Fields            map[string][]string `json:"fields,omitempty"`
	Parent            string              `json:"parent"`
	Deleted           *time.Time          `json:"deleted,omitempty"`
	Groups            []DirRef            `json:"groups"`
	Created           time.Time           `json:"created"`
	Modified          time.Time           `json:"modified"`
	Version           int64               `json:"version"`
	History           []DirChange         `json:"history,omitempty"`
}

// DirUserCard is a user with what its card shows besides the entry.
type DirUserCard struct {
	DirUser
	// Nested are the groups that hold the user only through other groups.
	Nested []DirRef `json:"nested"`
	// PrimaryGID is the number of directory.posix.primary_group.
	PrimaryGID int64 `json:"primary_gid,omitempty"`
	// Account is the state of the account; nil while the user is marked
	// for deletion.
	Account *UserCard `json:"account,omitempty"`
}

// DirGroup is a group of the own directory.
type DirGroup struct {
	ID          string              `json:"id"`
	DN          string              `json:"dn"`
	CN          string              `json:"cn"`
	Description string              `json:"description,omitempty"`
	GIDNumber   int64               `json:"gidNumber"`
	Fields      map[string][]string `json:"fields,omitempty"`
	Parent      string              `json:"parent"`
	Deleted     *time.Time          `json:"deleted,omitempty"`
	Members     []DirRef            `json:"members"`
	Groups      []DirRef            `json:"groups"`
	Created     time.Time           `json:"created"`
	Modified    time.Time           `json:"modified"`
	Version     int64               `json:"version"`
	History     []DirChange         `json:"history,omitempty"`
}

// DirLabels are the names of a custom field in the languages of the
// pages.
type DirLabels struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// DirField is the definition of a custom field.
type DirField struct {
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Labels    DirLabels  `json:"labels"`
	Type      string     `json:"type"`
	Multi     bool       `json:"multi"`
	Required  bool       `json:"required"`
	Unique    bool       `json:"unique"`
	MaxLength int        `json:"max_length,omitempty"`
	Personal  bool       `json:"personal"`
	Deleted   *time.Time `json:"deleted,omitempty"`
	Created   time.Time  `json:"created"`
	Modified  time.Time  `json:"modified"`
	Version   int64      `json:"version"`
	Entries   int        `json:"entries"`
}

// DirEntry is one user or group of a unit.
type DirEntry struct {
	Kind     string     `json:"kind"`
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Title    string     `json:"title,omitempty"`
	Disabled bool       `json:"disabled,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	Deleted  *time.Time `json:"deleted,omitempty"`
	Modified time.Time  `json:"modified"`
}

// DirCounts counts the entries of a unit by filter.
type DirCounts struct {
	All    int `json:"all"`
	Users  int `json:"users"`
	Groups int `json:"groups"`
	Marked int `json:"marked"`
}

// DirEntries is one page of the entries of a unit.
type DirEntries struct {
	Items   []DirEntry `json:"items"`
	Counts  DirCounts  `json:"counts"`
	Total   int        `json:"total"`
	Page    int        `json:"page"`
	PerPage int        `json:"per_page"`
}

// DirEntryQuery selects a page of the entries of a unit; Parent "" is
// the root.
type DirEntryQuery struct {
	Parent  string
	Show    string
	Page    int
	PerPage int
}

// DirOUInput creates, renames or moves a unit; Parent "" is the root.
type DirOUInput struct {
	Name    *string `json:"ou,omitempty"`
	Parent  *string `json:"parent,omitempty"`
	Version *int64  `json:"version,omitempty"`
}

// DirUserInput creates or changes a user: only the fields set change, an
// empty value clears one. Expires is RFC 3339, "" for never.
type DirUserInput struct {
	UID               *string             `json:"uid,omitempty"`
	GivenName         *string             `json:"givenName,omitempty"`
	SN                *string             `json:"sn,omitempty"`
	CN                *string             `json:"cn,omitempty"`
	DisplayName       *string             `json:"displayName,omitempty"`
	Mail              *string             `json:"mail,omitempty"`
	TelephoneNumber   *[]string           `json:"telephoneNumber,omitempty"`
	Mobile            *[]string           `json:"mobile,omitempty"`
	Title             *string             `json:"title,omitempty"`
	DepartmentNumber  *string             `json:"departmentNumber,omitempty"`
	O                 *string             `json:"o,omitempty"`
	EmployeeNumber    *string             `json:"employeeNumber,omitempty"`
	Description       *string             `json:"description,omitempty"`
	PreferredLanguage *string             `json:"preferredLanguage,omitempty"`
	Disabled          *bool               `json:"disabled,omitempty"`
	Expires           *string             `json:"expires,omitempty"`
	UIDNumber         *int64              `json:"uidNumber,omitempty"`
	HomeDirectory     *string             `json:"homeDirectory,omitempty"`
	LoginShell        *string             `json:"loginShell,omitempty"`
	SSHPublicKey      *[]string           `json:"sshPublicKey,omitempty"`
	Fields            map[string][]string `json:"fields,omitempty"`
	Parent            *string             `json:"parent,omitempty"`
	Version           *int64              `json:"version,omitempty"`
}

// DirBulkUser is one user of a mass action.
type DirBulkUser struct {
	ID     string `json:"id"`
	UID    string `json:"uid"`
	Name   string `json:"name"`
	DN     string `json:"dn"`
	Parent string `json:"parent"`
}

// DirBulkCheck is the list a mass action would change, those already in
// that state and the confirmation of exactly that list.
type DirBulkCheck struct {
	Action    string        `json:"action"`
	Users     []DirBulkUser `json:"users"`
	Unchanged []DirBulkUser `json:"unchanged"`
	Confirm   string        `json:"confirm,omitempty"`
}

// DirBulkResult is what a mass action changed.
type DirBulkResult struct {
	Action    string   `json:"action"`
	Changed   []DirRef `json:"changed"`
	Unchanged []DirRef `json:"unchanged"`
}

// dirList is a list of the own directory.
type dirList[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

// AdminDirInfo returns the settings of the own directory.
func (c *Client) AdminDirInfo(ctx context.Context, who Caller) (DirInfo, error) {
	var out DirInfo
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/info", nil, &out)
}

// AdminDirOUs returns every unit.
func (c *Client) AdminDirOUs(ctx context.Context, who Caller) ([]DirOU, error) {
	var out dirList[DirOU]
	return out.Items, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/ous", nil, &out)
}

// AdminDirOUCreate creates a unit.
func (c *Client) AdminDirOUCreate(ctx context.Context, who Caller, in DirOUInput) (DirOU, error) {
	var out DirOU
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/ous", in, &out)
}

// AdminDirOUUpdate renames or moves a unit.
func (c *Client) AdminDirOUUpdate(ctx context.Context, who Caller, id string, in DirOUInput) (DirOU, error) {
	var out DirOU
	return out, c.do(ctx, who, http.MethodPatch, adminPrefix+"dir/ous/"+seg(id), in, &out)
}

// dirConfirm is the body of a deletion.
type dirConfirm struct {
	Version *int64 `json:"version,omitempty"`
	Code    string `json:"code,omitempty"`
}

// AdminDirOUDelete deletes an empty unit. ErrCodeRequired: the last 2FA
// check is too old and code is empty; ErrCode: the code was refused.
func (c *Client) AdminDirOUDelete(ctx context.Context, who Caller, id string, version *int64, code string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"dir/ous/"+seg(id)+"/delete", dirConfirm{Version: version, Code: code}, nil)
}

// AdminDirEntries returns a page of the users and groups of a unit.
func (c *Client) AdminDirEntries(ctx context.Context, who Caller, q DirEntryQuery) (DirEntries, error) {
	v := url.Values{}
	if q.Parent != "" {
		v.Set("parent", q.Parent)
	}
	if q.Show != "" && q.Show != ShowAll {
		v.Set("show", q.Show)
	}
	if q.Page > 1 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.PerPage > 0 {
		v.Set("per_page", strconv.Itoa(q.PerPage))
	}
	path := adminPrefix + "dir/entries"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out DirEntries
	return out, c.do(ctx, who, http.MethodGet, path, nil, &out)
}

// AdminDirUser returns the card of a user.
func (c *Client) AdminDirUser(ctx context.Context, who Caller, id string) (DirUserCard, error) {
	var out DirUserCard
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/users/"+seg(id), nil, &out)
}

// AdminDirUserCreate creates a user. A refused value is an *Error with
// Field set.
func (c *Client) AdminDirUserCreate(ctx context.Context, who Caller, in DirUserInput) (DirUser, error) {
	var out DirUser
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/users", in, &out)
}

// AdminDirUserUpdate changes a user.
func (c *Client) AdminDirUserUpdate(ctx context.Context, who Caller, id string, in DirUserInput) (DirUser, error) {
	var out DirUser
	return out, c.do(ctx, who, http.MethodPatch, adminPrefix+"dir/users/"+seg(id), in, &out)
}

// AdminDirUserDelete marks a user for deletion; see AdminDirOUDelete for
// the code.
func (c *Client) AdminDirUserDelete(ctx context.Context, who Caller, id string, version *int64, code string) (DirUser, error) {
	var out DirUser
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/users/"+seg(id)+"/delete", dirConfirm{Version: version, Code: code}, &out)
}

// AdminDirUserRestore brings back a user marked for deletion.
func (c *Client) AdminDirUserRestore(ctx context.Context, who Caller, id string) (DirUser, error) {
	var out DirUser
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/users/"+seg(id)+"/restore", nil, &out)
}

// AdminDirUserGroups adds a user to the group join or takes it out of the
// group leave; exactly one is set.
func (c *Client) AdminDirUserGroups(ctx context.Context, who Caller, id, join, leave string) (DirUser, error) {
	in := struct {
		Join  string `json:"join,omitempty"`
		Leave string `json:"leave,omitempty"`
	}{join, leave}
	var out DirUser
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/users/"+seg(id)+"/groups", in, &out)
}

// dirBulk is the body of a mass action.
type dirBulk struct {
	Action  string   `json:"action"`
	IDs     []string `json:"ids"`
	Confirm string   `json:"confirm,omitempty"`
	Code    string   `json:"code,omitempty"`
}

// AdminDirBulkCheck returns the list a mass action would change and its
// confirmation; nothing changes.
func (c *Client) AdminDirBulkCheck(ctx context.Context, who Caller, action string, ids []string) (DirBulkCheck, error) {
	var out DirBulkCheck
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/bulk/check", dirBulk{Action: action, IDs: ids}, &out)
}

// AdminDirBulk runs a mass action over the list its check confirmed. When
// the list changed in between, the error is an *Error with code confirm
// and Check holding the list again.
func (c *Client) AdminDirBulk(ctx context.Context, who Caller, action string, ids []string, confirm, code string) (DirBulkResult, error) {
	var out DirBulkResult
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/bulk", dirBulk{Action: action, IDs: ids, Confirm: confirm, Code: code}, &out)
}

// AdminDirGroups returns the groups whose name or description holds q, or
// the group named name exactly.
func (c *Client) AdminDirGroups(ctx context.Context, who Caller, q, name string) ([]DirGroup, error) {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if name != "" {
		v.Set("name", name)
	}
	path := adminPrefix + "dir/groups"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out dirList[DirGroup]
	return out.Items, c.do(ctx, who, http.MethodGet, path, nil, &out)
}

// AdminDirFields returns the definitions of the custom fields of a kind,
// deleted ones included.
func (c *Client) AdminDirFields(ctx context.Context, who Caller, kind string) ([]DirField, error) {
	var out dirList[DirField]
	return out.Items, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/fields?kind="+url.QueryEscape(kind), nil, &out)
}
