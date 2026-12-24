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

// Filters of the list of groups.
const (
	GroupsAll    = "all"
	GroupsMarked = "marked"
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
	DateOfBirth   string              `json:"dateOfBirth,omitempty"`
	Disabled      bool                `json:"disabled"`
	Expires       *time.Time          `json:"expires,omitempty"`
	UIDNumber     int64               `json:"uidNumber"`
	HomeDirectory string              `json:"homeDirectory,omitempty"`
	LoginShell    string              `json:"loginShell,omitempty"`
	SSHPublicKey  []string            `json:"sshPublicKey,omitempty"`
	SSHKeys       []DirSSHKey         `json:"sshKeys,omitempty"`
	Fields        map[string][]string `json:"fields,omitempty"`
	Parent        string              `json:"parent"`
	Deleted       *time.Time          `json:"deleted,omitempty"`
	Groups        []DirRef            `json:"groups"`
	Created       time.Time           `json:"created"`
	Modified      time.Time           `json:"modified"`
	Version       int64               `json:"version"`
	History       []DirChange         `json:"history,omitempty"`
}

// DirUserCard is a user with what its card shows besides the entry.
type DirUserCard struct {
	DirUser
	// Nested are the groups that hold the user only through other groups.
	Nested []DirRef `json:"nested"`
	// GroupInfo names the groups of Groups with their descriptions.
	GroupInfo []DirGroupBrief `json:"group_info"`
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

// DirGroupItem is one group of the list of groups; Users and Groups count
// its direct members not marked for deletion.
type DirGroupItem struct {
	ID          string     `json:"id"`
	DN          string     `json:"dn"`
	CN          string     `json:"cn"`
	Description string     `json:"description,omitempty"`
	GIDNumber   int64      `json:"gidNumber"`
	Parent      string     `json:"parent"`
	Deleted     *time.Time `json:"deleted,omitempty"`
	Modified    time.Time  `json:"modified"`
	Users       int        `json:"users"`
	Groups      int        `json:"groups"`
}

// DirGroupCounts counts the groups by filter.
type DirGroupCounts struct {
	All    int `json:"all"`
	Marked int `json:"marked"`
}

// DirGroups is one page of the groups.
type DirGroups struct {
	Items   []DirGroupItem `json:"items"`
	Counts  DirGroupCounts `json:"counts"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	PerPage int            `json:"per_page"`
}

// DirGroupQuery selects a page of the groups.
type DirGroupQuery struct {
	Q, Name, Show string
	Page, PerPage int
}

// DirGroupBrief names a group.
type DirGroupBrief struct {
	ID          string `json:"id"`
	CN          string `json:"cn"`
	Description string `json:"description,omitempty"`
}

// DirMember is one direct member of a group: Name is the login of a user
// or the name of a group, Title the name of a user or the description of
// a group.
type DirMember struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
}

// DirGroupCard is the page of a group: the groups it is a member of, one
// page of its direct members (users by login, then groups) and their
// numbers; NestedUsers counts the users it holds directly or through
// other groups.
type DirGroupCard struct {
	ID          string              `json:"id"`
	DN          string              `json:"dn"`
	CN          string              `json:"cn"`
	Description string              `json:"description,omitempty"`
	GIDNumber   int64               `json:"gidNumber"`
	Fields      map[string][]string `json:"fields,omitempty"`
	Parent      string              `json:"parent"`
	Deleted     *time.Time          `json:"deleted,omitempty"`
	Created     time.Time           `json:"created"`
	Modified    time.Time           `json:"modified"`
	Version     int64               `json:"version"`
	History     []DirChange         `json:"history,omitempty"`
	MemberOf    []DirGroupBrief     `json:"member_of"`
	Members     []DirMember         `json:"members"`
	Users       int                 `json:"users"`
	Groups      int                 `json:"groups"`
	NestedUsers int                 `json:"nested_users"`
	Page        int                 `json:"page"`
	PerPage     int                 `json:"per_page"`
}

// DirGroupInput creates or changes a group: only the fields set change.
type DirGroupInput struct {
	CN          *string             `json:"cn,omitempty"`
	Description *string             `json:"description,omitempty"`
	GIDNumber   *int64              `json:"gidNumber,omitempty"`
	Fields      map[string][]string `json:"fields,omitempty"`
	Parent      *string             `json:"parent,omitempty"`
	Version     *int64              `json:"version,omitempty"`
}

// DirFieldInput adds or changes a custom field: only the fields set
// change; Name and Kind are set once. Confirm is the number of entries
// with a value a change needs as its confirmation.
type DirFieldInput struct {
	Name      *string    `json:"name,omitempty"`
	Kind      *string    `json:"kind,omitempty"`
	Labels    *DirLabels `json:"labels,omitempty"`
	Type      *string    `json:"type,omitempty"`
	Multi     *bool      `json:"multi,omitempty"`
	Required  *bool      `json:"required,omitempty"`
	Unique    *bool      `json:"unique,omitempty"`
	MaxLength *int       `json:"max_length,omitempty"`
	Personal  *bool      `json:"personal,omitempty"`
	// SelfService is the property «the user changes it» of a field of
	// users.
	SelfService *bool  `json:"self_service,omitempty"`
	Confirm     *int   `json:"confirm,omitempty"`
	Version     *int64 `json:"version,omitempty"`
}

// DirLabels are the names of a custom field in the languages of the
// pages.
type DirLabels struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// DirField is the definition of a custom field.
type DirField struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Labels    DirLabels `json:"labels"`
	Type      string    `json:"type"`
	Multi     bool      `json:"multi"`
	Required  bool      `json:"required"`
	Unique    bool      `json:"unique"`
	MaxLength int       `json:"max_length,omitempty"`
	Personal  bool      `json:"personal"`
	// SelfService: the user changes the value on the user page.
	SelfService bool       `json:"self_service"`
	Deleted     *time.Time `json:"deleted,omitempty"`
	Created     time.Time  `json:"created"`
	Modified    time.Time  `json:"modified"`
	Version     int64      `json:"version"`
	Entries     int        `json:"entries"`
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
	DateOfBirth       *string             `json:"dateOfBirth,omitempty"`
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

// CardChanges are the values of the card of a user before and after their
// changes, the newest first.
type CardChanges struct {
	// Days is the term of the records; 0: none are written.
	Days int `json:"days"`
	// UID is the login of the user.
	UID     string       `json:"uid"`
	Entries []CardChange `json:"entries"`
	// More: older records follow the last.
	More bool `json:"more"`
}

// The fields of CardChange that are no attribute.
const (
	CardGroups          = "groups"
	CardParent          = "parent"
	CardMarked          = "marked_for_deletion"
	CardPassword        = "password"
	CardTOTP            = "totp"
	CardAppPassword     = "app_password"
	CardConsolePassword = "console_password"
)

// BySystem is CardChange.By of a change the service made itself.
const BySystem = "aldap"

// CardChange is one change of a value of a card. Without From or To there
// was or is no value; a secret has neither.
type CardChange struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Field  string    `json:"field"`
	From   []string  `json:"from,omitempty"`
	To     []string  `json:"to,omitempty"`
	Secret bool      `json:"secret,omitempty"`
}

// AdminDirUserChanges returns the records of the log of values of a user,
// at most limit before the record before.
func (c *Client) AdminDirUserChanges(ctx context.Context, who Caller, id, before string, limit int) (CardChanges, error) {
	v := url.Values{"limit": {strconv.Itoa(limit)}}
	if before != "" {
		v.Set("before", before)
	}
	var out CardChanges
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/users/"+seg(id)+"/changes?"+v.Encode(), nil, &out)
}

// AdminDirUser returns the card of a user.
func (c *Client) AdminDirUser(ctx context.Context, who Caller, id string) (DirUserCard, error) {
	var out DirUserCard
	err := c.do(ctx, who, http.MethodGet, adminPrefix+"dir/users/"+seg(id), nil, &out)
	if out.Account != nil {
		out.Account.detailed()
	}
	return out, err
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

// AdminDirGroups returns a page of the groups whose name or description
// holds q.Q, or the group named q.Name exactly.
func (c *Client) AdminDirGroups(ctx context.Context, who Caller, q DirGroupQuery) (DirGroups, error) {
	v := url.Values{}
	if q.Q != "" {
		v.Set("q", q.Q)
	}
	if q.Name != "" {
		v.Set("name", q.Name)
	}
	if q.Show != "" && q.Show != GroupsAll {
		v.Set("show", q.Show)
	}
	if q.Page > 1 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.PerPage > 0 {
		v.Set("per_page", strconv.Itoa(q.PerPage))
	}
	path := adminPrefix + "dir/groups"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out DirGroups
	return out, c.do(ctx, who, http.MethodGet, path, nil, &out)
}

// AdminDirGroup returns the page of a group with one page of its direct
// members.
func (c *Client) AdminDirGroup(ctx context.Context, who Caller, id string, page int) (DirGroupCard, error) {
	path := adminPrefix + "dir/groups/" + seg(id)
	if page > 1 {
		path += "?page=" + strconv.Itoa(page)
	}
	var out DirGroupCard
	return out, c.do(ctx, who, http.MethodGet, path, nil, &out)
}

// AdminDirGroupCreate creates a group. A refused value is an *Error with
// Field set.
func (c *Client) AdminDirGroupCreate(ctx context.Context, who Caller, in DirGroupInput) (DirGroup, error) {
	var out DirGroup
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/groups", in, &out)
}

// AdminDirGroupUpdate changes, renames or moves a group.
func (c *Client) AdminDirGroupUpdate(ctx context.Context, who Caller, id string, in DirGroupInput) (DirGroup, error) {
	var out DirGroup
	return out, c.do(ctx, who, http.MethodPatch, adminPrefix+"dir/groups/"+seg(id), in, &out)
}

// AdminDirGroupMembers adds the member add (the login of a user, the name
// of a group or the DN of either) or removes the member remove (its
// entryUUID); exactly one is set.
func (c *Client) AdminDirGroupMembers(ctx context.Context, who Caller, id, add, remove string) (DirGroup, error) {
	in := struct {
		Add    string `json:"add,omitempty"`
		Remove string `json:"remove,omitempty"`
	}{add, remove}
	var out DirGroup
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/groups/"+seg(id)+"/members", in, &out)
}

// AdminDirGroupDelete marks a group for deletion; see AdminDirOUDelete for
// the code.
func (c *Client) AdminDirGroupDelete(ctx context.Context, who Caller, id string, version *int64, code string) (DirGroup, error) {
	var out DirGroup
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/groups/"+seg(id)+"/delete", dirConfirm{Version: version, Code: code}, &out)
}

// AdminDirGroupRestore brings back a group marked for deletion.
func (c *Client) AdminDirGroupRestore(ctx context.Context, who Caller, id string) (DirGroup, error) {
	var out DirGroup
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/groups/"+seg(id)+"/restore", nil, &out)
}

// AdminDirFields returns the definitions of the custom fields of a kind,
// deleted ones included.
func (c *Client) AdminDirFields(ctx context.Context, who Caller, kind string) ([]DirField, error) {
	var out dirList[DirField]
	return out.Items, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/fields?kind="+url.QueryEscape(kind), nil, &out)
}

// AdminDirField returns the definition of a custom field.
func (c *Client) AdminDirField(ctx context.Context, who Caller, name string) (DirField, error) {
	var out DirField
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/fields/"+seg(name), nil, &out)
}

// AdminDirFieldCreate adds a custom field.
func (c *Client) AdminDirFieldCreate(ctx context.Context, who Caller, in DirFieldInput) (DirField, error) {
	var out DirField
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/fields", in, &out)
}

// AdminDirFieldUpdate changes a custom field. A change the values allow
// only with a confirmation is an *Error with code confirm and Count; the
// same call with Confirm set to that number runs it.
func (c *Client) AdminDirFieldUpdate(ctx context.Context, who Caller, name string, in DirFieldInput) (DirField, error) {
	var out DirField
	return out, c.do(ctx, who, http.MethodPatch, adminPrefix+"dir/fields/"+seg(name), in, &out)
}

// dirFieldConfirm is the body of the deletion of a custom field.
type dirFieldConfirm struct {
	Confirm *int   `json:"confirm,omitempty"`
	Code    string `json:"code,omitempty"`
}

// AdminDirFieldDelete deletes a custom field: confirm is the number of
// entries with a value (the field keeps them, hidden); see
// AdminDirOUDelete for the code.
func (c *Client) AdminDirFieldDelete(ctx context.Context, who Caller, name string, confirm *int, code string) (DirField, error) {
	var out DirField
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/fields/"+seg(name)+"/delete", dirFieldConfirm{Confirm: confirm, Code: code}, &out)
}

// AdminDirFieldRestore brings back a deleted custom field with its values.
func (c *Client) AdminDirFieldRestore(ctx context.Context, who Caller, name string) (DirField, error) {
	var out DirField
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"dir/fields/"+seg(name)+"/restore", nil, &out)
}
