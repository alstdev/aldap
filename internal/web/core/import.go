package core

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Formats of an import.
const (
	ImportLDIF   = "ldif"
	ImportCSV    = "csv"
	ImportServer = "ldap"
)

// Kinds of the entries of a report of an import.
const (
	ImportUnit  = "ou"
	ImportUser  = "user"
	ImportGroup = "group"
)

// ImportSource is the directory server of [migration].
type ImportSource struct {
	// Hidden: the values of the server are shown with the permission of
	// the server only (SPEC §42.1); KeepTree and the days are given.
	Hidden      bool   `json:"hidden,omitempty"`
	URL         string `json:"url"`
	Kind        string `json:"kind"`
	BaseDN      string `json:"base_dn"`
	UserFilter  string `json:"user_filter"`
	GroupFilter string `json:"group_filter"`
	KeepTree    bool   `json:"keep_tree"`
	TargetOU    string `json:"target_ou,omitempty"`
	// CaptureUntil ends the keeping of passwords at sign-in; nil when
	// they are not kept.
	CaptureUntil *time.Time `json:"capture_until,omitempty"`
	// CaptureStored reports a day set in the panel.
	CaptureStored bool `json:"capture_stored"`
}

// MovedPasswords counts the users moved from another directory by their
// passwords here.
type MovedPasswords struct {
	Moved      int `json:"moved"`
	Own        int `json:"own"`
	Without    int `json:"without"`
	MustChange int `json:"must_change"`
}

// ImportInfo is what the Import page shows before a check.
type ImportInfo struct {
	Source    *ImportSource   `json:"source,omitempty"`
	MaxBytes  int64           `json:"max_bytes"`
	Passwords *MovedPasswords `json:"passwords,omitempty"`
}

// ImportCounts are the numbers of entries of one kind.
type ImportCounts struct {
	Create    int `json:"create"`
	Update    int `json:"update"`
	Unchanged int `json:"unchanged"`
	Skip      int `json:"skip"`
}

// ImportItem is one entry of a report.
type ImportItem struct {
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	DN      string   `json:"dn,omitempty"`
	Line    int      `json:"line,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Field   string   `json:"field,omitempty"`
	Value   string   `json:"value,omitempty"`
	Message string   `json:"message,omitempty"`
	Fields  []string `json:"fields,omitempty"`
	// Added names the members a group gets, AddedMore how many more;
	// State is the state a user has after the import.
	Added     []string `json:"added,omitempty"`
	AddedMore int      `json:"added_more,omitempty"`
	State     string   `json:"state,omitempty"`
}

// ImportNotMoved is an attribute of the file that is not moved.
type ImportNotMoved struct {
	Kind    string `json:"kind"`
	Attr    string `json:"attr"`
	Entries int    `json:"entries"`
	Reason  string `json:"reason"`
}

// ImportUnsafe lists the accounts whose password is not moved.
type ImportUnsafe struct {
	Scheme   string   `json:"scheme"`
	Reason   string   `json:"reason"`
	Accounts []string `json:"accounts"`
}

// ImportPasswords counts the passwords of the file.
type ImportPasswords struct {
	Moved   int            `json:"moved"`
	Kept    int            `json:"kept"`
	Without int            `json:"without"`
	Unsafe  []ImportUnsafe `json:"unsafe"`
	Stored  int            `json:"stored,omitempty"`
	Failed  int            `json:"failed,omitempty"`
}

// ImportState counts what the source says of the access of its users: the
// users read, those with an attribute that says whether they are disabled,
// those that are, and those whose access has an end.
type ImportState struct {
	Users    int `json:"users"`
	Known    int `json:"known"`
	Disabled int `json:"disabled"`
	Ends     int `json:"ends"`
}

// ImportReport is what an import does, or would do.
type ImportReport struct {
	Format    string           `json:"format"`
	Units     ImportCounts     `json:"units"`
	Users     ImportCounts     `json:"users"`
	Groups    ImportCounts     `json:"groups"`
	Ignored   int              `json:"ignored"`
	Skipped   []ImportItem     `json:"skipped"`
	NotMoved  []ImportNotMoved `json:"not_moved"`
	Passwords ImportPasswords  `json:"passwords"`
	// State is nil for a table.
	State   *ImportState `json:"state,omitempty"`
	Updated []ImportItem `json:"updated"`
	Created []ImportItem `json:"created"`
	Notes   []ImportItem `json:"notes"`
	// Matched are the accounts that are already here with the login of a
	// user of the file; Roles the users who get or lose a role of the
	// console.
	Matched []ImportItem `json:"matched"`
	Roles   []ImportItem `json:"roles"`
}

// ImportOmitted counts the items each list of a report leaves out.
type ImportOmitted struct {
	Skipped  int `json:"skipped"`
	Updated  int `json:"updated"`
	Created  int `json:"created"`
	Notes    int `json:"notes"`
	NotMoved int `json:"not_moved"`
	Accounts int `json:"accounts"`
	Matched  int `json:"matched"`
	Roles    int `json:"roles"`
}

// ImportCheck is a check of an import, or the import it ran.
type ImportCheck struct {
	// ID names the check to import; empty when nothing would change.
	ID      string        `json:"id,omitempty"`
	Name    string        `json:"name,omitempty"`
	Format  string        `json:"format"`
	Unit    string        `json:"unit,omitempty"`
	Update  bool          `json:"update"`
	Checked time.Time     `json:"checked"`
	Confirm string        `json:"confirm,omitempty"`
	Expires *time.Time    `json:"expires,omitempty"`
	Applied bool          `json:"applied"`
	Report  *ImportReport `json:"report"`
	Omitted ImportOmitted `json:"omitted"`
}

// ImportInput is a check to make: a file, or the server when Format is
// ImportServer.
type ImportInput struct {
	Format string
	// Unit is the entryUUID of the unit every entry goes into; empty
	// keeps the tree of the file.
	Unit   string
	Update bool
	// Name is the name of the file as the browser gave it.
	Name string
	Data []byte
}

type importRun struct {
	ID      string `json:"id"`
	Confirm string `json:"confirm"`
	Code    string `json:"code,omitempty"`
}

// AdminImportInfo returns what the Import page shows before a check.
func (c *Client) AdminImportInfo(ctx context.Context, who Caller) (ImportInfo, error) {
	var out ImportInfo
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/import", nil, &out)
}

// AdminImportCapture sets the last moment passwords of moved users are
// kept at sign-in; a nil until returns it to the configuration file.
func (c *Client) AdminImportCapture(ctx context.Context, who Caller, until *time.Time) (ImportInfo, error) {
	var out ImportInfo
	path := adminPrefix + "dir/import/capture"
	if until == nil {
		return out, c.do(ctx, who, http.MethodDelete, path, nil, &out)
	}
	in := struct {
		Until *time.Time `json:"until"`
	}{until}
	return out, c.do(ctx, who, http.MethodPut, path, in, &out)
}

// AdminImportCheck checks a file, or the server, for an import. A file
// that does not parse is an *Error with code format and its Line.
func (c *Client) AdminImportCheck(ctx context.Context, who Caller, in ImportInput) (ImportCheck, error) {
	q := url.Values{"format": {in.Format}}
	if in.Unit != "" {
		q.Set("unit", in.Unit)
	}
	if in.Update {
		q.Set("update", "true")
	}
	if in.Name != "" {
		q.Set("name", in.Name)
	}
	var out ImportCheck
	return out, c.send(ctx, c.long, who, http.MethodPost, adminPrefix+"dir/import/check?"+q.Encode(), "application/octet-stream", in.Data, &out)
}

// AdminImportKept returns the check id the core keeps for the session; a
// check it no longer keeps is an *Error with code expired.
func (c *Client) AdminImportKept(ctx context.Context, who Caller, id string) (ImportCheck, error) {
	var out ImportCheck
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"dir/import/check/"+url.PathEscape(id), nil, &out)
}

// AdminImport runs the import of the check id. When the check no longer
// holds, the error is an *Error with code changed or confirm and Import
// holding the new check; a check the core no longer keeps is code
// expired.
func (c *Client) AdminImport(ctx context.Context, who Caller, id, confirm, code string) (ImportCheck, error) {
	var out ImportCheck
	body := importRun{ID: id, Confirm: confirm, Code: code}
	return out, c.sendJSON(ctx, c.long, who, http.MethodPost, adminPrefix+"dir/import", body, &out)
}
