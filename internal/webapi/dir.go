package webapi

// This file: the own directory of server.mode = standalone in the panel
// (SPEC §25.8): its units, its users, the membership of a user and the
// mass actions. Outside standalone there is no own directory and every
// call answers 404. A deletion and a mass action need a 2FA check not
// older than the confirmation window; the call may carry the code itself,
// so the panel asks for it on the confirmation and not on a page of its
// own.

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
)

// ConfirmWindow is how long a 2FA check holds a deletion or a mass
// action; a shorter step_up_after holds it for less.
const ConfirmWindow = 5 * time.Minute

// Actions of admin_action for the own directory.
const (
	ActionDirCreate  = "dir_create"
	ActionDirUpdate  = "dir_update"
	ActionDirDelete  = "dir_delete"
	ActionDirRestore = "dir_restore"
	ActionDirBulk    = "dir_bulk"
	// ActionBirthDate is the action of admin_denied of a refused change
	// of the date of birth.
	ActionBirthDate = "birth_date"
)

// Filters of the entries of a unit.
const (
	ShowAll    = "all"
	ShowUsers  = "users"
	ShowGroups = "groups"
	ShowMarked = "marked"
)

// maxBulkPanel bounds the users of one mass action of the panel: one page
// of the list at most.
const maxBulkPanel = MaxPerPage

// DirInfo are the settings of the own directory the pages need.
type DirInfo struct {
	BaseDN string `json:"base_dn"`
	// GraceDays is privacy.grace_days, MassGuard privacy.mass_guard.
	GraceDays int `json:"grace_days"`
	MassGuard int `json:"mass_guard"`
	// Posix is [directory.posix]: the templates a user follows when its
	// own values are empty, and the group whose number every user has.
	Posix DirPosix `json:"posix"`
}

// DirPosix is [directory.posix] as the pages show it.
type DirPosix struct {
	Enabled      bool   `json:"enabled"`
	PrimaryGroup string `json:"primary_group"`
	Home         string `json:"home"`
	Shell        string `json:"shell"`
}

// DirEntry is one user or group of a unit.
type DirEntry struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	// Name is the login of a user or the name of a group; Title the full
	// or display name of a user, or the description of a group.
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

// DirUserCard is a user with what the card shows besides the entry.
type DirUserCard struct {
	directory.User
	// Nested are the groups that hold the user only through other groups.
	Nested []directory.Ref `json:"nested"`
	// GroupInfo names the groups of Groups with their descriptions.
	GroupInfo []DirGroupBrief `json:"group_info"`
	// PrimaryGID is the number of the primary group of [directory.posix]
	// (0 when there is none).
	PrimaryGID int64 `json:"primary_gid,omitempty"`
	// Account is the state of the account: the block here, the password,
	// 2FA and the temporary locks. Absent while the applications do not
	// see the user (marked for deletion).
	Account *UserCard `json:"account,omitempty"`
}

// DirConfirm is the body of a deletion: the version of the entry, when
// the panel knows it, and a 2FA code when the last check is too old.
type DirConfirm struct {
	Version *int64 `json:"version,omitempty"`
	Code    string `json:"code,omitempty"`
}

// DirMembers changes one group of a user: the entryUUID of the group to
// join or to leave.
type DirMembers struct {
	Join  string `json:"join,omitempty"`
	Leave string `json:"leave,omitempty"`
}

// DirBulkRequest is a mass action of the panel: the users, the
// confirmation of their list from the check and, when the last 2FA check
// is too old, a code.
type DirBulkRequest struct {
	Action  string   `json:"action"`
	IDs     []string `json:"ids"`
	Confirm string   `json:"confirm,omitempty"`
	Code    string   `json:"code,omitempty"`
}

// DirBulkUser is one user of a mass action.
type DirBulkUser struct {
	ID   string `json:"id"`
	UID  string `json:"uid"`
	Name string `json:"name"`
	DN   string `json:"dn"`
	// Parent is the entryUUID of the unit ("" is the root).
	Parent string `json:"parent"`
}

// DirBulkCheck is the list a mass action would change, with the
// confirmation to send back: Users change, Unchanged stay as they are.
type DirBulkCheck struct {
	Action    string        `json:"action"`
	Users     []DirBulkUser `json:"users"`
	Unchanged []DirBulkUser `json:"unchanged"`
	Confirm   string        `json:"confirm,omitempty"`
}

// dirFieldError is the error body of a refused value: Field names it.
type dirFieldError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	Field string `json:"field,omitempty"`
	// Profiles names the applications that search in a unit (in_use).
	Profiles []string `json:"profiles,omitempty"`
	// Check is the list again when it changed since the confirmation.
	Check *DirBulkCheck `json:"check,omitempty"`
	// Count is the number of entries with a value that a change of a
	// custom field affects (code confirm), or that are in its way (code
	// conflict).
	Count *int `json:"count,omitempty"`
}

// own returns the own directory or answers 404: outside standalone the
// calls do not exist. Below the role admin it refuses a change of who has
// a role of the console and of the entries that have one (SPEC §21.1).
func (s *Server) own(w http.ResponseWriter, c *call) (api.Directory, bool) {
	if s.o.Own == nil {
		writeError(w, http.StatusNotFound, "not_found", "no such call")
		return nil, false
	}
	if roleRank[c.sess.role] < roleRank[admin] {
		return s.o.Own.Guarded(), true
	}
	return s.o.Own, true
}

// dirRefusals are the answers to refusals of the own directory; the first
// error that matches counts.
var dirRefusals = []struct {
	err    error
	code   string
	status int
}{
	{errUnknownMember, "unknown", http.StatusBadRequest},
	{errAmbiguous, "ambiguous", http.StatusBadRequest},
	{directory.ErrConfirm, "confirm", http.StatusConflict},
	{directory.ErrNotFound, "not_found", http.StatusNotFound},
	{directory.ErrLowNumber, "low_number", http.StatusBadRequest}, // is ErrInvalid too
	{directory.ErrInvalid, "invalid", http.StatusBadRequest},
	{directory.ErrExists, "exists", http.StatusConflict},
	{directory.ErrNotEmpty, "not_empty", http.StatusConflict},
	{directory.ErrCycle, "cycle", http.StatusConflict},
	{directory.ErrChanged, "changed", http.StatusConflict},
	{directory.ErrConflict, "conflict", http.StatusConflict},
	{directory.ErrDeleted, "deleted", http.StatusConflict},
	{directory.ErrNotDeleted, "not_deleted", http.StatusConflict},
	{directory.ErrInUse, "in_use", http.StatusConflict},
	{directory.ErrRole, "role_protected", http.StatusForbidden},
}

// isDirError reports an error of the own directory.
func isDirError(err error) bool {
	for _, e := range dirRefusals {
		if errors.Is(err, e.err) {
			return true
		}
	}
	return errors.Is(err, directory.ErrUnavailable)
}

// dirError maps the errors of the own directory to answers; a refused
// value is named.
func (s *Server) dirError(w http.ResponseWriter, err error) {
	if errors.Is(err, directory.ErrUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
		return
	}
	code, status := "", 0
	for _, e := range dirRefusals {
		if errors.Is(err, e.err) {
			code, status = e.code, e.status
			break
		}
	}
	if code == "" {
		s.log.Error("own directory call failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	body := dirFieldError{Error: err.Error(), Code: code}
	var fe *directory.FieldError
	if errors.As(err, &fe) {
		body.Field = fe.Field
		if fe.Count > 0 {
			body.Count = &fe.Count
		}
	}
	var inUse *directory.InUseError
	if errors.As(err, &inUse) {
		body.Profiles = inUse.Profiles
	}
	var ce *directory.ConfirmError
	if errors.As(err, &ce) {
		body.Count = &ce.Count
	}
	writeJSONStatus(w, status, body)
}

// confirmUntil is when the last 2FA check of the session stops holding a
// deletion or a mass action.
func confirmUntil(c *call, sess *session) time.Time {
	return sess.verified.Add(min(ConfirmWindow, c.st.stepUp))
}

// confirmed checks the 2FA check of a deletion or a mass action: a code
// sent with the call is checked like a fresh code of the session (a wrong
// one counts as a failed sign-in); without one the last check must not
// be older than the window. It writes the refusal.
func (s *Server) confirmed(w http.ResponseWriter, c *call, code string) bool {
	now := s.o.Now()
	if code != "" {
		if !s.checkCode(c, code, now) {
			writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
			return false
		}
		return true
	}
	if now.After(confirmUntil(c, c.sess)) {
		writeError(w, http.StatusForbidden, "code_required", "a 2FA code is required: the last check is too old")
		return false
	}
	return true
}

func (s *Server) handleDirInfo(w http.ResponseWriter, _ *http.Request, c *call) {
	if _, ok := s.own(w, c); !ok {
		return
	}
	p, ok := s.panel(w)
	if !ok {
		return
	}
	writeJSON(w, p.DirInfo())
}

func (s *Server) handleDirOUs(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	out, err := d.OUs()
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, api.DirList[directory.OU]{Items: nonNilList(out), Total: len(out)})
}

func (s *Server) handleDirOUCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.OUInput
	if !decode(w, r, &in) {
		return
	}
	ou, err := d.CreateOU(in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirCreate, ou.DN)
	writeJSONStatus(w, http.StatusCreated, ou)
}

func (s *Server) handleDirOUUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.OUInput
	if !decode(w, r, &in) {
		return
	}
	ou, err := d.UpdateOU(c.params["id"], in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, ou.DN)
	writeJSON(w, ou)
}

func (s *Server) handleDirOUDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirConfirm
	if !decode(w, r, &in) || !s.confirmed(w, c, in.Code) {
		return
	}
	ou, err := d.OU(c.params["id"])
	if err == nil {
		err = d.DeleteOU(c.params["id"], in.Version, c.sess.account)
	}
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirDelete, ou.DN)
	w.WriteHeader(http.StatusNoContent)
}

// nonNilList answers an empty list as [] rather than null.
func nonNilList[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

// showParam reads the filter of the entries of a unit.
func showParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	show := r.URL.Query().Get("show")
	switch show {
	case "":
		return ShowAll, true
	case ShowAll, ShowUsers, ShowGroups, ShowMarked:
		return show, true
	}
	writeError(w, http.StatusBadRequest, "bad_request", "show must be all, users, groups or marked")
	return "", false
}

func (s *Server) handleDirEntries(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	parent := r.URL.Query().Get("parent")
	if len(parent) > maxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "parent is the entryUUID of a unit")
		return
	}
	show, ok := showParam(w, r)
	if !ok {
		return
	}
	page, perPage, ok := pageParams(w, r)
	if !ok {
		return
	}
	if parent != "" {
		if _, err := d.OU(parent); err != nil {
			s.dirError(w, err)
			return
		}
	}
	out, err := entriesOf(d, parent, show, page, perPage)
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, out)
}

// maxIDLen bounds an entryUUID in a query: it has 36 characters.
const maxIDLen = 64

// entriesOf lists a page of the entries directly in the unit parent:
// users first, then groups, each sorted by the directory.
func entriesOf(d api.Directory, parent, show string, page, perPage int) (DirEntries, error) {
	out := DirEntries{Items: []DirEntry{}, Page: page, PerPage: perPage}
	count := func(users bool, marked directory.Marked) (int, error) {
		q := directory.Query{Parent: &parent, Marked: marked, Limit: 1}
		if users {
			_, n, err := d.Users(q)
			return n, err
		}
		_, n, err := d.Groups(q)
		return n, err
	}
	var err error
	var mu, mg int
	if out.Counts.Users, err = count(true, directory.Unmarked); err != nil {
		return out, err
	}
	if out.Counts.Groups, err = count(false, directory.Unmarked); err != nil {
		return out, err
	}
	if mu, err = count(true, directory.OnlyMarked); err != nil {
		return out, err
	}
	if mg, err = count(false, directory.OnlyMarked); err != nil {
		return out, err
	}
	out.Counts.All, out.Counts.Marked = out.Counts.Users+out.Counts.Groups, mu+mg
	marked := directory.Unmarked
	users, groups := out.Counts.Users, out.Counts.Groups
	switch show {
	case ShowUsers:
		groups = 0
	case ShowGroups:
		users = 0
	case ShowMarked:
		marked, users, groups = directory.OnlyMarked, mu, mg
	}
	out.Total = users + groups
	lo := (page - 1) * perPage
	if lo >= out.Total {
		return out, nil
	}
	hi := min(lo+perPage, out.Total)
	if lo < users {
		us, _, err := d.Users(directory.Query{Parent: &parent, Marked: marked, Offset: lo, Limit: min(hi, users) - lo})
		if err != nil {
			return out, err
		}
		for i := range us {
			out.Items = append(out.Items, userEntry(&us[i]))
		}
	}
	if hi > users {
		gs, _, err := d.Groups(directory.Query{Parent: &parent, Marked: marked, Offset: max(lo-users, 0), Limit: hi - max(lo, users)})
		if err != nil {
			return out, err
		}
		for i := range gs {
			g := &gs[i]
			out.Items = append(out.Items, DirEntry{Kind: directory.KindGroup, ID: g.ID, Name: g.CN, Title: g.Description,
				Deleted: g.Deleted, Modified: g.Modified})
		}
	}
	return out, nil
}

// userName is the name a page shows for a user: the display name, else
// the full name.
func userName(u *directory.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.CN
}

func userEntry(u *directory.User) DirEntry {
	return DirEntry{Kind: directory.KindUser, ID: u.ID, Name: u.UID, Title: userName(u), Disabled: u.Disabled,
		Expires: u.Expires, Deleted: u.Deleted, Modified: u.Modified}
}

func (s *Server) handleDirUser(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	u, err := d.User(c.params["id"])
	if err != nil {
		s.dirError(w, err)
		return
	}
	if s.o.Panel != nil {
		if err := s.o.Panel.CardViewed(r.Context(), u.ID); err != nil {
			s.panelError(w, err)
			return
		}
	}
	card := DirUserCard{User: u, Nested: []directory.Ref{}, GroupInfo: []DirGroupBrief{}}
	for _, ref := range u.Groups {
		g, err := d.Group(ref.ID)
		if err != nil {
			s.dirError(w, err)
			return
		}
		card.GroupInfo = append(card.GroupInfo, DirGroupBrief{ID: g.ID, CN: g.CN, Description: g.Description})
	}
	if card.Nested, err = nestedGroups(d, u.Groups); err != nil {
		s.dirError(w, err)
		return
	}
	if p := s.o.Panel; p != nil {
		info := p.DirInfo()
		if info.Posix.PrimaryGroup != "" {
			if gs, _, err := d.Groups(directory.Query{Name: info.Posix.PrimaryGroup, Limit: 1}); err == nil && len(gs) == 1 {
				card.PrimaryGID = gs[0].GIDNumber
			}
		}
		if u.Deleted == nil {
			acct, err := p.UserCard(r.Context(), u.DN)
			switch {
			case err == nil:
				card.Account = &acct
			case !errors.Is(err, api.ErrNotFound) && !errors.Is(err, api.ErrNotVault) && !errors.Is(err, api.ErrNoStore):
				s.panelError(w, err)
				return
			}
		}
	}
	writeJSON(w, card)
}

// handleDirUserChanges answers the log of values of a user (SPEC §42.3):
// the core writes the reading into the log of actions with personal data
// first.
func (s *Server) handleDirUserChanges(w http.ResponseWriter, r *http.Request, c *call) {
	if _, ok := s.own(w, c); !ok {
		return
	}
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q, msg := api.ParseCardChangesQuery(r.URL.Query())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	out, err := p.CardChanges(r.Context(), c.params["id"], q)
	switch {
	case errors.Is(err, directory.ErrNotFound), errors.Is(err, directory.ErrUnavailable):
		s.dirError(w, err)
	case err != nil:
		s.panelError(w, err)
	default:
		writeJSON(w, out)
	}
}

// nestedGroups lists the groups that hold the groups direct, through any
// depth, without the direct ones; a group marked for deletion is left
// out with what it holds.
func nestedGroups(d api.Directory, direct []directory.Ref) ([]directory.Ref, error) {
	seen := map[string]bool{}
	for _, g := range direct {
		seen[g.ID] = true
	}
	out := []directory.Ref{}
	queue := slices.Clone(direct)
	for len(queue) > 0 {
		ref := queue[0]
		queue = queue[1:]
		if ref.Deleted {
			continue
		}
		g, err := d.Group(ref.ID)
		if errors.Is(err, directory.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, up := range g.Groups {
			if seen[up.ID] || up.Deleted {
				continue
			}
			seen[up.ID] = true
			out = append(out, up)
			queue = append(queue, up)
		}
	}
	return out, nil
}

// birthAllowed refuses another date of birth than cur below the role
// admin (SPEC §25.3); it writes the refusal. A date sent back as it is
// changes nothing and is left out of in.
func (s *Server) birthAllowed(w http.ResponseWriter, c *call, in *directory.UserInput, cur string) bool {
	if in.DateOfBirth == nil || roleRank[c.sess.role] >= roleRank[admin] {
		return true
	}
	digits := func(v string) string { return strings.ReplaceAll(strings.TrimSpace(v), "-", "") }
	if digits(*in.DateOfBirth) != digits(cur) {
		s.denied(c, ActionBirthDate, "")
		writeJSONStatus(w, http.StatusForbidden, dirFieldError{Error: "only an administrator changes the date of birth", Code: "role_protected", Field: "dateOfBirth"})
		return false
	}
	in.DateOfBirth = nil
	return true
}

func (s *Server) handleDirUserCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.UserInput
	if !decode(w, r, &in) {
		return
	}
	if !s.birthAllowed(w, c, &in, "") {
		return
	}
	u, err := d.CreateUser(in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirCreate, u.DN)
	writeJSONStatus(w, http.StatusCreated, u)
}

func (s *Server) handleDirUserUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.UserInput
	if !decode(w, r, &in) {
		return
	}
	if in.DateOfBirth != nil && roleRank[c.sess.role] < roleRank[admin] {
		cur, err := d.User(c.params["id"])
		if err != nil {
			s.dirError(w, err)
			return
		}
		if !s.birthAllowed(w, c, &in, cur.DateOfBirth) {
			return
		}
	}
	u, err := d.UpdateUser(c.params["id"], in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, u.DN)
	writeJSON(w, u)
}

func (s *Server) handleDirUserDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirConfirm
	if !decode(w, r, &in) || !s.confirmed(w, c, in.Code) {
		return
	}
	u, err := d.DeleteUser(c.params["id"], in.Version, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirDelete, u.DN)
	writeJSON(w, u)
}

func (s *Server) handleDirUserRestore(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	u, err := d.RestoreUser(c.params["id"], c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirRestore, u.DN)
	writeJSON(w, u)
}

func (s *Server) handleDirUserGroups(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirMembers
	if !decode(w, r, &in) {
		return
	}
	group := in.Join + in.Leave
	if (in.Join == "") == (in.Leave == "") || len(group) > maxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "join or leave one group, by its entryUUID")
		return
	}
	id := c.params["id"]
	u, err := d.User(id)
	if err != nil {
		s.dirError(w, err)
		return
	}
	if u.Deleted != nil {
		s.dirError(w, directory.ErrDeleted)
		return
	}
	gi := directory.GroupInput{AddMembers: []string{id}}
	if in.Leave != "" {
		gi = directory.GroupInput{RemoveMembers: []string{id}}
	}
	g, err := d.UpdateGroup(group, gi, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, g.DN)
	if u, err = d.User(id); err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, u)
}

func (s *Server) handleDirFields(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != directory.KindUser && kind != directory.KindGroup {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be user or group")
		return
	}
	fs, err := d.Fields(kind)
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, api.DirList[directory.Field]{Items: nonNilList(fs), Total: len(fs)})
}

// bulkInput checks a mass action of the panel and its role: disabling is
// for an operator, deleting for an admin.
func (s *Server) bulkInput(w http.ResponseWriter, c *call, action string, ids []string) bool {
	switch action {
	case directory.BulkDisable:
	case directory.BulkDelete:
		if roleRank[c.sess.role] < roleRank[admin] {
			s.denied(c, ActionDirBulk+" "+action, "")
			writeError(w, http.StatusForbidden, "forbidden", "the role does not allow this action")
			return false
		}
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "action must be disable or delete")
		return false
	}
	if len(ids) == 0 || len(ids) > maxBulkPanel {
		writeError(w, http.StatusBadRequest, "bad_request", "ids must list 1 to "+strconv.Itoa(maxBulkPanel)+" users")
		return false
	}
	for _, id := range ids {
		if id == "" || len(id) > maxIDLen {
			writeError(w, http.StatusBadRequest, "bad_request", "ids are entryUUIDs of users")
			return false
		}
	}
	return true
}

// bulkCheck describes the refs of a mass action with the names of the
// users, sorted by login.
func bulkCheck(d api.Directory, action string, changed, unchanged []directory.Ref, token string) (DirBulkCheck, error) {
	out := DirBulkCheck{Action: action, Users: []DirBulkUser{}, Unchanged: []DirBulkUser{}, Confirm: token}
	for _, list := range []struct {
		refs []directory.Ref
		dst  *[]DirBulkUser
	}{{changed, &out.Users}, {unchanged, &out.Unchanged}} {
		for _, ref := range list.refs {
			u, err := d.User(ref.ID)
			if err != nil {
				return out, err
			}
			*list.dst = append(*list.dst, DirBulkUser{ID: u.ID, UID: u.UID, Name: userName(&u), DN: u.DN, Parent: u.Parent})
		}
		slices.SortFunc(*list.dst, func(a, b DirBulkUser) int { return strings.Compare(strings.ToLower(a.UID), strings.ToLower(b.UID)) })
	}
	return out, nil
}

// handleDirBulkCheck answers the list a mass action would change and the
// confirmation of exactly that list; nothing changes.
func (s *Server) handleDirBulkCheck(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirBulkRequest
	if !decode(w, r, &in) || !s.bulkInput(w, c, in.Action, in.IDs) {
		return
	}
	res, err := d.Bulk(directory.BulkInput{Action: in.Action, IDs: in.IDs, Always: true}, c.sess.account)
	var ce *directory.BulkConfirmError
	var out DirBulkCheck
	switch {
	case errors.As(err, &ce):
		out, err = bulkCheck(d, in.Action, ce.Items, ce.Unchanged, ce.Token)
	case err == nil:
		// Nothing would change: every user is in that state already.
		out, err = bulkCheck(d, in.Action, nil, res.Unchanged, "")
	}
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, out)
}

// handleDirBulk runs a mass action of the panel. The list must be the one
// its check confirmed; when it changed in between, the answer is 409
// confirm with the list again.
func (s *Server) handleDirBulk(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirBulkRequest
	if !decode(w, r, &in) || !s.bulkInput(w, c, in.Action, in.IDs) {
		return
	}
	if in.Confirm == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "confirm is the confirmation of the check of the list")
		return
	}
	if !s.confirmed(w, c, in.Code) {
		return
	}
	res, err := d.Bulk(directory.BulkInput{Action: in.Action, IDs: in.IDs, Confirm: in.Confirm, Always: true}, c.sess.account)
	var ce *directory.BulkConfirmError
	if errors.As(err, &ce) {
		check, cerr := bulkCheck(d, in.Action, ce.Items, ce.Unchanged, ce.Token)
		if cerr != nil {
			s.dirError(w, cerr)
			return
		}
		writeJSONStatus(w, http.StatusConflict, dirFieldError{Error: "the list changed since it was confirmed: check it again", Code: "confirm", Check: &check})
		return
	}
	if err != nil {
		s.dirError(w, err)
		return
	}
	if len(res.Changed) > 0 {
		s.action(c, ActionDirBulk, in.Action+" "+strconv.Itoa(len(res.Changed))+" users")
	}
	writeJSON(w, res)
}
