package webapi

// This file: the groups and the custom fields of the own directory in the
// panel (SPEC §25.4, §25.5, §25.8). Membership is for an operator; the
// groups themselves and the fields for an admin. Deleting a group or a
// field is confirmed like the other deletions: within the confirmation
// window, or with a 2FA code in the call.

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
)

// DirGroupItem is one group of the list of groups.
type DirGroupItem struct {
	ID          string     `json:"id"`
	DN          string     `json:"dn"`
	CN          string     `json:"cn"`
	Description string     `json:"description,omitempty"`
	GIDNumber   int64      `json:"gidNumber"`
	Parent      string     `json:"parent"`
	Deleted     *time.Time `json:"deleted,omitempty"`
	Modified    time.Time  `json:"modified"`
	// Users and Groups count the direct members not marked for deletion.
	Users  int `json:"users"`
	Groups int `json:"groups"`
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

// DirGroupBrief names a group.
type DirGroupBrief struct {
	ID          string `json:"id"`
	CN          string `json:"cn"`
	Description string `json:"description,omitempty"`
}

// DirMember is one direct member of a group.
type DirMember struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	// Name is the login of a user or the name of a group; Title the full
	// or display name of a user, or the description of a group.
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
}

// DirGroupCard is a group with what its page shows: the groups it is a
// direct member of, one page of its direct members and their numbers.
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
	History     []directory.Change  `json:"history,omitempty"`
	MemberOf    []DirGroupBrief     `json:"member_of"`
	// Members is one page of the direct members not marked for deletion:
	// users by login, then groups by name.
	Members []DirMember `json:"members"`
	// Users and Groups count the direct members; NestedUsers the users the
	// group holds directly or through other groups.
	Users       int `json:"users"`
	Groups      int `json:"groups"`
	NestedUsers int `json:"nested_users"`
	Page        int `json:"page"`
	PerPage     int `json:"per_page"`
}

// DirGroupInput creates or changes a group: the membership changes on its
// own call.
type DirGroupInput struct {
	CN          *string             `json:"cn,omitempty"`
	Description *string             `json:"description,omitempty"`
	GIDNumber   *int64              `json:"gidNumber,omitempty"`
	Fields      map[string][]string `json:"fields,omitempty"`
	Parent      *string             `json:"parent,omitempty"`
	Version     *int64              `json:"version,omitempty"`
}

func (in DirGroupInput) directory() directory.GroupInput {
	return directory.GroupInput{CN: in.CN, Description: in.Description, GIDNumber: in.GIDNumber, Fields: in.Fields, Parent: in.Parent, Version: in.Version}
}

// DirGroupMembers adds one member to a group, by the login of a user, the
// name of a group or the DN of either, or removes one by its entryUUID.
type DirGroupMembers struct {
	Add    string `json:"add,omitempty"`
	Remove string `json:"remove,omitempty"`
}

// DirFieldConfirm is the body of the deletion of a custom field: the
// number of entries with a value, when the field has values, and a 2FA
// code when the last check is too old.
type DirFieldConfirm struct {
	Confirm *int   `json:"confirm,omitempty"`
	Code    string `json:"code,omitempty"`
}

// Filters of the list of groups.
const (
	GroupsAll    = "all"
	GroupsMarked = "marked"
)

// maxMemberLen bounds a name or a DN of a member.
const maxMemberLen = 1024

func (s *Server) handleDirGroups(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	v := r.URL.Query()
	text, name := strings.TrimSpace(v.Get("q")), v.Get("name")
	if len(text) > maxQueryLen || len(name) > maxQueryLen {
		writeError(w, http.StatusBadRequest, "bad_request", "q and name are at most 256 bytes")
		return
	}
	show := v.Get("show")
	switch show {
	case "":
		show = GroupsAll
	case GroupsAll, GroupsMarked:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "show must be all or marked")
		return
	}
	page, perPage, ok := pageParams(w, r)
	if !ok {
		return
	}
	out, err := groupsOf(d, text, name, show, page, perPage)
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, out)
}

// groupsOf lists a page of the groups whose name or description holds
// text, or the group named name.
func groupsOf(d api.Directory, text, name, show string, page, perPage int) (DirGroups, error) {
	out := DirGroups{Items: []DirGroupItem{}, Page: page, PerPage: perPage}
	q := directory.Query{Text: text, Name: name, Limit: 1}
	var err error
	if _, out.Counts.All, err = d.Groups(q); err != nil {
		return out, err
	}
	q.Marked = directory.OnlyMarked
	if _, out.Counts.Marked, err = d.Groups(q); err != nil {
		return out, err
	}
	if show == GroupsAll {
		q.Marked = directory.Unmarked
	}
	q.Offset, q.Limit = (page-1)*perPage, perPage
	gs, total, err := d.Groups(q)
	if err != nil {
		return out, err
	}
	out.Total = total
	for i := range gs {
		g := &gs[i]
		item := DirGroupItem{ID: g.ID, DN: g.DN, CN: g.CN, Description: g.Description, GIDNumber: g.GIDNumber,
			Parent: g.Parent, Deleted: g.Deleted, Modified: g.Modified}
		item.Users, item.Groups = countMembers(g.Members)
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// countMembers counts the members not marked for deletion by kind.
func countMembers(refs []directory.Ref) (users, groups int) {
	for _, m := range refs {
		switch {
		case m.Deleted:
		case m.Kind == directory.KindUser:
			users++
		case m.Kind == directory.KindGroup:
			groups++
		}
	}
	return users, groups
}

func (s *Server) handleDirGroup(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	page, perPage, ok := pageParams(w, r)
	if !ok {
		return
	}
	out, err := groupCard(d, c.params["id"], page, perPage)
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, out)
}

// groupCard describes the group id with one page of its members.
func groupCard(d api.Directory, id string, page, perPage int) (DirGroupCard, error) {
	g, err := d.Group(id)
	if err != nil {
		return DirGroupCard{}, err
	}
	out := DirGroupCard{ID: g.ID, DN: g.DN, CN: g.CN, Description: g.Description, GIDNumber: g.GIDNumber, Fields: g.Fields,
		Parent: g.Parent, Deleted: g.Deleted, Created: g.Created, Modified: g.Modified, Version: g.Version, History: g.History,
		MemberOf: []DirGroupBrief{}, Members: []DirMember{}, Page: page, PerPage: perPage}
	for _, ref := range g.Groups {
		if ref.Deleted {
			continue
		}
		parent, err := d.Group(ref.ID)
		if err != nil {
			return out, err
		}
		out.MemberOf = append(out.MemberOf, DirGroupBrief{ID: parent.ID, CN: parent.CN, Description: parent.Description})
	}
	slices.SortFunc(out.MemberOf, func(a, b DirGroupBrief) int { return strings.Compare(strings.ToLower(a.CN), strings.ToLower(b.CN)) })
	live := make([]directory.Ref, 0, len(g.Members))
	for _, m := range g.Members {
		if !m.Deleted {
			live = append(live, m)
		}
	}
	slices.SortFunc(live, func(a, b directory.Ref) int {
		if a.Kind != b.Kind {
			if a.Kind == directory.KindUser {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(rdnValue(a.DN)), strings.ToLower(rdnValue(b.DN)))
	})
	out.Users, out.Groups = countMembers(live)
	if out.NestedUsers, err = nestedUsers(d, &g); err != nil {
		return out, err
	}
	lo := min((page-1)*perPage, len(live))
	for _, ref := range live[lo:min(lo+perPage, len(live))] {
		m, err := memberOf(d, ref)
		if err != nil {
			return out, err
		}
		out.Members = append(out.Members, m)
	}
	return out, nil
}

// memberOf describes one member.
func memberOf(d api.Directory, ref directory.Ref) (DirMember, error) {
	if ref.Kind == directory.KindUser {
		u, err := d.User(ref.ID)
		if err != nil {
			return DirMember{}, err
		}
		return DirMember{Kind: ref.Kind, ID: u.ID, Name: u.UID, Title: userName(&u)}, nil
	}
	g, err := d.Group(ref.ID)
	if err != nil {
		return DirMember{}, err
	}
	return DirMember{Kind: ref.Kind, ID: g.ID, Name: g.CN, Title: g.Description}, nil
}

// nestedUsers counts the users g holds directly or through member groups;
// a group marked for deletion gives its members nothing.
func nestedUsers(d api.Directory, g *directory.Group) (int, error) {
	users := map[string]bool{}
	seen := map[string]bool{g.ID: true}
	queue := [][]directory.Ref{g.Members}
	for len(queue) > 0 {
		refs := queue[0]
		queue = queue[1:]
		for _, m := range refs {
			switch {
			case m.Deleted:
			case m.Kind == directory.KindUser:
				users[m.ID] = true
			case m.Kind == directory.KindGroup && !seen[m.ID]:
				seen[m.ID] = true
				sub, err := d.Group(m.ID)
				if err != nil {
					return 0, err
				}
				queue = append(queue, sub.Members)
			}
		}
	}
	return len(users), nil
}

// rdnValue is the value of the first RDN of a DN.
func rdnValue(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	_, v, _ := strings.Cut(first, "=")
	return v
}

func (s *Server) handleDirGroupCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirGroupInput
	if !decode(w, r, &in) {
		return
	}
	g, err := d.CreateGroup(in.directory(), c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirCreate, g.DN)
	writeJSONStatus(w, http.StatusCreated, g)
}

func (s *Server) handleDirGroupUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirGroupInput
	if !decode(w, r, &in) {
		return
	}
	g, err := d.UpdateGroup(c.params["id"], in.directory(), c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, g.DN)
	writeJSON(w, g)
}

func (s *Server) handleDirGroupMembers(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirGroupMembers
	if !decode(w, r, &in) {
		return
	}
	in.Add = strings.TrimSpace(in.Add)
	if (in.Add == "") == (in.Remove == "") || len(in.Add) > maxMemberLen || len(in.Remove) > maxIDLen {
		writeError(w, http.StatusBadRequest, "bad_request", "add one member by its name or DN, or remove one by its entryUUID")
		return
	}
	gi := directory.GroupInput{RemoveMembers: []string{in.Remove}}
	if in.Add != "" {
		id, err := memberByName(d, in.Add)
		if err != nil {
			s.dirError(w, err)
			return
		}
		gi = directory.GroupInput{AddMembers: []string{id}}
	}
	g, err := d.UpdateGroup(c.params["id"], gi, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, g.DN)
	writeJSON(w, g)
}

// Refusals of a member name: no user or group has it, or a user and a
// group both have it.
var (
	errUnknownMember = errors.New("no user or group has this name")
	errAmbiguous     = errors.New("a user and a group have this name: give the DN")
)

// memberByName finds the user or group a member name or DN names.
func memberByName(d api.Directory, name string) (string, error) {
	value := name
	attr, rest, isDN := strings.Cut(name, "=")
	if isDN {
		value, _, _ = strings.Cut(rest, ",")
	}
	var found []string
	if !isDN || strings.EqualFold(strings.TrimSpace(attr), "uid") {
		us, _, err := d.Users(directory.Query{Name: strings.TrimSpace(value), Limit: 1})
		if err != nil {
			return "", err
		}
		for _, u := range us {
			if !isDN || strings.EqualFold(u.DN, name) {
				found = append(found, u.ID)
			}
		}
	}
	if !isDN || strings.EqualFold(strings.TrimSpace(attr), "cn") {
		gs, _, err := d.Groups(directory.Query{Name: strings.TrimSpace(value), Limit: 1})
		if err != nil {
			return "", err
		}
		for _, g := range gs {
			if !isDN || strings.EqualFold(g.DN, name) {
				found = append(found, g.ID)
			}
		}
	}
	switch len(found) {
	case 0:
		return "", &directory.FieldError{Field: "member", Msg: errUnknownMember.Error(), Err: errUnknownMember}
	case 1:
		return found[0], nil
	}
	return "", &directory.FieldError{Field: "member", Msg: errAmbiguous.Error(), Err: errAmbiguous}
}

func (s *Server) handleDirGroupDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirConfirm
	if !decode(w, r, &in) || !s.confirmed(w, c, in.Code) {
		return
	}
	g, err := d.DeleteGroup(c.params["id"], in.Version, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirDelete, g.DN)
	writeJSON(w, g)
}

func (s *Server) handleDirGroupRestore(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	g, err := d.RestoreGroup(c.params["id"], c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirRestore, g.DN)
	writeJSON(w, g)
}

func (s *Server) handleDirField(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	f, err := d.Field(c.params["name"])
	if err != nil {
		s.dirError(w, err)
		return
	}
	writeJSON(w, f)
}

func (s *Server) handleDirFieldCreate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.FieldInput
	if !decode(w, r, &in) {
		return
	}
	in.Confirm = nil
	f, err := d.CreateField(in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirCreate, f.Name)
	writeJSONStatus(w, http.StatusCreated, f)
}

func (s *Server) handleDirFieldUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in directory.FieldInput
	if !decode(w, r, &in) {
		return
	}
	f, err := d.UpdateField(c.params["name"], in, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirUpdate, f.Name)
	writeJSON(w, f)
}

func (s *Server) handleDirFieldDelete(w http.ResponseWriter, r *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	var in DirFieldConfirm
	if !decode(w, r, &in) || !s.confirmed(w, c, in.Code) {
		return
	}
	f, err := d.DeleteField(c.params["name"], in.Confirm, c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirDelete, f.Name)
	writeJSON(w, f)
}

func (s *Server) handleDirFieldRestore(w http.ResponseWriter, _ *http.Request, c *call) {
	d, ok := s.own(w, c)
	if !ok {
		return
	}
	f, err := d.RestoreField(c.params["name"], c.sess.account)
	if err != nil {
		s.dirError(w, err)
		return
	}
	s.action(c, ActionDirRestore, f.Name)
	writeJSON(w, f)
}
