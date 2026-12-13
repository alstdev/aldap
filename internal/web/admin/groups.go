package admin

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the pages and forms of the groups of the own directory
// (standalone, SPEC §25.8).
const (
	pathGroupList    = "/groups"
	pathGroupPage    = "/groups/group"
	pathGroupNew     = "/groups/new"
	pathGroupEdit    = "/groups/edit"
	pathGroupMembers = "/groups/members"
	pathGroupDelete  = "/groups/delete"
	pathGroupRestore = "/groups/restore"
)

const (
	// groupsPerPage is the size of a page of the list of groups.
	groupsPerPage = 50
	// maxMemberLen bounds a member a form names.
	maxMemberLen = 256
	// maxMemberOptions bounds the names the field of a new member
	// suggests.
	maxMemberOptions = 200
)

func (h *Handler) groupRoutes() {
	h.mux.HandleFunc("GET "+pathGroupList, h.groupList)
	h.mux.HandleFunc("GET "+pathGroupPage, h.groupPage)
	h.mux.HandleFunc("GET "+pathGroupNew, h.groupNewForm)
	h.mux.HandleFunc("POST "+pathGroupNew, h.groupCreate)
	h.mux.HandleFunc("GET "+pathGroupEdit, h.groupEditForm)
	h.mux.HandleFunc("POST "+pathGroupEdit, h.groupSave)
	h.mux.HandleFunc("POST "+pathGroupMembers, h.groupMembers)
	h.mux.HandleFunc("POST "+pathGroupDelete, h.groupDelete)
	h.mux.HandleFunc("POST "+pathGroupRestore, h.groupRestore)
}

// groupHref writes the address of the page of a group.
func groupHref(id string, page int, open string) string {
	v := url.Values{"id": {id}}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if open != "" {
		v.Set("open", open)
	}
	return pathGroupPage + "?" + v.Encode()
}

// groupsHref writes the address of the list of groups; the defaults are
// left out.
func groupsHref(q, show string, page int) string {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if show != "" && show != core.GroupsAll {
		v.Set("show", show)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return pathGroupList
	}
	return pathGroupList + "?" + v.Encode()
}

// current marks the menu item of a page that lies under another item.
func (p *panelPage) current(href string) {
	for i := range p.Nav {
		p.Nav[i].Current = p.Nav[i].Href == href
	}
}

// groupRowView is one group of the list.
type groupRowView struct {
	Name, Note, Unit, Members, GID string
	Href, OpenLabel                string
	Chip                           *ui.Chip
}

// groupListPage is the data of the list of groups (SPEC §25.8).
type groupListPage struct {
	*panelPage
	Query   string
	Show    string
	NewHref string
	Filters []filterView
	Groups  []groupRowView
	None    string
	Range   string
	Prev    string
	Next    string
}

// groupsQuery reads the address of the list of groups.
func groupsQuery(in url.Values) (core.DirGroupQuery, bool) {
	q := core.DirGroupQuery{Q: strings.TrimSpace(in.Get("q")), Show: in.Get("show"), Page: 1, PerPage: groupsPerPage}
	if len(q.Q) > maxSearchLen {
		return q, false
	}
	switch q.Show {
	case "":
		q.Show = core.GroupsAll
	case core.GroupsAll, core.GroupsMarked:
	default:
		return q, false
	}
	if v := in.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1<<20 {
			return q, false
		}
		q.Page = n
	}
	return q, true
}

// membersText says how many direct members a group has: "12 users · 1
// group".
func membersText(p *panelPage, users, groups int) string {
	var parts []string
	if users > 0 {
		parts = append(parts, p.N("groups.users", users, "count", p.Num(users)))
	}
	if groups > 0 {
		parts = append(parts, p.N("groups.groups", groups, "count", p.Num(groups)))
	}
	if len(parts) == 0 {
		return p.T("groups.no_members")
	}
	return strings.Join(parts, " · ")
}

func (h *Handler) groupList(w http.ResponseWriter, r *http.Request) {
	base, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	q, ok := groupsQuery(r.URL.Query())
	if !ok {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminDirGroups(r.Context(), base.who, q)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := groupListPage{panelPage: base, Query: q.Q, Show: q.Show}
	p.Title = p.T("groups.title") + " · " + p.T("brand.name")
	if p.Admin() {
		p.NewHref = pathGroupNew
	}
	cat := p.Catalog()
	for _, f := range []struct{ value, key string }{{core.GroupsAll, "dir.filter.all"}, {core.GroupsMarked, "dir.filter.marked"}} {
		n := list.Counts.All
		if f.value == core.GroupsMarked {
			n = list.Counts.Marked
		}
		p.Filters = append(p.Filters, filterView{Href: groupsHref(q.Q, f.value, 1),
			Label: p.T("users.filter.count", "name", p.T(f.key), "n", p.Num(n)), Current: f.value == q.Show})
	}
	for i := range list.Items {
		g := &list.Items[i]
		v := groupRowView{Name: g.CN, Note: g.Description, Unit: t.info.BaseDN, Members: membersText(base, g.Users, g.Groups),
			GID: strconv.FormatInt(g.GIDNumber, 10), Href: groupHref(g.ID, 1, ""), OpenLabel: p.T("users.open_label", "name", g.CN)}
		if u, ok := t.byID[g.Parent]; ok {
			v.Unit = u.ou.Name
		}
		if g.Deleted != nil {
			chip := dirChip(cat, true, false, nil, p.Now)
			v.Chip = &chip
		}
		p.Groups = append(p.Groups, v)
	}
	p.None = p.T("groups.none")
	if q.Q != "" {
		p.None = p.T("groups.none_found")
	} else if q.Show == core.GroupsMarked {
		p.None = p.T("groups.none_marked")
	}
	if n := len(list.Items); n > 0 {
		from := (list.Page-1)*list.PerPage + 1
		p.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(list.Total))
		if list.Page > 1 {
			p.Prev = groupsHref(q.Q, q.Show, list.Page-1)
		}
		if from+n-1 < list.Total {
			p.Next = groupsHref(q.Q, q.Show, list.Page+1)
		}
	}
	h.render.Render(w, http.StatusOK, "groups", p)
}

// groupState is what a form adds to the page of a group: the values and
// the refusals.
type groupState struct {
	Open                string
	Member, MemberError string
	CodeError           string
}

// briefView is a group named on a page, with its description.
type briefView struct {
	Name, Note, Href string
}

// memberView is one direct member of a group.
type memberView struct {
	ID, Name, Sub, Kind, RemoveLabel string
	// Group marks a group: its name is in another font.
	Group bool
}

// groupPage is the data of the page of a group (SPEC §25.8).
type groupPage struct {
	*panelPage
	groupState
	ID string
	// Rev is the version of the group a form changes.
	Rev     int64
	Name    string
	DN      string
	Href    string
	Crumbs  []crumb
	Chip    *ui.Chip
	Deleted bool
	// Marked says who marked the group for deletion and when.
	Marked        string
	Details       []detailView
	EditHref      string
	MemberOf      []briefView
	Counts        string
	Members       []memberView
	Range         string
	Prev          string
	Next          string
	MemberOptions []string
	DeleteText    string
	Confirm       string
	History       []historyView
}

// groupOpen are the forms of the page of a group shown open.
var groupOpen = map[string]bool{openDelete: true}

func (h *Handler) groupPage(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	in := r.URL.Query()
	id, open := in.Get("id"), in.Get("open")
	page := 1
	if v := in.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1<<20 {
			h.Fail(w, r, http.StatusNotFound)
			return
		}
		page = n
	}
	if id == "" || !idOK(id) || (open != "" && !groupOpen[open]) {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.groupCard(w, r, p, id, page, groupState{Open: open}, http.StatusOK)
}

// groupHistoryKeys name the attributes of a group a history lists where
// they differ from those of a user.
var groupHistoryKeys = map[string]string{"cn": "groups.form.name", "member": "groups.members", "gidNumber": "groups.gid"}

// groupCard writes the page of a group.
func (h *Handler) groupCard(w http.ResponseWriter, r *http.Request, base *panelPage, id string, page int, st groupState, status int) {
	card, err := h.core.AdminDirGroup(r.Context(), base.who, id, page)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	fields, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindGroup)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := groupPage{panelPage: base, groupState: st, ID: card.ID, Rev: card.Version, Name: card.CN, DN: card.DN,
		Href: groupHref(card.ID, card.Page, ""), Deleted: card.Deleted != nil}
	p.Title = card.CN + " · " + p.T("brand.name")
	p.current(pathGroupList)
	p.Crumbs = []crumb{{Href: pathGroupList, Text: p.T("groups.title")}, {Text: card.CN}}
	cat := p.Catalog()
	if p.Deleted {
		chip := dirChip(cat, true, false, nil, p.Now)
		p.Chip, p.Open = &chip, ""
		p.Marked = p.groupMarked(&card)
	} else {
		if p.Admin() {
			p.EditHref = pathGroupEdit + "?" + url.Values{"id": {card.ID}}.Encode()
		}
		if p.Open == openDelete && !p.Admin() {
			p.Open = ""
		}
	}
	p.Details = []detailView{
		{Label: p.T("dir.form.descr"), Value: orDash(card.Description)},
		{Label: p.T("dir.card.unit"), Value: t.path(card.Parent)},
		{Label: p.T("groups.gid"), Value: strconv.FormatInt(card.GIDNumber, 10)},
	}
	for i := range fields {
		f := &fields[i]
		if f.Deleted == nil {
			p.Details = append(p.Details, detailView{Label: fieldLabel(p.Lang, f), Value: customText(base, f, card.Fields[f.Name])})
		}
	}
	for _, g := range card.MemberOf {
		p.MemberOf = append(p.MemberOf, briefView{Name: g.CN, Note: g.Description, Href: groupHref(g.ID, 1, "")})
	}
	p.members(&card)
	if p.Operator() && !p.Deleted {
		if err := h.memberOptions(r, &p, &card); err != nil {
			h.refused(w, r, err)
			return
		}
	}
	p.DeleteText = p.T("groups.delete_text", "days", t.info.GraceDays)
	p.Confirm = p.T("groups.delete_confirm", "name", card.CN)
	p.History = groupHistory(base, card.History, fields)
	h.render.Render(w, status, "group", p)
}

// groupMarked says who marked a group for deletion and when.
func (p *groupPage) groupMarked(card *core.DirGroupCard) string {
	by, at := "—", *card.Deleted
	for _, c := range card.History {
		if c.Action == core.ChangeDelete && !c.At.Before(at.Add(-time.Minute)) {
			by, at = c.By, c.At
		}
	}
	cat := p.Catalog()
	when := p.T("dir.card.marked_day", "day", cat.DayTime(at, p.Now))
	if sameDay(at, p.Now) {
		when = p.T("dir.card.marked_today", "time", cat.Clock(at))
	}
	return p.T("groups.marked_text", "by", by, "when", when)
}

// members fills the direct members of the page and the pages of them.
func (p *groupPage) members(card *core.DirGroupCard) {
	nested := p.N("groups.nested", card.NestedUsers, "count", p.Num(card.NestedUsers))
	switch {
	case card.Users == 0 && card.Groups == 0:
		p.Counts = p.T("groups.direct_none")
	case card.Groups == 0:
		p.Counts = p.T("groups.direct", "members", p.N("groups.users", card.Users, "count", p.Num(card.Users))) + " " + nested
	case card.Users == 0:
		p.Counts = p.T("groups.direct", "members", p.N("groups.groups", card.Groups, "count", p.Num(card.Groups))) + " " + nested
	default:
		p.Counts = p.T("groups.direct", "members", p.T("groups.users_and_groups",
			"users", p.N("groups.users", card.Users, "count", p.Num(card.Users)),
			"groups", p.N("groups.groups", card.Groups, "count", p.Num(card.Groups)))) + " " + nested
	}
	for _, m := range card.Members {
		v := memberView{ID: m.ID, Name: m.Name, Kind: p.T("dir.kind.group"), Group: m.Kind == core.DirKindGroup}
		if v.Group {
			v.Sub = m.Title
		} else {
			v.Kind, v.Sub = p.T("dir.kind.user"), m.Name
			if m.Title != "" {
				v.Name = m.Title
			}
		}
		v.RemoveLabel = p.T("groups.remove_label", "name", v.Name)
		p.Members = append(p.Members, v)
	}
	total := card.Users + card.Groups
	if n := len(card.Members); n > 0 && total > card.PerPage {
		from := (card.Page-1)*card.PerPage + 1
		p.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(total))
		if card.Page > 1 {
			p.Prev = groupHref(card.ID, card.Page-1, "")
		}
		if from+n-1 < total {
			p.Next = groupHref(card.ID, card.Page+1, "")
		}
	}
}

// memberOptions suggests the users and groups that are not members yet;
// the groups this one is in are left out, as they cannot be members.
func (h *Handler) memberOptions(r *http.Request, p *groupPage, card *core.DirGroupCard) error {
	member := map[string]bool{card.ID: true}
	for _, m := range card.Members {
		member[m.ID] = true
	}
	for _, g := range card.MemberOf {
		member[g.ID] = true
	}
	// The suggestions come from the first page of every list: a name not
	// suggested is still accepted.
	users, err := h.core.AdminUsers(r.Context(), p.who, core.UserQuery{Filter: core.FilterAll, Page: 1, PerPage: maxMemberOptions / 2})
	if err != nil {
		return err
	}
	for _, u := range users.Users {
		if !member[u.ID] {
			p.MemberOptions = append(p.MemberOptions, u.Account)
		}
	}
	groups, err := h.core.AdminDirGroups(r.Context(), p.who, core.DirGroupQuery{PerPage: maxMemberOptions / 2})
	if err != nil {
		return err
	}
	for _, g := range groups.Items {
		if !member[g.ID] {
			p.MemberOptions = append(p.MemberOptions, g.CN)
		}
	}
	sort.Strings(p.MemberOptions)
	return nil
}

// customText writes the values of a custom field.
func customText(p *panelPage, f *core.DirField, values []string) string {
	v := dirUserPage{userPage: userPage{panelPage: p}}
	return v.fieldValue(f, values)
}

// groupHistory renders the history of a group.
func groupHistory(p *panelPage, changes []core.DirChange, fields []core.DirField) []historyView {
	cat := p.Catalog()
	out := make([]historyView, 0, len(changes))
	for _, c := range changes {
		key, ok := dirChangeKeys[c.Action]
		if !ok {
			key = "dir.history.changed"
		}
		names := groupLabels(p, c.Fields, fields)
		out = append(out, historyView{Who: orDash(c.By), Account: c.By != "", ISO: ui.ISO(c.At), Time: cat.DayTime(c.At, p.Now), at: c.At,
			Text: p.T(key, "fields", strings.Join(names, ", "))})
	}
	return out
}

// groupID reads the group a form of its page is about.
func groupID(r *http.Request) (string, bool) {
	id := r.PostForm.Get("id")
	return id, id != "" && idOK(id)
}

func (h *Handler) groupMembers(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := groupID(r)
	name, remove := field(r, "member"), r.PostForm.Get("remove")
	if !idValid || len(name) > maxMemberLen || (name == "") == (remove == "") || !idOK(remove) {
		if idValid && name == "" && remove == "" {
			h.groupCard(w, r, p, id, 1, groupState{MemberError: p.T("dir.form.error.required")}, http.StatusUnprocessableEntity)
			return
		}
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !p.Operator() {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	back := groupHref(id, 1, "")
	notice := "member-removed"
	if name != "" {
		notice = "member-added"
	}
	var msg string
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirGroupMembers(r.Context(), p.who, id, name, remove)
		if msg = memberRefusal(p, err); msg != "" && name != "" {
			return core.ErrInvalid
		}
		msg = ""
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, notice))
	case invalid:
		if msg == "" {
			h.Fail(w, r, http.StatusBadRequest)
			return
		}
		h.groupCard(w, r, p, id, 1, groupState{Member: name, MemberError: msg}, http.StatusUnprocessableEntity)
	case answered:
	}
}

// memberRefusal names a refused member at the field of the form; "" for
// another error.
func memberRefusal(p *panelPage, err error) string {
	var e *core.Error
	if !errors.As(err, &e) {
		return ""
	}
	if key, ok := memberRefusals[e.Code]; ok {
		return p.T(key)
	}
	return ""
}

// memberRefusals are the messages of the refusals of a new member.
var memberRefusals = map[string]string{
	"unknown": "groups.no_member", "invalid": "groups.no_member", "ambiguous": "groups.ambiguous", "exists": "groups.in_group",
	"cycle": "groups.cycle",
}

func (h *Handler) groupDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := groupID(r)
	version, versionOK := versionField(r)
	if !idValid || !versionOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := groupHref(id, 1, "")
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer = nil
		h.groupCard(w, r, p, id, 1, groupState{Open: openDelete, CodeError: p.T("dir.code.refused")}, http.StatusForbidden)
		return
	}
	_, err := h.core.AdminDirGroupDelete(r.Context(), p.who, id, version, code)
	if err == nil {
		web.Redirect(w, withNotice(back, "group-deleted"))
		return
	}
	if msg := codeRefusal(p, err); msg != "" {
		h.groupCard(w, r, p, id, 1, groupState{Open: openDelete, CodeError: msg}, http.StatusForbidden)
		return
	}
	h.dirRefused(w, r, back, err)
}

func (h *Handler) groupRestore(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := groupID(r)
	if !idValid {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := groupHref(id, 1, "")
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirGroupRestore(r.Context(), p.who, id)
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, "group-restored"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
