package admin

import (
	"errors"
	"fmt"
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

// Paths of the pages and forms of the own directory (standalone, SPEC
// §25.8).
const (
	pathDir         = "/directory"
	pathDirUnitNew  = "/directory/units"
	pathDirUnitSet  = "/directory/units/change"
	pathDirUnitDel  = "/directory/units/delete"
	pathDirBulk     = "/directory/bulk"
	pathDirBulkRun  = "/directory/bulk/run"
	pathDirUser     = "/directory/user"
	pathDirUserNew  = "/directory/user/new"
	pathDirUserEdit = "/directory/user/edit"
	// pathDirUserChanges is the page of the changes of a user.
	pathDirUserChanges = "/directory/user/changes"
	pathDirDelete      = "/directory/user/delete"
	pathDirRestore     = "/directory/user/restore"
	pathDirAccess      = "/directory/user/access"
	pathDirGroups      = "/directory/user/groups"
	pathDirKeys        = "/directory/user/keys"
	pathDirKeyDel      = "/directory/user/keys/remove"
)

const (
	// dirPerPage is the size of a page of the entries of a unit.
	dirPerPage = 50
	// maxIDLen bounds an entryUUID in an address or a form.
	maxIDLen = 64
	// slot stands for a value a page shows apart from the text around it.
	slot = "\x00"
)

// Forms of the directory page shown open.
const (
	openRename = "rename"
	openNew    = "new"
	openDelete = "delete"
	openKey    = "key"
)

func (h *Handler) dirRoutes() {
	h.mux.HandleFunc("GET "+pathDir, h.directory)
	h.mux.HandleFunc("POST "+pathDirUnitNew, h.unitCreate)
	h.mux.HandleFunc("POST "+pathDirUnitSet, h.unitChange)
	h.mux.HandleFunc("POST "+pathDirUnitDel, h.unitDelete)
	h.mux.HandleFunc("POST "+pathDirBulk, h.bulkCheck)
	h.mux.HandleFunc("POST "+pathDirBulkRun, h.bulkRun)
	h.mux.HandleFunc("GET "+pathDirUser, h.dirUser)
	h.mux.HandleFunc("GET "+pathDirUserNew, h.userNewForm)
	h.mux.HandleFunc("POST "+pathDirUserNew, h.userCreate)
	h.mux.HandleFunc("GET "+pathDirUserEdit, h.userEditForm)
	h.mux.HandleFunc("POST "+pathDirUserEdit, h.userSave)
	h.mux.HandleFunc("GET "+pathDirUserChanges, h.dirUserChanges)
	h.mux.HandleFunc("POST "+pathDirDelete, h.userDelete)
	h.mux.HandleFunc("POST "+pathDirRestore, h.userRestore)
	h.mux.HandleFunc("POST "+pathDirAccess, h.userAccess)
	h.mux.HandleFunc("POST "+pathDirGroups, h.userGroups)
	h.mux.HandleFunc("POST "+pathDirKeys, h.keyAdd)
	h.mux.HandleFunc("POST "+pathDirKeyDel, h.keyRemove)
}

// Standalone reports the mode with the own directory: its pages exist in
// it only.
func (p *panelPage) Standalone() bool { return p.Mode == core.ModeStandalone }

// timerView is the countdown of the header.
type timerView struct {
	Before, Time, After string
	// Left is the number of seconds left, for the script.
	Left int
}

// startTimer shows how long a deletion or a mass action needs no 2FA
// code.
func (p *panelPage) startTimer() {
	if !p.Standalone() || p.sess.ConfirmUntil == nil {
		return
	}
	left := int(p.sess.ConfirmUntil.Sub(p.Now) / time.Second)
	if left < 1 {
		return
	}
	before, after := around(p.T("top.confirm_left", "time", slot))
	p.Timer = &timerView{Before: before, After: after, Left: left, Time: fmt.Sprintf("%d:%02d", left/60, left%60)}
}

// CodeNeeded reports that a deletion or a mass action asks for a 2FA
// code: the last check is older than the confirmation window.
func (p *panelPage) CodeNeeded() bool { return p.Timer == nil }

// around splits a text at the slot of its value.
func around(text string) (before, after string) {
	before, after, _ = strings.Cut(text, slot)
	return before, after
}

// splitView is a text with a value set apart: a link, a name in another
// font.
type splitView struct {
	Before, Value, After string
	Href                 string
}

// splitOf fills the slot of a text with a value set apart.
func splitOf(text, value, href string) *splitView {
	before, after := around(text)
	return &splitView{Before: before, Value: value, After: after, Href: href}
}

// dirPanel starts a page of the own directory: outside standalone the
// page does not exist.
func (h *Handler) dirPanel(w http.ResponseWriter, r *http.Request) (*panelPage, bool) {
	p, ok := h.panel(w, r, "dir.title")
	if ok && !p.Standalone() {
		h.Fail(w, r, http.StatusNotFound)
		return nil, false
	}
	return p, ok
}

// dirAction starts a form of the own directory.
func (h *Handler) dirAction(w http.ResponseWriter, r *http.Request) (*panelPage, bool) {
	p, ok := h.action(w, r, "dir.title")
	if ok && !p.Standalone() {
		h.Fail(w, r, http.StatusNotFound)
		return nil, false
	}
	return p, ok
}

// idOK reports an entryUUID the pages may name: "" is the top level.
func idOK(id string) bool { return len(id) <= maxIDLen && !strings.ContainsAny(id, "/?#") }

// crumb is one step of the path above a page.
type crumb struct{ Href, Text string }

// option is one choice of a list.
type option struct {
	Value, Text string
	Selected    bool
}

// unitInfo is a unit with its place in the tree.
type unitInfo struct {
	ou       core.DirOU
	parent   *unitInfo
	children []*unitInfo
}

// dirTree is the tree of the units under the base DN.
type dirTree struct {
	info  core.DirInfo
	byID  map[string]*unitInfo
	roots []*unitInfo
}

// tree reads the settings and the units of the own directory.
func (h *Handler) tree(r *http.Request, p *panelPage) (*dirTree, error) {
	info, err := h.core.AdminDirInfo(r.Context(), p.who)
	if err != nil {
		return nil, err
	}
	ous, err := h.core.AdminDirOUs(r.Context(), p.who)
	if err != nil {
		return nil, err
	}
	t := &dirTree{info: info, byID: make(map[string]*unitInfo, len(ous))}
	for i := range ous {
		t.byID[ous[i].ID] = &unitInfo{ou: ous[i]}
	}
	for i := range ous {
		u := t.byID[ous[i].ID]
		if parent, ok := t.byID[u.ou.Parent]; ok && u.ou.Parent != "" {
			u.parent = parent
			parent.children = append(parent.children, u)
		} else {
			t.roots = append(t.roots, u)
		}
	}
	byName := func(list []*unitInfo) {
		sort.Slice(list, func(i, j int) bool {
			a, b := strings.ToLower(list[i].ou.Name), strings.ToLower(list[j].ou.Name)
			if a != b {
				return a < b
			}
			return list[i].ou.ID < list[j].ou.ID
		})
	}
	byName(t.roots)
	for _, u := range t.byID {
		byName(u.children)
	}
	return t, nil
}

// path names a unit by the names above it: "dc=example,dc=org / people";
// "" is the top level.
func (t *dirTree) path(id string) string {
	var names []string
	for u := t.byID[id]; u != nil; u = u.parent {
		names = append(names, u.ou.Name)
	}
	parts := []string{t.info.BaseDN}
	for i := len(names) - 1; i >= 0; i-- {
		parts = append(parts, names[i])
	}
	return strings.Join(parts, " / ")
}

// dn is the DN of a unit; "" is the base DN.
func (t *dirTree) dn(id string) string {
	if u, ok := t.byID[id]; ok {
		return u.ou.DN
	}
	return t.info.BaseDN
}

// under reports a unit that is id itself or lies in it.
func (t *dirTree) under(unit, id string) bool {
	for u := t.byID[unit]; u != nil; u = u.parent {
		if u.ou.ID == id {
			return true
		}
	}
	return false
}

// inside counts the entries a unit holds at every depth, its units
// included.
func (t *dirTree) inside(u *unitInfo) int {
	n := u.ou.Entries
	for _, c := range u.children {
		n += 1 + t.inside(c)
	}
	return n
}

// walk visits the units in the order of the tree.
func (t *dirTree) walk(visit func(u *unitInfo)) {
	var each func(list []*unitInfo)
	each = func(list []*unitInfo) {
		for _, u := range list {
			visit(u)
			each(u.children)
		}
	}
	each(t.roots)
}

// places lists the units an entry may be placed in, by their paths;
// skip leaves out a unit with everything in it.
func (t *dirTree) places(selected, skip, topText string) []option {
	out := []option{{Value: "", Text: topText, Selected: selected == ""}}
	t.walk(func(u *unitInfo) {
		if skip != "" && t.under(u.ou.ID, skip) {
			return
		}
		out = append(out, option{Value: u.ou.ID, Text: t.path(u.ou.ID), Selected: u.ou.ID == selected})
	})
	return out
}

// crumbs is the path above a page of the unit id: the base DN and the
// units above, each a link; with last, the unit itself is a link too.
func (t *dirTree) crumbs(id string, last bool) []crumb {
	var chain []*unitInfo
	for u := t.byID[id]; u != nil; u = u.parent {
		chain = append(chain, u)
	}
	out := []crumb{{Href: pathDir, Text: t.info.BaseDN}}
	for i := len(chain) - 1; i >= 0; i-- {
		c := crumb{Href: dirHref(chain[i].ou.ID, "", 1, ""), Text: chain[i].ou.Name}
		if i == 0 && !last {
			c.Href = ""
		}
		out = append(out, c)
	}
	return out
}

// pageCrumbs is the path above a page of the directory that is not the
// page of a unit: «Directory», then the units above.
func (t *dirTree) pageCrumbs(p *panelPage, unit string) []crumb {
	rest := t.crumbs(unit, true)[1:]
	out := make([]crumb, 0, len(rest)+1)
	out = append(out, crumb{Href: pathDir, Text: p.T("dir.title")})
	return append(out, rest...)
}

// unitNode is a unit of the tree on the page.
type unitNode struct {
	Name, Href, Count string
	Current           bool
	Children          []unitNode
}

func (t *dirTree) nodes(p *panelPage, list []*unitInfo, current string) []unitNode {
	out := make([]unitNode, 0, len(list))
	for _, u := range list {
		out = append(out, unitNode{Name: u.ou.Name, Href: dirHref(u.ou.ID, "", 1, ""), Count: p.Num(u.ou.Entries),
			Current: u.ou.ID == current, Children: t.nodes(p, u.children, current)})
	}
	return out
}

// dirHref writes the address of the page of a unit; the defaults are
// left out.
func dirHref(unit, show string, page int, open string) string {
	v := url.Values{}
	if unit != "" {
		v.Set("unit", unit)
	}
	if show != "" && show != core.ShowAll {
		v.Set("show", show)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if open != "" {
		v.Set("open", open)
	}
	if len(v) == 0 {
		return pathDir
	}
	return pathDir + "?" + v.Encode()
}

// dirUserHref writes the address of the card of a user of the own
// directory.
func dirUserHref(id string) string {
	return pathDirUser + "?" + url.Values{"id": {id}}.Encode()
}

// dirQuery is the address of the page of a unit.
type dirQuery struct {
	Unit, Show, Open string
	Page             int
}

var showKeys = []struct{ value, key string }{
	{core.ShowAll, "dir.filter.all"}, {core.ShowUsers, "dir.filter.users"},
	{core.ShowGroups, "dir.filter.groups"}, {core.ShowMarked, "dir.filter.marked"},
}

// readDirQuery reads the address of the page of a unit; false for one
// the pages never link.
func readDirQuery(in url.Values) (dirQuery, bool) {
	q := dirQuery{Unit: in.Get("unit"), Show: in.Get("show"), Open: in.Get("open"), Page: 1}
	if !idOK(q.Unit) {
		return q, false
	}
	known := q.Show == ""
	for _, s := range showKeys {
		known = known || s.value == q.Show
	}
	if !known {
		return q, false
	}
	if q.Show == "" {
		q.Show = core.ShowAll
	}
	switch q.Open {
	case "", openRename, openNew, openDelete:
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

// entryView is one row of the entries of a unit.
type entryView struct {
	ID string
	// Group marks a group: its name is in another font.
	Group       bool
	Name        string
	Sub         string
	Href        string
	Kind        string
	State       *ui.Chip
	StateNote   string
	Changed     string
	ChangedISO  string
	Selectable  bool
	SelectLabel string
	OpenLabel   string
}

// unitState is what a form adds to the page of a unit: the values and
// the refusals.
type unitState struct {
	Open string
	// Name and Parent are the values of the forms of a unit.
	Name, Parent string
	NameError    string
	PlaceError   string
	CodeError    string
	// Error is the message above the content.
	Problem string
}

// dirPage is the data of the page of a unit (SPEC §25.8).
type dirPage struct {
	*panelPage
	unitState
	Base        string
	RootCurrent bool
	Units       []unitNode
	Crumbs      []crumb
	Heading     string
	DN          string
	Unit        string
	// Rev is the version of the unit a form changes.
	Rev  int64
	Root bool
	// Href is the address of the page without a form open.
	Href       string
	NewUser    string
	NewGroup   string
	RenameHref string
	NewHref    string
	DeleteHref string
	// Empty marks a unit that can be deleted.
	Empty bool
	// UnitParent is the unit above, where a deletion leads.
	UnitParent string
	Places     []option
	DNWarning  string
	Confirm    string
	Filters    []filterView
	Show       string
	Page       int
	Entries    []entryView
	None       string
	// Select shows the column of the checkboxes and the mass actions.
	Select bool
	Range  string
	Prev   string
	Next   string
}

func (h *Handler) directory(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	q, ok := readDirQuery(r.URL.Query())
	if !ok {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.dirPage(w, r, p, q, unitState{Open: q.Open}, http.StatusOK)
}

// dirPage writes the page of a unit.
func (h *Handler) dirPage(w http.ResponseWriter, r *http.Request, base *panelPage, q dirQuery, st unitState, status int) {
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	unit, known := t.byID[q.Unit]
	if q.Unit != "" && !known {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	list, err := h.core.AdminDirEntries(r.Context(), base.who, core.DirEntryQuery{Parent: q.Unit, Show: q.Show, Page: q.Page, PerPage: dirPerPage})
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := dirPage{panelPage: base, unitState: st, Base: t.info.BaseDN, RootCurrent: q.Unit == "", Units: t.nodes(base, t.roots, q.Unit),
		Crumbs: t.crumbs(q.Unit, false), Heading: t.info.BaseDN, DN: t.info.BaseDN, Unit: q.Unit, Root: q.Unit == "",
		Href: dirHref(q.Unit, q.Show, q.Page, ""), Show: q.Show, Page: q.Page, Select: base.Operator()}
	if st.Problem != "" {
		p.Error = st.Problem
	}
	p.unit(t, unit, st)
	p.list(list, q)
	h.render.Render(w, status, "directory", p)
}

// unit fills what the page says about its unit and the forms an
// administrator opened on it.
func (p *dirPage) unit(t *dirTree, unit *unitInfo, st unitState) {
	known := unit != nil
	if known {
		p.Heading, p.DN, p.Rev = unit.ou.Name, unit.ou.DN, unit.ou.Version
		p.Title = unit.ou.Name + " · " + p.T("brand.name")
		p.Empty = unit.ou.Entries == 0 && len(unit.children) == 0
		p.UnitParent = unit.ou.Parent
	}
	if p.Operator() {
		p.NewUser = pathDirUserNew + "?" + url.Values{"unit": {p.Unit}}.Encode()
	}
	if p.Admin() {
		p.NewGroup = groupNewHref(p.Unit)
		p.NewHref = dirHref(p.Unit, p.Show, p.Page, openNew)
		if known {
			p.RenameHref = dirHref(p.Unit, p.Show, p.Page, openRename)
			p.DeleteHref = dirHref(p.Unit, p.Show, p.Page, openDelete)
		}
	}
	switch {
	case !p.Admin() || (!known && p.Open != openNew) || (p.Open == openDelete && !p.Empty):
		p.Open = ""
	case p.Open == openRename:
		if st.Name == "" && st.NameError == "" {
			p.Name, p.Parent = unit.ou.Name, unit.ou.Parent
		}
		p.Places = t.places(p.Parent, p.Unit, p.T("dir.top_level", "base", t.info.BaseDN))
		p.DNWarning = p.T("dir.unit.dn_warning", "n", t.inside(unit))
	case p.Open == openDelete:
		p.Confirm = p.T("dir.unit.delete_confirm", "name", unit.ou.Name)
	}
}

// list fills the filters, the entries and the pages of the list.
func (p *dirPage) list(list core.DirEntries, q dirQuery) {
	cat := p.Catalog()
	counts := map[string]int{core.ShowAll: list.Counts.All, core.ShowUsers: list.Counts.Users, core.ShowGroups: list.Counts.Groups, core.ShowMarked: list.Counts.Marked}
	for _, s := range showKeys {
		p.Filters = append(p.Filters, filterView{Href: dirHref(q.Unit, s.value, 1, ""),
			Label: p.T("users.filter.count", "name", p.T(s.key), "n", p.Num(counts[s.value])), Current: s.value == q.Show})
	}
	for _, e := range list.Items {
		p.Entries = append(p.Entries, p.entry(cat, e))
	}
	p.None = p.T("dir.none")
	if q.Show == core.ShowMarked {
		p.None = p.T("dir.none_marked")
	}
	if n := len(list.Items); n > 0 {
		from := (list.Page-1)*list.PerPage + 1
		p.Range = p.T("users.range", "from", p.Num(from), "to", p.Num(from+n-1), "total", p.Num(list.Total))
		if list.Page > 1 {
			p.Prev = dirHref(q.Unit, q.Show, list.Page-1, "")
		}
		if from+n-1 < list.Total {
			p.Next = dirHref(q.Unit, q.Show, list.Page+1, "")
		}
	}
}

// entry renders one user or group of a unit.
func (p *dirPage) entry(cat *ui.Catalog, e core.DirEntry) entryView {
	v := entryView{ID: e.ID, Name: e.Name, Kind: p.T("dir.kind.group"), Group: e.Kind == core.DirKindGroup}
	v.Changed, v.ChangedISO = cat.Day(e.Modified, p.Now), ui.ISO(e.Modified)
	if sameDay(e.Modified, p.Now) {
		v.Changed = cat.DayTime(e.Modified, p.Now)
	}
	if v.Group {
		v.Sub, v.Href, v.OpenLabel = e.Title, groupHref(e.ID, 1, ""), p.T("users.open_label", "name", e.Name)
		return v
	}
	v.Kind, v.Href, v.Sub = p.T("dir.kind.user"), dirUserHref(e.ID), e.Name
	if e.Title != "" {
		v.Name = e.Title
	}
	chip := dirChip(cat, e.Deleted != nil, e.Disabled, e.Expires, p.Now)
	v.State = &chip
	if e.Deleted == nil && e.Expires != nil && e.Expires.After(p.Now) {
		v.StateNote = p.T("dir.state.until", "date", cat.DayYear(*e.Expires))
	}
	v.Selectable = p.Select && e.Deleted == nil
	v.SelectLabel = p.T("dir.select_label", "name", v.Name)
	v.OpenLabel = p.T("users.open_label", "name", v.Name)
	return v
}

// dirChip says whether a user of the own directory can sign in.
func dirChip(cat *ui.Catalog, deleted, disabled bool, expires *time.Time, now time.Time) ui.Chip {
	switch {
	case deleted:
		return ui.Chip{Kind: "bad", Icon: "trash", Text: cat.T("dir.state.marked")}
	case disabled:
		return ui.Chip{Text: cat.T("dir.state.disabled")}
	case expires != nil && !expires.After(now):
		return ui.Chip{Icon: "clock", Text: cat.T("dir.state.expired")}
	}
	return ui.Chip{Kind: "ok", Text: cat.T("dir.state.active")}
}

// unitForm reads the address the page of a unit returns to from the
// hidden fields of its forms.
func unitForm(r *http.Request) (dirQuery, bool) {
	return readDirQuery(url.Values{"unit": {r.PostForm.Get("unit")}, "show": {r.PostForm.Get("show")}, "page": {r.PostForm.Get("page")}})
}

// unitName reads the name of a unit from a form.
func unitName(r *http.Request) (string, bool) {
	name := field(r, "name")
	return name, len(name) <= 256
}

// unitRefusal turns a refusal of the core about a unit into the message
// of the form; false for a refusal the form does not explain.
func unitRefusal(p *panelPage, err error, st *unitState) bool {
	var e *core.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case "exists":
		st.NameError = p.T("dir.unit.exists")
	case "invalid":
		if e.Field == "parent" {
			st.PlaceError = p.T("dir.unit.cycle")
		} else {
			st.NameError = p.T("dir.unit.invalid")
		}
	case "cycle":
		st.PlaceError = p.T("dir.unit.cycle")
	case "in_use":
		st.Problem = p.T("dir.unit.in_use", "names", strings.Join(e.Profiles, ", "))
	case "not_empty":
		st.Problem = p.T("dir.unit.not_empty")
	default:
		return false
	}
	return true
}

func (h *Handler) unitCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	q, ok := unitForm(r)
	name, nameOK := unitName(r)
	if !ok || !nameOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	st := unitState{Open: openNew, Name: name}
	if name == "" {
		st.NameError = p.T("dir.form.error.required")
		h.dirPage(w, r, p, q, st, http.StatusUnprocessableEntity)
		return
	}
	var created core.DirOU
	switch h.run(w, r, p, dirHref(q.Unit, q.Show, q.Page, ""), func() error {
		var err error
		created, err = h.core.AdminDirOUCreate(r.Context(), p.who, core.DirOUInput{Name: &name, Parent: &q.Unit})
		if unitRefusal(p, err, &st) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(dirHref(created.ID, "", 1, ""), "unit-created"))
	case invalid:
		if st.NameError == "" && st.PlaceError == "" && st.Problem == "" {
			st.NameError = p.T("dir.unit.invalid")
		}
		h.dirPage(w, r, p, q, st, http.StatusUnprocessableEntity)
	case answered:
	}
}

// versionField reads the version of an entry a form changes.
func versionField(r *http.Request) (*int64, bool) {
	n, err := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)
	if err != nil || n < 0 {
		return nil, false
	}
	return &n, true
}

func (h *Handler) unitChange(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	q, ok := unitForm(r)
	name, nameOK := unitName(r)
	version, versionOK := versionField(r)
	parent := r.PostForm.Get("parent")
	if !ok || q.Unit == "" || !nameOK || !versionOK || !idOK(parent) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	st := unitState{Open: openRename, Name: name, Parent: parent}
	if name == "" {
		st.NameError = p.T("dir.form.error.required")
		h.dirPage(w, r, p, q, st, http.StatusUnprocessableEntity)
		return
	}
	back := dirHref(q.Unit, q.Show, q.Page, "")
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirOUUpdate(r.Context(), p.who, q.Unit, core.DirOUInput{Name: &name, Parent: &parent, Version: version})
		if unitRefusal(p, err, &st) {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, "unit-changed"))
	case invalid:
		if st.NameError == "" && st.PlaceError == "" && st.Problem == "" {
			st.NameError = p.T("dir.unit.invalid")
		}
		h.dirPage(w, r, p, q, st, http.StatusUnprocessableEntity)
	case answered:
	}
}

// codeField reads the 2FA code a confirmation carries; "" when the form
// has none. ok is false for a value that is not six digits: the core is
// not asked, where a wrong code counts as a failed sign-in.
func codeField(r *http.Request) (code string, ok bool) {
	code = strings.TrimSpace(r.PostForm.Get("code"))
	return code, code == "" || codeLooksValid(code)
}

// codeRefusal names the refusal of the 2FA code of a confirmation; ""
// for another error.
func codeRefusal(p *panelPage, err error) string {
	switch {
	case errors.Is(err, core.ErrCodeRequired):
		p.Timer = nil
		return p.T("dir.code.expired")
	case errors.Is(err, core.ErrCode):
		p.Timer = nil
		return p.T("dir.code.refused")
	}
	return ""
}

func (h *Handler) unitDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	q, ok := unitForm(r)
	version, versionOK := versionField(r)
	if !ok || q.Unit == "" || !versionOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	parent := r.PostForm.Get("parent")
	if !idOK(parent) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	st := unitState{Open: openDelete}
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer, st.CodeError = nil, p.T("dir.code.refused")
		h.dirPage(w, r, p, q, st, http.StatusForbidden)
		return
	}
	err := h.core.AdminDirOUDelete(r.Context(), p.who, q.Unit, version, code)
	if err == nil {
		web.Redirect(w, withNotice(dirHref(parent, "", 1, ""), "unit-deleted"))
		return
	}
	if msg := codeRefusal(p, err); msg != "" {
		st.CodeError = msg
		h.dirPage(w, r, p, q, st, http.StatusForbidden)
		return
	}
	if unitRefusal(p, err, &st) {
		st.Open = ""
		h.dirPage(w, r, p, q, st, http.StatusConflict)
		return
	}
	h.dirRefused(w, r, dirHref(q.Unit, q.Show, q.Page, ""), err)
}

// dirRefused answers the refusals every form of the directory shares.
func (h *Handler) dirRefused(w http.ResponseWriter, r *http.Request, back string, err error) {
	switch {
	case errors.Is(err, core.ErrForbidden):
		h.Fail(w, r, http.StatusForbidden)
	case errors.Is(err, core.ErrRole):
		h.failRole(w, r)
	case errors.Is(err, core.ErrInvalid):
		h.Fail(w, r, http.StatusBadRequest)
	case errors.Is(err, core.ErrConflict), errors.Is(err, core.ErrNotFound):
		web.Redirect(w, withNotice(back, "changed"))
	default:
		h.refused(w, r, err)
	}
}

// bulkUserView is one user of a mass action.
type bulkUserView struct {
	Name, UID, Unit string
}

// bulkPage asks to confirm a mass action with its list (SPEC §25.9).
type bulkPage struct {
	*panelPage
	Crumbs    []crumb
	Heading   string
	Title2    string
	Text      string
	Hold      string
	Unchanged string
	Users     []bulkUserView
	Action    string
	IDs       []string
	Confirm   string
	Submit    string
	Back      string
	Delete    bool
	CodeError string
	// Query is the page of the unit the action started on.
	Query dirQuery
}

// bulkKeys are the texts of the confirmation of each mass action.
var bulkKeys = map[string]struct{ title, ask, run, check, unchanged string }{
	core.BulkDelete: {"dir.bulk.title_delete", "dir.bulk.ask_delete", "dir.bulk.run_delete", "dir.bulk.check_delete",
		"dir.bulk.unchanged_delete"},
	core.BulkDisable: {"dir.bulk.title_disable", "dir.bulk.ask_disable", "dir.bulk.run_disable", "dir.bulk.check_disable",
		"dir.bulk.unchanged_disable"},
}

// bulkActionOK reports a mass action the role allows.
func bulkActionOK(p *panelPage, action string) bool {
	return (action == core.BulkDisable && p.Operator()) || (action == core.BulkDelete && p.Admin())
}

// bulkIDs reads the selected users of a mass action.
func bulkIDs(r *http.Request) ([]string, bool) {
	ids := r.PostForm["ids"]
	if len(ids) > dirPerPage {
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || !idOK(id) {
			return nil, false
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, true
}

func (h *Handler) bulkCheck(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	q, qOK := unitForm(r)
	ids, idsOK := bulkIDs(r)
	action := r.PostForm.Get("action")
	if !qOK || !idsOK || (action != core.BulkDisable && action != core.BulkDelete) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !bulkActionOK(p, action) {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	if len(ids) == 0 {
		h.dirPage(w, r, p, q, unitState{Problem: p.T("dir.bulk.none")}, http.StatusUnprocessableEntity)
		return
	}
	check, err := h.core.AdminDirBulkCheck(r.Context(), p.who, action, ids)
	if err != nil {
		h.dirRefused(w, r, dirHref(q.Unit, q.Show, q.Page, ""), err)
		return
	}
	h.bulkPage(w, r, p, q, check, "", "", http.StatusOK)
}

// bulkPage writes the confirmation of a mass action; with nobody to
// change, the page of the unit says so.
func (h *Handler) bulkPage(w http.ResponseWriter, r *http.Request, base *panelPage, q dirQuery, check core.DirBulkCheck, problem, codeError string, status int) {
	back := dirHref(q.Unit, q.Show, q.Page, "")
	if len(check.Users) == 0 {
		web.Redirect(w, withNotice(back, "nothing-"+check.Action))
		return
	}
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := bulkPage{panelPage: base, Crumbs: t.pageCrumbs(base, q.Unit), Action: check.Action, Confirm: check.Confirm, Back: back,
		Delete: check.Action == core.BulkDelete, Query: q, CodeError: codeError}
	p.Error = problem
	keys := bulkKeys[core.BulkDisable]
	if p.Delete {
		keys = bulkKeys[core.BulkDelete]
	}
	n := len(check.Users)
	p.Crumbs = append(p.Crumbs, crumb{Text: p.T(keys.title)})
	p.Heading, p.Submit = p.N(keys.ask, n), p.N(keys.run, n)
	p.Title = p.Heading + " · " + p.T("brand.name")
	p.Title2, p.Hold = p.T(keys.check), p.T("dir.bulk.hold")
	p.Text = p.T("dir.bulk.disable_text")
	if p.Delete {
		p.Text = p.T("dir.bulk.delete_text", "days", t.info.GraceDays)
	}
	for _, u := range check.Users {
		p.Users = append(p.Users, bulkUserView{Name: u.Name, UID: u.UID, Unit: t.path(u.Parent)})
		p.IDs = append(p.IDs, u.ID)
	}
	if len(check.Unchanged) > 0 {
		names := make([]string, 0, len(check.Unchanged))
		for _, u := range check.Unchanged {
			names = append(names, u.UID)
		}
		p.Unchanged = p.T(keys.unchanged, "names", strings.Join(names, ", "))
	}
	h.render.Render(w, status, "dir_bulk", p)
}

func (h *Handler) bulkRun(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	q, qOK := unitForm(r)
	ids, idsOK := bulkIDs(r)
	action, confirm := r.PostForm.Get("action"), r.PostForm.Get("confirm")
	if !qOK || !idsOK || len(ids) == 0 || confirm == "" || len(confirm) > 512 || (action != core.BulkDisable && action != core.BulkDelete) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if !bulkActionOK(p, action) {
		h.Fail(w, r, http.StatusForbidden)
		return
	}
	back := dirHref(q.Unit, q.Show, q.Page, "")
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer = nil
		h.bulkAgain(w, r, p, q, action, ids, p.T("dir.code.refused"))
		return
	}
	_, err := h.core.AdminDirBulk(r.Context(), p.who, action, ids, confirm, code)
	var e *core.Error
	msg := codeRefusal(p, err)
	switch {
	case err == nil:
		web.Redirect(w, withNotice(back, "bulk-"+action))
	case msg != "":
		h.bulkAgain(w, r, p, q, action, ids, msg)
	case errors.As(err, &e) && e.Code == "confirm" && e.Check != nil:
		h.bulkPage(w, r, p, q, *e.Check, p.T("dir.bulk.changed"), "", http.StatusConflict)
	default:
		h.dirRefused(w, r, back, err)
	}
}

// bulkAgain shows the confirmation of a mass action again, with a fresh
// check of its list and the refusal of its code.
func (h *Handler) bulkAgain(w http.ResponseWriter, r *http.Request, p *panelPage, q dirQuery, action string, ids []string, codeError string) {
	check, err := h.core.AdminDirBulkCheck(r.Context(), p.who, action, ids)
	if err != nil {
		h.dirRefused(w, r, dirHref(q.Unit, q.Show, q.Page, ""), err)
		return
	}
	h.bulkPage(w, r, p, q, check, "", codeError, http.StatusForbidden)
}
