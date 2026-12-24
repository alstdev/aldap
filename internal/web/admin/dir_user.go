package admin

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

const (
	// maxKeyLen bounds a public SSH key in a form.
	maxKeyLen = 16 << 10
	// maxGroupOptions bounds the names the field of a group suggests.
	maxGroupOptions = 200
)

// dirCardState is what a form adds to the card of a user of the own
// directory: the values and the refusals.
type dirCardState struct {
	Key, KeyError     string
	Group, GroupError string
	CodeError         string
}

// detailView is one value of the card.
type detailView struct {
	Label, Value string
	Mono         bool
}

// groupView is a group of a user.
type groupView struct {
	ID, Name, Note, Href, RemoveLabel string
}

// sshKeyView is an SSH key of a user.
type sshKeyView struct {
	Index       int
	Type        string
	Comment     string
	Fingerprint string
	Added       string
	RemoveLabel string
}

// dirUserPage is the data of the card of a user of the own directory.
type dirUserPage struct {
	userPage
	// ChangesHref is the page of the data before and after its changes,
	// for an administrator.
	ChangesHref string
	dirCardState
	ID string
	// Rev is the version of the user a form changes.
	Rev     int64
	Crumbs  []crumb
	Chip    ui.Chip
	Deleted bool
	// Marked says who marked the user for deletion and when.
	Marked string
	// DirState is the state in the directory, DirUntil its end date.
	DirState string
	DirUntil string
	// HasAccount reports the account of the panel: a user marked for
	// deletion has none until restored.
	HasAccount   bool
	Disabled     bool
	Details      []detailView
	EditHref     string
	Groups       []groupView
	GroupsLine   string
	Nested       string
	GroupOptions []string
	ShowKeys     bool
	Keys         []sshKeyView
	Linux        []detailView
	DeleteText   string
	Confirm      string
}

// dirCardOpen are the forms of the card shown open.
var dirCardOpen = map[string]bool{openBlock: true, openApp: true, openKey: true, openDelete: true, openAppPasswords: true, openRequire: true}

func (h *Handler) dirUser(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirPanel(w, r)
	if !ok {
		return
	}
	in := r.URL.Query()
	id, open := in.Get("id"), in.Get("open")
	logN, logOK := logPage(in)
	profile, kind, profileOK := cardProfile(in, open)
	if id == "" || !idOK(id) || (open != "" && !dirCardOpen[open]) || !logOK || !profileOK {
		h.Fail(w, r, http.StatusNotFound)
		return
	}
	h.dirCard(w, r, p, id, cardState{Open: open, LogPage: logN, Profile: profile, RequireKind: kind}, dirCardState{}, http.StatusOK)
}

// rdnValue returns the value of the first part of a DN: developers for
// cn=developers,ou=groups,dc=example,dc=org.
func rdnValue(dn string) string {
	first := dn
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			first = dn[:i]
			break
		}
	}
	_, value, _ := strings.Cut(first, "=")
	return strings.ReplaceAll(value, `\`, "")
}

// keyTypes are the texts of the types of SSH keys, by the type without the
// OpenSSH suffix of the security-key types.
var keyTypes = map[string]string{
	"ssh-ed25519": "dir.key.ed25519", "ssh-rsa": "dir.key.rsa",
	"ecdsa-sha2-nistp256": "dir.key.ecdsa", "ecdsa-sha2-nistp384": "dir.key.ecdsa", "ecdsa-sha2-nistp521": "dir.key.ecdsa",
	"sk-ssh-ed25519": "dir.key.sk_ed25519", "sk-ecdsa-sha2-nistp256": "dir.key.sk_ecdsa",
}

// dirCard writes the card of a user of the own directory.
func (h *Handler) dirCard(w http.ResponseWriter, r *http.Request, base *panelPage, id string, st cardState, ds dirCardState, status int) {
	card, err := h.core.AdminDirUser(r.Context(), base.who, id)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	t, err := h.tree(r, base)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	fields, err := h.core.AdminDirFields(r.Context(), base.who, core.DirKindUser)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	groups, err := h.core.AdminDirGroups(r.Context(), base.who, core.DirGroupQuery{PerPage: maxGroupOptions})
	if err != nil {
		h.refused(w, r, err)
		return
	}
	u := &card.DirUser
	href := dirUserHref(u.ID)
	p := dirUserPage{userPage: userPage{panelPage: base, cardState: st, Name: userTitle(u), Sub: u.UID, DN: u.DN, Href: href},
		dirCardState: ds, ID: u.ID, Rev: u.Version, Deleted: u.Deleted != nil, Disabled: u.Disabled, HasAccount: card.Account != nil}
	p.Title = p.Name + " · " + p.T("brand.name")
	for i := range p.Nav {
		p.Nav[i].Current = p.Nav[i].Href == pathDir
	}
	p.Crumbs = append(t.pageCrumbs(base, u.Parent), crumb{Text: p.Name})
	p.state(&card)
	if p.Admin() {
		p.ChangesHref = dirUserChangesHref(u.ID)
	}
	if card.Account != nil {
		h.console(r, &p.userPage, card.Account)
	}
	if p.Deleted {
		p.Open = ""
		p.Marked = p.markedText(u)
	} else {
		if p.Operator() && (card.Account == nil || !card.Account.Restricted) {
			p.EditHref = formHref(u.ID)
		}
		if p.Open == openDelete && !p.Admin() || p.Open == openKey && !p.Operator() {
			p.Open = ""
		}
	}
	p.requireConfirm()
	p.Details = p.details(t, u, fields)
	p.groups(u, card.GroupInfo, card.Nested, groups.Items)
	p.ShowKeys = t.info.Posix.Enabled || len(u.SSHKeys) > 0
	p.keys(u.SSHKeys)
	if t.info.Posix.Enabled {
		p.Linux = p.linux(t.info.Posix, u, card.PrimaryGID)
	}
	p.DeleteText = p.T("dir.card.delete_text", "days", t.info.GraceDays)
	p.Confirm = p.T("dir.card.delete_confirm", "name", p.Name)
	p.History = mergeHistory(p.History, p.dirHistory(u.History, fields))
	h.cardLog(r, &p.userPage, u.UID, href, st.LogPage, fields)
	h.render.Render(w, status, "dir_user", p)
}

// state fills whether the user can sign in: in the directory and here.
func (p *dirUserPage) state(card *core.DirUserCard) {
	u, cat := &card.DirUser, p.Catalog()
	p.Chip = dirChip(cat, p.Deleted, u.Disabled, u.Expires, p.Now)
	p.DirState = p.T("user.directory.enabled")
	if u.Disabled {
		p.DirState = p.T("dir.state.disabled")
	} else if u.Expires != nil && !u.Expires.After(p.Now) {
		p.DirState = p.T("dir.state.expired")
	}
	if u.Expires != nil && u.Expires.After(p.Now) {
		p.DirUntil = p.T("dir.card.valid_until", "date", cat.DayYear(*u.Expires))
	}
	if card.Account != nil {
		p.account(card.Account)
		if p.Blocked {
			p.Chip = accessChip(cat, &card.Account.User, p.Now)
		}
	}
}

// keys lists the SSH keys of the user.
func (p *dirUserPage) keys(keys []core.DirSSHKey) {
	cat := p.Catalog()
	for i, k := range keys {
		v := sshKeyView{Index: i, Type: k.Type, Comment: k.Comment, Fingerprint: k.Fingerprint}
		if key, ok := keyTypes[strings.SplitN(k.Type, "@", 2)[0]]; ok {
			v.Type = p.T(key)
		}
		if k.Added != nil {
			v.Added = p.T("dir.card.key_added", "date", cat.Day(*k.Added, p.Now))
		}
		name := k.Comment
		if name == "" {
			name = k.Fingerprint
		}
		v.RemoveLabel = p.T("dir.card.remove_key", "name", name)
		p.Keys = append(p.Keys, v)
	}
}

// userTitle is the name a page shows for a user: the display name, else
// the full name, else the user name.
func userTitle(u *core.DirUser) string {
	switch {
	case u.DisplayName != "":
		return u.DisplayName
	case u.CN != "":
		return u.CN
	}
	return u.UID
}

// markedText says who marked a user for deletion and when.
func (p *dirUserPage) markedText(u *core.DirUser) string {
	by, at := "—", *u.Deleted
	for _, c := range u.History {
		if c.Action == core.ChangeDelete && !c.At.Before(at.Add(-time.Minute)) {
			by, at = c.By, c.At
		}
	}
	cat := p.Catalog()
	when := p.T("dir.card.marked_day", "day", cat.DayTime(at, p.Now))
	if sameDay(at, p.Now) {
		when = p.T("dir.card.marked_today", "time", cat.Clock(at))
	}
	return p.T("dir.card.marked_text", "by", by, "when", when)
}

// fieldLabel is the label of a custom field in the language of the page.
func fieldLabel(lang string, f *core.DirField) string {
	label := f.Labels.EN
	if lang == ui.LangUK && f.Labels.UK != "" {
		label = f.Labels.UK
	}
	if label == "" {
		label = f.Name
	}
	return label
}

// birthDate is a date of birth (YYYY-MM-DD) as the card shows it.
func (p *panelPage) birthDate(v string) string {
	t, err := time.Parse(time.DateOnly, v)
	if err != nil {
		return orDash(v)
	}
	return p.Catalog().DayYear(t)
}

// details lists the values of a user the card shows.
func (p *dirUserPage) details(t *dirTree, u *core.DirUser, fields []core.DirField) []detailView {
	out := []detailView{
		{Label: p.T("dir.card.dn"), Value: u.DN, Mono: true},
		{Label: p.T("dir.card.unit"), Value: t.path(u.Parent)},
		{Label: p.T("dir.form.mail"), Value: orDash(u.Mail), Mono: u.Mail != ""},
		{Label: p.T("dir.form.given"), Value: orDash(u.GivenName)},
		{Label: p.T("dir.form.sn"), Value: orDash(u.SN)},
		{Label: p.T("dir.form.display"), Value: orDash(u.DisplayName)},
		{Label: p.T("dir.form.dob"), Value: p.birthDate(u.DateOfBirth)},
		{Label: p.T("dir.form.phones"), Value: orDash(strings.Join(u.TelephoneNumber, ", "))},
		{Label: p.T("dir.form.mobiles"), Value: orDash(strings.Join(u.Mobile, ", "))},
		{Label: p.T("dir.form.title"), Value: orDash(u.Title)},
		{Label: p.T("dir.form.dept"), Value: orDash(u.DepartmentNumber)},
		{Label: p.T("dir.form.org"), Value: orDash(u.O)},
		{Label: p.T("dir.form.emp"), Value: orDash(u.EmployeeNumber)},
		{Label: p.T("dir.form.lang"), Value: orDash(u.PreferredLanguage)},
		{Label: p.T("dir.form.descr"), Value: orDash(u.Description)},
	}
	for i := range fields {
		f := &fields[i]
		if f.Deleted != nil {
			continue
		}
		out = append(out, detailView{Label: fieldLabel(p.Lang, f), Value: p.fieldValue(f, u.Fields[f.Name])})
	}
	return out
}

// fieldValue writes the values of a custom field.
func (p *panelPage) fieldValue(f *core.DirField, values []string) string {
	cat := p.Catalog()
	shown := make([]string, 0, len(values))
	for _, v := range values {
		switch f.Type {
		case core.FieldBoolean:
			if strings.EqualFold(v, "TRUE") {
				v = p.T("dir.card.yes")
			} else {
				v = p.T("dir.card.no")
			}
		case core.FieldDate:
			if d, err := time.ParseInLocation(dateLayout, v, time.Local); err == nil {
				v = cat.Day(d, p.Now)
			}
		}
		shown = append(shown, v)
	}
	if len(shown) == 0 && f.Type == core.FieldBoolean {
		return p.T("dir.card.no")
	}
	return orDash(strings.Join(shown, ", "))
}

// groups lists the groups of a user with their descriptions, and the
// names the field of a new group suggests.
func (p *dirUserPage) groups(u *core.DirUser, info []core.DirGroupBrief, nested []core.DirRef, all []core.DirGroupItem) {
	byID := make(map[string]core.DirGroupBrief, len(info))
	for _, g := range info {
		byID[g.ID] = g
	}
	member := map[string]bool{}
	names := make([]string, 0, len(u.Groups))
	for _, g := range u.Groups {
		v := groupView{ID: g.ID, Name: rdnValue(g.DN), Href: groupHref(g.ID, 1, "")}
		if brief, ok := byID[g.ID]; ok {
			v.Name, v.Note = brief.CN, brief.Description
		}
		v.RemoveLabel = p.T("dir.card.remove_group", "name", v.Name)
		member[g.ID] = true
		names = append(names, v.Name)
		p.Groups = append(p.Groups, v)
	}
	also := make([]string, 0, len(nested))
	for _, g := range nested {
		also = append(also, rdnValue(g.DN))
	}
	if len(also) > 0 {
		p.Nested = p.T("dir.card.nested", "names", strings.Join(also, ", "))
	}
	if p.Deleted && len(names) > 0 {
		p.GroupsLine = p.T("dir.card.groups_list", "names", strings.Join(names, ", "))
		if len(also) > 0 {
			p.GroupsLine = p.T("dir.card.groups_list_nested", "names", strings.Join(names, ", "), "nested", strings.Join(also, ", "))
		}
	}
	for i := range all {
		if len(p.GroupOptions) == maxGroupOptions {
			break
		}
		if g := &all[i]; !member[g.ID] && g.Deleted == nil {
			p.GroupOptions = append(p.GroupOptions, g.CN)
		}
	}
	sort.Strings(p.GroupOptions)
}

// linux lists the Linux values of a user; empty ones follow the
// templates of the configuration.
func (p *dirUserPage) linux(posix core.DirPosix, u *core.DirUser, gid int64) []detailView {
	home, shell := u.HomeDirectory, u.LoginShell
	if home == "" {
		home = strings.ReplaceAll(posix.Home, "{uid}", u.UID)
	}
	if shell == "" {
		shell = posix.Shell
	}
	return []detailView{
		{Label: p.T("dir.form.uidn"), Value: strconv.FormatInt(u.UIDNumber, 10)},
		{Label: p.T("dir.card.gid"), Value: p.T("dir.card.gid_value", "gid", strconv.FormatInt(gid, 10), "group", posix.PrimaryGroup)},
		{Label: p.T("dir.form.home"), Value: home, Mono: true},
		{Label: p.T("dir.form.shell"), Value: shell, Mono: true},
	}
}

// attrKeys are the labels of the attributes a history names.
var attrKeys = map[string]string{
	"uid": "dir.form.uid", "parent": "dir.form.unit", "mail": "dir.form.mail", "givenName": "dir.form.given",
	"sn": "dir.form.sn", "cn": "dir.form.cn", "displayName": "dir.form.display", "telephoneNumber": "dir.form.phones",
	"mobile": "dir.form.mobiles", "title": "dir.form.title", "departmentNumber": "dir.form.dept", "o": "dir.form.org",
	"employeeNumber": "dir.form.emp", "preferredLanguage": "dir.form.lang", "description": "dir.form.descr", "dateOfBirth": "dir.form.dob",
	"disabled": "dir.form.state", "expires": "dir.form.until", "uidNumber": "dir.form.uidn",
	"homeDirectory": "dir.form.home", "loginShell": "dir.form.shell", "sshPublicKey": "dir.history.keys",
	"member": "dir.history.groups",
}

// attrLabels names attributes in the language of the page.
func attrLabels(p *panelPage, attrs []string, fields []core.DirField) []string {
	custom := make(map[string]*core.DirField, len(fields))
	for i := range fields {
		custom[strings.ToLower(fields[i].Name)] = &fields[i]
	}
	out := make([]string, 0, len(attrs))
	seen := map[string]bool{}
	for _, a := range attrs {
		label := a
		if key, ok := attrKeys[a]; ok {
			label = p.T(key)
		} else if f, ok := custom[strings.ToLower(a)]; ok {
			label = fieldLabel(p.Lang, f)
		}
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	return out
}

// changeKeys are the texts of the records of the history of an entry.
var dirChangeKeys = map[string]string{
	core.ChangeCreate: "dir.history.created", core.ChangeEnable: "dir.history.enabled", core.ChangeDisable: "dir.history.disabled",
	core.ChangeDelete: "dir.history.deleted", core.ChangeRestore: "dir.history.restored",
	core.ChangeUpdate: "dir.history.changed", core.ChangeMove: "dir.history.moved", core.ChangeRename: "dir.history.renamed",
}

// dirHistory renders the history of an entry of the own directory.
func (p *dirUserPage) dirHistory(changes []core.DirChange, fields []core.DirField) []historyView {
	cat := p.Catalog()
	out := make([]historyView, 0, len(changes))
	for _, c := range changes {
		key, ok := dirChangeKeys[c.Action]
		if !ok {
			key = "dir.history.changed"
		}
		v := historyView{Who: orDash(c.By), Account: c.By != "", ISO: ui.ISO(c.At), Time: cat.DayTime(c.At, p.Now), at: c.At,
			Text: p.T(key, "fields", strings.Join(attrLabels(p.panelPage, c.Fields, fields), ", "))}
		out = append(out, v)
	}
	return out
}

// mergeHistory joins two histories, the newest first.
func mergeHistory(a, b []historyView) []historyView {
	out := append(append([]historyView(nil), a...), b...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].at.After(out[j].at) })
	return out
}

// cardForm reads the user a form of a card is about.
func cardForm(r *http.Request) (string, bool) {
	id := r.PostForm.Get("id")
	return id, id != "" && idOK(id)
}

func (h *Handler) userAccess(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	version, versionOK := versionField(r)
	state := r.PostForm.Get("state")
	if !idValid || !versionOK || (state != "enabled" && state != "disabled") {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	disabled := state == "disabled"
	back := dirUserHref(id)
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirUserUpdate(r.Context(), p.who, id, core.DirUserInput{Disabled: &disabled, Version: version})
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, state))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) userDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	version, versionOK := versionField(r)
	if !idValid || !versionOK {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := dirUserHref(id)
	code, codeOK := codeField(r)
	if !codeOK {
		p.Timer = nil
		h.dirCard(w, r, p, id, cardState{Open: openDelete}, dirCardState{CodeError: p.T("dir.code.refused")}, http.StatusForbidden)
		return
	}
	_, err := h.core.AdminDirUserDelete(r.Context(), p.who, id, version, code)
	if err == nil {
		web.Redirect(w, withNotice(back, "user-deleted"))
		return
	}
	if msg := codeRefusal(p, err); msg != "" {
		h.dirCard(w, r, p, id, cardState{Open: openDelete}, dirCardState{CodeError: msg}, http.StatusForbidden)
		return
	}
	h.dirRefused(w, r, back, err)
}

func (h *Handler) userRestore(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	if !idValid {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := dirUserHref(id)
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirUserRestore(r.Context(), p.who, id)
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, "user-restored"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) userGroups(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	name, leave := field(r, "group"), r.PostForm.Get("leave")
	if !idValid || len(name) > 256 || (name == "") == (leave == "") || !idOK(leave) {
		if idValid && name == "" && leave == "" {
			h.dirCard(w, r, p, id, cardState{}, dirCardState{GroupError: p.T("dir.form.error.required")}, http.StatusUnprocessableEntity)
			return
		}
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := dirUserHref(id)
	notice, join := "group-removed", ""
	if name != "" {
		notice = "group-added"
		found, err := h.core.AdminDirGroups(r.Context(), p.who, core.DirGroupQuery{Name: name})
		if err != nil {
			h.refused(w, r, err)
			return
		}
		if len(found.Items) != 1 || found.Items[0].Deleted != nil {
			h.dirCard(w, r, p, id, cardState{}, dirCardState{Group: name, GroupError: p.T("dir.card.no_group")}, http.StatusUnprocessableEntity)
			return
		}
		join = found.Items[0].ID
	}
	var refusedGroup bool
	switch h.run(w, r, p, back, func() error {
		_, err := h.core.AdminDirUserGroups(r.Context(), p.who, id, join, leave)
		var e *core.Error
		if errors.As(err, &e) && e.Code == "exists" {
			refusedGroup = true
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, notice))
	case invalid:
		msg := p.T("dir.card.no_group")
		if refusedGroup {
			msg = p.T("dir.card.in_group")
		}
		h.dirCard(w, r, p, id, cardState{}, dirCardState{Group: name, GroupError: msg}, http.StatusUnprocessableEntity)
	case answered:
	}
}

func (h *Handler) keyAdd(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	version, versionOK := versionField(r)
	key := field(r, "key")
	if !idValid || !versionOK || len(key) > maxKeyLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	refuse := func() {
		h.dirCard(w, r, p, id, cardState{Open: openKey}, dirCardState{Key: key, KeyError: p.T("dir.card.key_error")}, http.StatusUnprocessableEntity)
	}
	if key == "" || strings.ContainsAny(key, "\r\n") {
		refuse()
		return
	}
	back := dirUserHref(id)
	switch h.run(w, r, p, back, func() error {
		card, err := h.core.AdminDirUser(r.Context(), p.who, id)
		if err != nil {
			return err
		}
		keys := append(append([]string(nil), card.SSHPublicKey...), key)
		_, err = h.core.AdminDirUserUpdate(r.Context(), p.who, id, core.DirUserInput{SSHPublicKey: &keys, Version: version})
		var e *core.Error
		if errors.As(err, &e) && e.Code == "exists" {
			return core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, "key-added"))
	case invalid:
		refuse()
	case answered:
	}
}

func (h *Handler) keyRemove(w http.ResponseWriter, r *http.Request) {
	p, ok := h.dirAction(w, r)
	if !ok {
		return
	}
	id, idValid := cardForm(r)
	version, versionOK := versionField(r)
	index, err := strconv.Atoi(r.PostForm.Get("index"))
	fp := r.PostForm.Get("fingerprint")
	if !idValid || !versionOK || err != nil || index < 0 || index >= 64 || fp == "" || len(fp) > 128 {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	back := dirUserHref(id)
	switch h.run(w, r, p, back, func() error {
		card, err := h.core.AdminDirUser(r.Context(), p.who, id)
		if err != nil {
			return err
		}
		// The key is named by its place and its fingerprint: a list that
		// changed in between is shown again.
		if len(card.SSHKeys) != len(card.SSHPublicKey) || index >= len(card.SSHKeys) || card.SSHKeys[index].Fingerprint != fp {
			return core.ErrConflict
		}
		keys := append(append([]string(nil), card.SSHPublicKey[:index]...), card.SSHPublicKey[index+1:]...)
		_, err = h.core.AdminDirUserUpdate(r.Context(), p.who, id, core.DirUserInput{SSHPublicKey: &keys, Version: version})
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(back, "key-removed"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
