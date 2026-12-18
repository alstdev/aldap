package main

// This file: the own directory of server.mode = standalone (SPEC §25,
// §29.3): dir ou|user|group list|show|add|set|move and dir ou delete
// (docs/aldapctl.md); deletion of users and groups is in dirdelete.go.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/directory"
)

// dirList mirrors api.DirList.
type dirList[T any] struct {
	Items []T `json:"items"`
	Total int `json:"total"`
}

// dirPage is the page size aldapctl reads lists with.
const dirPage = directory.MaxLimit

// listAll reads every page of a list of the own directory.
func listAll[T any](ctx context.Context, c *client, path string, q url.Values) ([]T, error) {
	var out []T
	for {
		q.Set("limit", strconv.Itoa(dirPage))
		q.Set("offset", strconv.Itoa(len(out)))
		var page dirList[T]
		if err := c.getJSON(ctx, path+"?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if len(page.Items) == 0 || len(out) >= page.Total {
			return out, nil
		}
	}
}

func (c *client) DirOUs(ctx context.Context) ([]directory.OU, error) {
	var l dirList[directory.OU]
	return l.Items, c.getJSON(ctx, "/v1/dir/ous", &l)
}

func (c *client) DirOU(ctx context.Context, id string) (directory.OU, error) {
	var v directory.OU
	return v, c.getJSON(ctx, "/v1/dir/ous/"+url.PathEscape(id), &v)
}

func (c *client) DirUser(ctx context.Context, id string) (directory.User, error) {
	var v directory.User
	return v, c.getJSON(ctx, "/v1/dir/users/"+url.PathEscape(id), &v)
}

func (c *client) DirGroup(ctx context.Context, id string) (directory.Group, error) {
	var v directory.Group
	return v, c.getJSON(ctx, "/v1/dir/groups/"+url.PathEscape(id), &v)
}

// reUUID is the form of an entryUUID.
var reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// errNoEntry and errAmbiguousEntry report a reference that names no entry
// or several.
var (
	errNoEntry        = errors.New("no such entry")
	errAmbiguousEntry = errors.New("the name matches several entries; give the DN or the entryUUID")
)

// resolveOU finds a unit by entryUUID, DN or name; "" is the root.
func resolveOU(ctx context.Context, c *client, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || reUUID.MatchString(ref) {
		return ref, nil
	}
	ous, err := c.DirOUs(ctx)
	if err != nil {
		return "", err
	}
	var ids []string
	for _, o := range ous {
		if strings.EqualFold(o.DN, ref) || (!strings.Contains(ref, "=") && strings.EqualFold(o.Name, ref)) {
			ids = append(ids, o.ID)
		}
	}
	return one(ids, "unit", ref)
}

// resolveEntry finds a user or a group not marked for deletion by
// entryUUID, DN or name (uid of a user, cn of a group). kinds lists the
// kinds to look in.
func resolveEntry(ctx context.Context, c *client, ref string, kinds ...string) (string, error) {
	return resolveEntryIn(ctx, c, ref, liveEntries, kinds...)
}

// resolveEntryIn is resolveEntry over the entries marked selects: the
// ?deleted= value of the lists. An entryUUID is taken as it is.
func resolveEntryIn(ctx context.Context, c *client, ref, marked string, kinds ...string) (string, error) {
	ref = strings.TrimSpace(ref)
	if reUUID.MatchString(ref) {
		return ref, nil
	}
	what := strings.Join(kinds, " or ")
	if ref == "" {
		return "", fmt.Errorf("%s: a name, a DN or an entryUUID is required", what)
	}
	var ids []string
	for _, kind := range kinds {
		path, param := "/v1/dir/users", "uid"
		if kind == directory.KindGroup {
			path, param = "/v1/dir/groups", "cn"
		}
		q := url.Values{"deleted": {marked}}
		if !strings.Contains(ref, "=") {
			q.Set(param, ref)
		}
		refs, err := listAll[entryRef](ctx, c, path, q)
		if err != nil {
			return "", err
		}
		for _, r := range refs {
			if q.Has(param) || strings.EqualFold(r.DN, ref) {
				ids = append(ids, r.ID)
			}
		}
	}
	return one(ids, what, ref)
}

// entryRef is what resolveEntryIn reads of a list item.
type entryRef struct {
	ID string `json:"id"`
	DN string `json:"dn"`
}

func one(ids []string, what, ref string) (string, error) {
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("%s %q: %w", what, ref, errNoEntry)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("%s %q: %w", what, ref, errAmbiguousEntry)
}

// userAttrs are the --attr names of a user and whether they take several
// values (SPEC §25.3).
var userAttrs = map[string]bool{
	"uid": false, "givenName": false, "sn": false, "cn": false, "displayName": false, "mail": false,
	"telephoneNumber": true, "mobile": true, "title": false, "departmentNumber": false, "o": false,
	"employeeNumber": false, "description": false, "preferredLanguage": false, "dateOfBirth": false, "disabled": false, "expires": false,
	"uidNumber": false, "homeDirectory": false, "loginShell": false, "sshPublicKey": true,
}

// groupAttrs and ouAttrs are the --attr names of a group and a unit.
var (
	groupAttrs = map[string]bool{"cn": false, "description": false, "gidNumber": false}
	ouAttrs    = map[string]bool{"ou": false}
)

// customFields returns the custom fields of a kind that can take values,
// by folded name; nil for a unit.
type customFields func() (map[string]string, error)

// fieldsOf reads the custom fields of kind from the API once.
func fieldsOf(ctx context.Context, c *client, kind string) customFields {
	var names map[string]string
	return func() (map[string]string, error) {
		if names != nil {
			return names, nil
		}
		var l dirList[directory.Field]
		if err := c.getJSON(ctx, "/v1/dir/fields?kind="+url.QueryEscape(kind), &l); err != nil {
			return nil, err
		}
		names = map[string]string{}
		for _, f := range l.Items {
			if f.Deleted == nil {
				names[strings.ToLower(f.Name)] = f.Name
			}
		}
		return names, nil
	}
}

// attrBody turns --attr NAME=VALUE into the fields of a request. A
// repeated attribute with several values collects them; an empty value
// clears the attribute. A name that is not built in names a custom field
// of custom: its values go to "fields", always as a list.
func attrBody(list []string, allowed map[string]bool, custom customFields) (map[string]any, error) {
	body := map[string]any{}
	for _, a := range list {
		name, value, ok := strings.Cut(a, "=")
		multi, known := allowed[name]
		if ok && !known && custom != nil {
			field, err := customName(name, allowed, custom)
			if err != nil {
				return nil, err
			}
			addFieldValue(body, field, value)
			continue
		}
		if !ok || !known {
			return nil, usagef("--attr %s: want NAME=VALUE with NAME one of: %s", name, strings.Join(sortedKeys(allowed), ", "))
		}
		switch {
		case name == "uidNumber" || name == "gidNumber":
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return nil, usagef("--attr %s: want a number", name)
			}
			body[name] = n
		case multi:
			var cur []string
			if v, ok := body[name].([]string); ok {
				cur = v
			}
			if value != "" {
				cur = append(cur, value)
			}
			body[name] = append([]string{}, cur...)
		case name == "disabled":
			b, err := strconv.ParseBool(value)
			if err != nil {
				return nil, usagef("--attr disabled: want true or false")
			}
			body[name] = b
		default:
			if _, dup := body[name]; dup {
				return nil, usagef("--attr %s: given twice", name)
			}
			body[name] = value
		}
	}
	return body, nil
}

// customName finds the custom field name, case ignored.
func customName(name string, allowed map[string]bool, custom customFields) (string, error) {
	names, err := custom()
	if err != nil {
		return "", err
	}
	if field, ok := names[strings.ToLower(name)]; ok {
		return field, nil
	}
	all := sortedKeys(allowed)
	for _, f := range names {
		all = append(all, f)
	}
	slices.Sort(all)
	return "", usagef("--attr %s: want NAME=VALUE with NAME one of: %s", name, strings.Join(all, ", "))
}

// addFieldValue adds a value of a custom field to body; an empty value
// keeps the list empty, which clears the field.
func addFieldValue(body map[string]any, field, value string) {
	fields, ok := body["fields"].(map[string][]string)
	if !ok {
		fields = map[string][]string{}
		body["fields"] = fields
	}
	cur := fields[field]
	if cur == nil {
		cur = []string{}
	}
	if value != "" {
		cur = append(cur, value)
	}
	fields[field] = cur
}

// parent reads --parent: a unit, or an empty value for the root.
func (s *session) parent(c *client, required bool) (string, bool, error) {
	if !s.given("parent") {
		if required {
			return "", false, usagef("--parent is required: a unit (name, DN or entryUUID), or an empty value for the root")
		}
		return "", false, nil
	}
	id, err := resolveOU(s.ctx(), c, s.o.parent)
	return id, true, err
}

// given reports whether a flag is on the command line.
func (s *session) given(name string) bool {
	for _, n := range s.set {
		if n == name {
			return true
		}
	}
	return false
}

// dirAdd creates an entry of path from the name, --attr, --parent and
// extra.
func (s *session) dirAdd(c *client, path, what, name, nameAttr string, allowed map[string]bool, custom customFields, extra map[string]any, out any) error {
	body, err := attrBody(s.o.attrList, allowed, custom)
	if err != nil {
		return err
	}
	if _, dup := body[nameAttr]; dup {
		return usagef("%s: the name is the argument, not --attr %s", what, nameAttr)
	}
	body[nameAttr] = name
	parent, _, err := s.parent(c, true)
	if err != nil {
		return err
	}
	body["parent"] = parent
	for k, v := range extra {
		body[k] = v
	}
	if err := s.confirm("create " + what + " " + name); err != nil {
		return err
	}
	return c.sendJSON(s.ctx(), http.MethodPost, path, body, out)
}

// dirChange sends a change of the entry id under path.
func (s *session) dirChange(c *client, path, id, action string, body map[string]any, out any) error {
	if len(body) == 0 {
		return usagef("nothing to change: give --attr, --parent or a member flag")
	}
	if err := s.confirm(action); err != nil {
		return err
	}
	return c.sendJSON(s.ctx(), http.MethodPatch, path+"/"+url.PathEscape(id), body, out)
}

func cmdDirOUList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ous, err := c.DirOUs(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(nonEmpty(ous))
	}
	if len(ous) == 0 {
		fmt.Fprintln(s.out(), "no units")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "DN\tENTRIES\tID")
	for _, o := range ous {
		fmt.Fprintf(tw, "%s\t%d\t%s\n", o.DN, o.Entries, o.ID)
	}
	return tw.Flush()
}

func cmdDirOUShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveOU(s.ctx(), c, args[0])
	if err != nil {
		return err
	}
	if id == "" {
		return usagef("dir ou show: name a unit, not the root")
	}
	o, err := c.DirOU(s.ctx(), id)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(o)
	}
	rows := [][2]string{{"dn", o.DN}, {"ou", o.Name}, {"id", o.ID}, {"parent", rootOr(o.Parent)}, {"entries", strconv.Itoa(o.Entries)}}
	return s.printEntry(o.History, rows, stamps(fmtTime(o.Created), fmtTime(o.Modified), o.Version))
}

func cmdDirOUAdd(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	var o directory.OU
	if err := s.dirAdd(c, "/v1/dir/ous", "unit", args[0], "ou", map[string]bool{}, nil, nil, &o); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "created %s (id %s)\n", o.DN, o.ID)
	return nil
}

func cmdDirOUSet(s *session, args []string) error {
	return s.dirOUChange(args[0], false)
}

func cmdDirOUMove(s *session, args []string) error {
	return s.dirOUChange(args[0], true)
}

func (s *session) dirOUChange(ref string, move bool) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveOU(s.ctx(), c, ref)
	if err != nil {
		return err
	}
	if id == "" {
		return usagef("name a unit, not the root")
	}
	body := map[string]any{}
	if move {
		p, _, err := s.parent(c, true)
		if err != nil {
			return err
		}
		body["parent"] = p
	} else if body, err = attrBody(s.o.attrList, ouAttrs, nil); err != nil {
		return err
	}
	var o directory.OU
	if err := s.dirChange(c, "/v1/dir/ous", id, "change unit "+ref, body, &o); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "%s (version %d)\n", o.DN, o.Version)
	return nil
}

func cmdDirOUDelete(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveOU(s.ctx(), c, args[0])
	if err != nil {
		return err
	}
	if id == "" {
		return usagef("dir ou delete: name a unit, not the root")
	}
	o, err := c.DirOU(s.ctx(), id)
	if err != nil {
		return err
	}
	if err := s.confirm("delete the empty unit " + o.DN + " with its history"); err != nil {
		return err
	}
	// The version read above: a unit changed since is not deleted.
	path := "/v1/dir/ous/" + url.PathEscape(id) + "?version=" + strconv.FormatInt(o.Version, 10)
	if err := c.sendJSON(s.ctx(), http.MethodDelete, path, nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "deleted %s\n", o.DN)
	return nil
}

// listQuery is the query of dir user list and dir group list.
func (s *session) listQuery(c *client) (url.Values, error) {
	q := url.Values{}
	if s.o.search != "" {
		q.Set("q", s.o.search)
	}
	if s.o.deleted {
		q.Set("deleted", markedEntries)
	}
	p, given, err := s.parent(c, false)
	if err != nil {
		return nil, err
	}
	if given {
		q.Set("parent", p)
	}
	return q, nil
}

func cmdDirUserList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	q, err := s.listQuery(c)
	if err != nil {
		return err
	}
	users, err := listAll[directory.User](s.ctx(), c, "/v1/dir/users", q)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(nonEmpty(users))
	}
	if len(users) == 0 {
		fmt.Fprintln(s.out(), "no users")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "UID\tNAME\tMAIL\tSTATE\tDN")
	for _, u := range users {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.UID, u.CN, dash(u.Mail), userState(u), u.DN)
	}
	return tw.Flush()
}

func cmdDirUserShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntryIn(s.ctx(), c, args[0], anyEntries, directory.KindUser)
	if err != nil {
		return err
	}
	u, err := c.DirUser(s.ctx(), id)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(u)
	}
	rows := [][2]string{
		{"uid", u.UID}, {"dn", u.DN}, {"id", u.ID}, {"cn", u.CN}, {"givenName", dash(u.GivenName)}, {"sn", u.SN},
		{"displayName", dash(u.DisplayName)}, {"mail", dash(u.Mail)},
		{"telephoneNumber", dash(strings.Join(u.TelephoneNumber, ", "))}, {"mobile", dash(strings.Join(u.Mobile, ", "))},
		{"title", dash(u.Title)}, {"departmentNumber", dash(u.DepartmentNumber)}, {"o", dash(u.O)},
		{"employeeNumber", dash(u.EmployeeNumber)}, {"description", dash(u.Description)}, {"preferredLanguage", dash(u.PreferredLanguage)},
		{"dateOfBirth", dash(u.DateOfBirth)}, {"state", userState(u)},
	}
	if u.Expires != nil {
		rows = append(rows, [2]string{"expires", fmtTime(*u.Expires)})
	}
	rows = append(rows, [2]string{"uidNumber", strconv.FormatInt(u.UIDNumber, 10)},
		[2]string{"homeDirectory", orTemplate(u.HomeDirectory)}, [2]string{"loginShell", orTemplate(u.LoginShell)})
	for _, k := range u.SSHPublicKey {
		rows = append(rows, [2]string{"sshPublicKey", k})
	}
	rows = append(rows, fieldRows(u.Fields)...)
	rows = append(rows, [2]string{"groups", dnList(u.Groups)})
	return s.printEntry(u.History, rows, stamps(fmtTime(u.Created), fmtTime(u.Modified), u.Version))
}

func cmdDirUserAdd(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	var u directory.User
	if err := s.dirAdd(c, "/v1/dir/users", "user", args[0], "uid", userAttrs, fieldsOf(s.ctx(), c, directory.KindUser), nil, &u); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "created %s (id %s)\n", u.DN, u.ID)
	return nil
}

func cmdDirUserSet(s *session, args []string) error {
	return s.dirUserChange(args[0], false)
}

func cmdDirUserMove(s *session, args []string) error {
	return s.dirUserChange(args[0], true)
}

func (s *session) dirUserChange(ref string, move bool) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntry(s.ctx(), c, ref, directory.KindUser)
	if err != nil {
		return err
	}
	body := map[string]any{}
	if move {
		p, _, err := s.parent(c, true)
		if err != nil {
			return err
		}
		body["parent"] = p
	} else if body, err = attrBody(s.o.attrList, userAttrs, fieldsOf(s.ctx(), c, directory.KindUser)); err != nil {
		return err
	}
	var u directory.User
	if err := s.dirChange(c, "/v1/dir/users", id, "change user "+ref, body, &u); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "%s (version %d)\n", u.DN, u.Version)
	return nil
}

func cmdDirGroupList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	q, err := s.listQuery(c)
	if err != nil {
		return err
	}
	groups, err := listAll[directory.Group](s.ctx(), c, "/v1/dir/groups", q)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(nonEmpty(groups))
	}
	if len(groups) == 0 {
		fmt.Fprintln(s.out(), "no groups")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "CN\tMEMBERS\tDN")
	for _, g := range groups {
		fmt.Fprintf(tw, "%s\t%d\t%s\n", g.CN, len(g.Members), g.DN)
	}
	return tw.Flush()
}

func cmdDirGroupShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntryIn(s.ctx(), c, args[0], anyEntries, directory.KindGroup)
	if err != nil {
		return err
	}
	g, err := c.DirGroup(s.ctx(), id)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(g)
	}
	custom := fieldRows(g.Fields)
	rows := make([][2]string, 0, 7+len(custom))
	rows = append(rows, [2]string{"cn", g.CN}, [2]string{"dn", g.DN}, [2]string{"id", g.ID}, [2]string{"description", dash(g.Description)},
		[2]string{"gidNumber", strconv.FormatInt(g.GIDNumber, 10)})
	if g.Deleted != nil {
		rows = append(rows, [2]string{"state", "marked for deletion " + fmtTime(*g.Deleted)})
	}
	rows = append(rows, custom...)
	rows = append(rows, [2]string{"members", dnList(g.Members)}, [2]string{"groups", dnList(g.Groups)})
	return s.printEntry(g.History, rows, stamps(fmtTime(g.Created), fmtTime(g.Modified), g.Version))
}

// members resolves the references of a member flag.
func (s *session) members(c *client, refs []string) ([]string, error) {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		id, err := resolveEntry(s.ctx(), c, r, directory.KindUser, directory.KindGroup)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func cmdDirGroupAdd(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ms, err := s.members(c, s.o.memberList)
	if err != nil {
		return err
	}
	var g directory.Group
	if err := s.dirAdd(c, "/v1/dir/groups", "group", args[0], "cn", groupAttrs, fieldsOf(s.ctx(), c, directory.KindGroup), map[string]any{"members": ms}, &g); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "created %s with %d members (id %s)\n", g.DN, len(g.Members), g.ID)
	return nil
}

func cmdDirGroupSet(s *session, args []string) error {
	return s.dirGroupChange(args[0], false)
}

func cmdDirGroupMove(s *session, args []string) error {
	return s.dirGroupChange(args[0], true)
}

func (s *session) dirGroupChange(ref string, move bool) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntry(s.ctx(), c, ref, directory.KindGroup)
	if err != nil {
		return err
	}
	body := map[string]any{}
	if move {
		p, _, err := s.parent(c, true)
		if err != nil {
			return err
		}
		body["parent"] = p
	} else {
		if body, err = attrBody(s.o.attrList, groupAttrs, fieldsOf(s.ctx(), c, directory.KindGroup)); err != nil {
			return err
		}
		add, err := s.members(c, s.o.memberList)
		if err != nil {
			return err
		}
		remove, err := s.members(c, s.o.removeList)
		if err != nil {
			return err
		}
		if len(add) > 0 {
			body["add_members"] = add
		}
		if len(remove) > 0 {
			body["remove_members"] = remove
		}
	}
	var g directory.Group
	if err := s.dirChange(c, "/v1/dir/groups", id, "change group "+ref, body, &g); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "%s: %d members (version %d)\n", g.DN, len(g.Members), g.Version)
	return nil
}

// userState is the state of a user: enabled, disabled or marked for
// deletion with the time.
func userState(u directory.User) string {
	if u.Deleted != nil {
		return "marked for deletion " + fmtTime(*u.Deleted)
	}
	return yesNo(u.Disabled, "disabled", "enabled")
}

// printEntry prints the rows of an entry and its history, newest first.
func (s *session) printEntry(history []directory.Change, rows ...[][2]string) error {
	tw := table(s.out())
	for _, part := range rows {
		for _, r := range part {
			fmt.Fprintf(tw, "%s\t%s\n", r[0], r[1])
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(history) == 0 {
		return nil
	}
	fmt.Fprintln(s.out(), "\nhistory (newest first):")
	tw = table(s.out())
	for _, h := range history {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", fmtTime(h.At), h.By, h.Action, dash(strings.Join(h.Fields, ", ")))
	}
	return tw.Flush()
}

func stamps(created, modified string, version int64) [][2]string {
	return [][2]string{{"created", created}, {"modified", modified}, {"version", strconv.FormatInt(version, 10)}}
}

// orTemplate shows an empty per-user value as the template it follows.
func orTemplate(v string) string {
	if v == "" {
		return "(template of [directory.posix])"
	}
	return v
}

// fieldRows are the values of custom fields, one row per value, by name.
func fieldRows(fields map[string][]string) [][2]string {
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	slices.Sort(names)
	var rows [][2]string
	for _, n := range names {
		for _, v := range fields[n] {
			rows = append(rows, [2]string{n, v})
		}
	}
	return rows
}

func rootOr(parent string) string {
	if parent == "" {
		return "(root)"
	}
	return parent
}

func dnList(refs []directory.Ref) string {
	dns := make([]string, 0, len(refs))
	for _, r := range refs {
		dns = append(dns, r.DN)
	}
	return dash(strings.Join(dns, "; "))
}

// nonEmpty makes an empty list print as [] rather than null.
func nonEmpty[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
