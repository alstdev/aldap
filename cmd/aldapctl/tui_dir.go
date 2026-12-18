package main

// This file: creating and changing users of the own directory from the
// Users tab of the TUI (SPEC §25.8, §29.3). The user is a text of
// NAME=VALUE lines opened in $EDITOR; the names are those of
// `aldapctl dir user add|set --attr`.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"aldap/internal/directory"
)

// userTextNames are the built-in names of the user text, in the order
// they are written.
var userTextNames = []string{
	"uid", "givenName", "sn", "cn", "displayName", "mail", "telephoneNumber", "mobile", "title", "departmentNumber", "o",
	"employeeNumber", "description", "preferredLanguage", "dateOfBirth", "disabled", "expires", "uidNumber", "homeDirectory", "loginShell", "sshPublicKey",
}

// newUserNames are the lines of the text of a new user.
var newUserNames = []string{"uid", "givenName", "sn", "mail", "parent"}

// userEdit is a user being created (id "") or changed in $EDITOR.
type userEdit struct {
	id      string
	version int64
	dn      string
	// orig is the text the user was opened with, before any draft.
	orig string
	// text is the draft kept after a change the API refused.
	text string
	path string
}

// userLoadedMsg carries a user read for a change (nil: a new user) and
// the custom fields of users.
type userLoadedMsg struct {
	u      *directory.User
	fields []string
	err    error
}

// DirUserFind finds the user of the own directory an account of the
// Users tab is: by uid, then by DN.
func (c *client) DirUserFind(ctx context.Context, account, dn string) (directory.User, error) {
	for _, q := range []url.Values{{"uid": {account}}, {}} {
		if !q.Has("uid") || account != "" {
			q.Set("deleted", liveEntries)
			refs, err := listAll[entryRef](ctx, c, "/v1/dir/users", q)
			if err != nil {
				return directory.User{}, err
			}
			for _, r := range refs {
				if strings.EqualFold(r.DN, dn) {
					return c.DirUser(ctx, r.ID)
				}
			}
		}
	}
	return directory.User{}, fmt.Errorf("user %q: %w", dn, errNoEntry)
}

// DirUserFields lists the custom fields of users that take values.
func (c *client) DirUserFields(ctx context.Context) ([]string, error) {
	names, err := fieldsOf(ctx, c, directory.KindUser)()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

func (c *client) DirUserAdd(ctx context.Context, body map[string]any) (directory.User, error) {
	var u directory.User
	return u, c.sendJSON(ctx, http.MethodPost, "/v1/dir/users", body, &u)
}

func (c *client) DirUserPatch(ctx context.Context, id string, body map[string]any) (directory.User, error) {
	var u directory.User
	return u, c.sendJSON(ctx, http.MethodPatch, "/v1/dir/users/"+url.PathEscape(id), body, &u)
}

func (c *client) DirOUFind(ctx context.Context, ref string) (string, error) {
	return resolveOU(ctx, c, ref)
}

// userTextHelp is the head of every user text.
const userTextHelp = `# One NAME=VALUE per line; repeat a name for several values. The text is
# the whole user: a removed line or an empty value clears the attribute.
# Lines starting with # are skipped. Save and close the editor to send it;
# close it without saving to cancel.
`

// newUserText is the text of a new user with the custom fields fields.
func newUserText(fields []string) string {
	var b strings.Builder
	b.WriteString("# New user of the own directory: uid and sn are required; parent is a\n")
	b.WriteString("# unit by name, DN or entryUUID, empty for the root of the directory.\n")
	b.WriteString("# Other names: " + strings.Join(userTextNames[3:], ", ") + ".\n")
	b.WriteString(userTextHelp)
	for _, n := range newUserNames {
		b.WriteString(n + "=\n")
	}
	for _, f := range fields {
		b.WriteString(f + "=\n")
	}
	return b.String()
}

// userText is the text of the user u with the custom fields fields.
func userText(u directory.User, fields []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# User %s.\n", u.DN)
	b.WriteString(userTextHelp)
	expires := ""
	if u.Expires != nil {
		expires = u.Expires.UTC().Format(time.RFC3339)
	}
	one := map[string]string{
		"uid": u.UID, "givenName": u.GivenName, "sn": u.SN, "cn": u.CN, "displayName": u.DisplayName, "mail": u.Mail,
		"title": u.Title, "departmentNumber": u.DepartmentNumber, "o": u.O, "employeeNumber": u.EmployeeNumber,
		"description": u.Description, "preferredLanguage": u.PreferredLanguage, "dateOfBirth": u.DateOfBirth, "disabled": strconv.FormatBool(u.Disabled),
		"expires": expires, "uidNumber": strconv.FormatInt(u.UIDNumber, 10), "homeDirectory": u.HomeDirectory, "loginShell": u.LoginShell,
	}
	many := map[string][]string{"telephoneNumber": u.TelephoneNumber, "mobile": u.Mobile, "sshPublicKey": u.SSHPublicKey}
	for _, n := range userTextNames {
		writeValues(&b, n, one[n], many[n], userAttrs[n])
	}
	for _, f := range fields {
		writeValues(&b, f, "", u.Fields[f], true)
	}
	return b.String()
}

// writeValues writes the lines of one name: one per value, or one empty.
func writeValues(b *strings.Builder, name, value string, values []string, multi bool) {
	if !multi {
		values = []string{value}
	}
	if len(values) == 0 {
		values = []string{""}
	}
	for _, v := range values {
		b.WriteString(name + "=" + v + "\n")
	}
}

// userLines reads a user text: its NAME=VALUE lines in order and the
// values by name, empty values left out.
func userLines(text string) ([]string, map[string][]string, error) {
	var lines []string
	values := map[string][]string{}
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		name, value, ok := strings.Cut(l, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" {
			return nil, nil, fmt.Errorf("line %d: want NAME=VALUE", i+1)
		}
		lines = append(lines, name+"="+value)
		if _, seen := values[name]; !seen {
			values[name] = nil
		}
		if value != "" {
			values[name] = append(values[name], value)
		}
	}
	return lines, values, nil
}

// changedLines are the --attr lines that turn the text from into to:
// every value of a name whose values differ, or an empty value for a
// name to clear.
func changedLines(from, to string) ([]string, error) {
	_, old, err := userLines(from)
	if err != nil {
		return nil, err
	}
	_, cur, err := userLines(to)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(old)+len(cur))
	for n := range old {
		names = append(names, n)
	}
	for n := range cur {
		if _, ok := old[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	var out []string
	for _, n := range names {
		if slices.Equal(old[n], cur[n]) {
			continue
		}
		if len(cur[n]) == 0 {
			out = append(out, n+"=")
			continue
		}
		for _, v := range cur[n] {
			out = append(out, n+"="+v)
		}
	}
	return out, nil
}

// loadUser reads what the editor needs: the selected user (with new
// false) and the custom fields.
func (m *model) loadUser(newUser bool) tea.Cmd {
	var sel userView
	if !newUser {
		sel = m.users[m.cursor[tabUsers]]
	}
	api := m.api
	return func() tea.Msg {
		var msg userLoadedMsg
		msg.err = m.call(func(ctx context.Context) error {
			var err error
			if msg.fields, err = api.DirUserFields(ctx); err != nil || newUser {
				return err
			}
			u, err := api.DirUserFind(ctx, sel.Account, sel.DN)
			msg.u = &u
			return err
		})
		return msg
	}
}

// userLoaded opens the editor on a user read, or on its draft when the
// user has not changed since the draft was made.
func (m *model) userLoaded(msg userLoadedMsg) tea.Cmd {
	if msg.err != nil {
		m.setErr(msg.err)
		return nil
	}
	ue := &userEdit{orig: newUserText(msg.fields)}
	if msg.u != nil {
		ue = &userEdit{id: msg.u.ID, version: msg.u.Version, dn: msg.u.DN, orig: userText(*msg.u, msg.fields)}
	}
	text := ue.orig
	if d := m.userDraft; d != nil && d.id == ue.id {
		if d.version == ue.version && d.orig == ue.orig {
			text = d.text
		} else {
			m.userDraft = nil
			m.msg = "the user changed since your text was kept; it is opened as it is now"
		}
	}
	f, err := os.CreateTemp("", "aldap-user-*.txt")
	if err != nil {
		m.setErr(err)
		return nil
	}
	_, werr := f.WriteString(text)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(f.Name()) //nolint:errcheck // cleanup
		m.setErr(err)
		return nil
	}
	ue.path = f.Name()
	m.userEditing = ue
	return m.edit(ue.path)
}

// userEdited reads the user text back, removes the file and sends what
// changed. A text the API refuses is kept for the next n or e.
func (m *model) userEdited(ue *userEdit, err error) tea.Cmd {
	b, rerr := os.ReadFile(ue.path)
	_ = os.Remove(ue.path) //nolint:errcheck // temporary file
	if err == nil {
		err = rerr
	}
	if err != nil {
		m.setErr(fmt.Errorf("editor: %w", err))
		return nil
	}
	ue.text = string(b)
	if ue.text == ue.orig {
		m.userDraft = nil
		m.msg, m.errMsg = "no changes", ""
		return nil
	}
	keep := func(m *model) { m.userDraft = ue }
	list, parent, err := m.userRequest(ue)
	if err != nil {
		keep(m)
		m.setErr(notSaved(ue, err))
		return nil
	}
	if list == nil {
		m.userDraft = nil
		m.msg, m.errMsg = "no changes", ""
		return nil
	}
	api := m.api
	return func() tea.Msg {
		var u directory.User
		err := m.call(func(ctx context.Context) error {
			custom := func() (map[string]string, error) {
				names, err := api.DirUserFields(ctx)
				out := map[string]string{}
				for _, n := range names {
					out[strings.ToLower(n)] = n
				}
				return out, err
			}
			body, err := attrBody(list, userAttrs, custom)
			if err != nil {
				return err
			}
			if ue.id != "" {
				body["version"] = ue.version
				u, err = api.DirUserPatch(ctx, ue.id, body)
				return err
			}
			if body["parent"], err = api.DirOUFind(ctx, parent); err != nil {
				return err
			}
			u, err = api.DirUserAdd(ctx, body)
			return err
		})
		var ae *apiError
		if errors.As(err, &ae) && ae.Code == "changed" {
			// The text was made from an older user: sent again it would
			// undo the change made in between.
			return actionMsg{err: errors.New("not saved: the user was changed in the meantime; e opens it as it is now"),
				failed: func(m *model) { m.userDraft = nil }}
		}
		if err != nil {
			return actionMsg{err: notSaved(ue, err), failed: keep}
		}
		text := "created " + u.DN
		if ue.id != "" {
			text = fmt.Sprintf("changed %s (version %d)", u.DN, u.Version)
		}
		return actionMsg{text: text, refresh: true, after: func(m *model) { m.userDraft = nil }}
	}
}

// userRequest turns the edited text into --attr lines: all the values of
// a new user with its parent, or what changed of a user (nil: nothing).
func (m *model) userRequest(ue *userEdit) ([]string, string, error) {
	if ue.id != "" {
		list, err := changedLines(ue.orig, ue.text)
		return list, "", err
	}
	lines, values, err := userLines(ue.text)
	if err != nil {
		return nil, "", err
	}
	if _, ok := values["parent"]; !ok {
		return nil, "", errors.New("parent: the line is required; an empty value is the root of the directory")
	}
	if len(values["parent"]) > 1 {
		return nil, "", errors.New("parent: given twice")
	}
	parent := strings.Join(values["parent"], "")
	list := make([]string, 0, len(lines))
	for _, l := range lines {
		if name, value, _ := strings.Cut(l, "="); name != "parent" && value != "" {
			list = append(list, l)
		}
	}
	return list, parent, nil
}

// notSaved reports a refused text, which n or e opens again.
func notSaved(ue *userEdit, err error) error {
	k := "e"
	if ue.id == "" {
		k = "n"
	}
	return fmt.Errorf("not saved (%s opens your text again): %w", k, err)
}
