package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"aldap/internal/directory"
)

// The own directory of the fake: kate.king is a user of it, leo.lane is
// not.
func (f *fakeTUI) DirUserFind(_ context.Context, account, dn string) (directory.User, error) {
	f.record("dir find " + account)
	if account != "kate.king" {
		return directory.User{}, fmt.Errorf("user %q: %w", dn, errNoEntry)
	}
	return directory.User{ID: "6f1c2a9e-0000-4000-8000-000000000001", Version: 3, DN: dn, UID: account, SN: "King", CN: "Kate King",
		Mail: "kate.king@example.org", TelephoneNumber: []string{"+1 555 0100"}, UIDNumber: 10001, Fields: map[string][]string{"room": {"12"}}}, nil
}

func (f *fakeTUI) DirUserFields(context.Context) ([]string, error) { return []string{"room"}, nil }

func (f *fakeTUI) DirUserAdd(_ context.Context, body map[string]any) (directory.User, error) {
	f.record("dir add " + jsonText(body))
	if err := f.takeDirErr(); err != nil {
		return directory.User{}, err
	}
	return directory.User{ID: "6f1c2a9e-0000-4000-8000-000000000002", Version: 1, DN: "uid=nina,ou=people,dc=example,dc=org"}, nil
}

func (f *fakeTUI) DirUserPatch(_ context.Context, id string, body map[string]any) (directory.User, error) {
	f.record("dir patch " + id + " " + jsonText(body))
	if err := f.takeDirErr(); err != nil {
		return directory.User{}, err
	}
	return directory.User{ID: id, Version: 4, DN: "uid=kate.king,ou=people,dc=example,dc=org"}, nil
}

func (f *fakeTUI) DirOUFind(_ context.Context, ref string) (string, error) {
	f.record("dir ou " + ref)
	return "ou-" + ref, nil
}

func (f *fakeTUI) takeDirErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.dirErr
	f.dirErr = nil
	return err
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// editWith makes the editor of the TUI replace the text with change(old)
// and records what it was opened with and the mode of the file.
func (e *tuiEnv) editWith(change func(old string) string) *string {
	opened := new(string)
	e.m.edit = func(path string) tea.Cmd {
		return func() tea.Msg {
			fi, err := os.Stat(path)
			if err != nil || fi.Mode().Perm() != 0o600 {
				return editorDoneMsg{fmt.Errorf("user file %v: %w", fi, err)}
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return editorDoneMsg{err}
			}
			*opened = string(b)
			return editorDoneMsg{os.WriteFile(path, []byte(change(string(b))), 0o600)}
		}
	}
	return opened
}

// lastCall is the last call the fake recorded.
func (e *tuiEnv) lastCall() string {
	calls := e.api.callList()
	if len(calls) == 0 {
		return ""
	}
	return calls[len(calls)-1]
}

// TestTUI_UsersNewAndEdit: n creates a user and e changes one in
// $EDITOR; only what changed is sent, with the version read; a text the
// API refuses is kept for the next n or e, and the file is removed.
func TestTUI_UsersNewAndEdit(t *testing.T) {
	e := newTUI(t, 100, 30)
	e.press("8")

	// n: a new user; lines left empty are not sent.
	opened := e.editWith(func(old string) string {
		return strings.NewReplacer("uid=\n", "uid=nina\n", "sn=\n", "sn=North\n", "parent=\n", "parent=people\n", "room=\n", "room=7\n").Replace(old)
	})
	e.press("n")
	for _, want := range []string{"uid=\n", "sn=\n", "parent=\n", "room=\n", "a removed line or an empty value clears"} {
		if !strings.Contains(*opened, want) {
			t.Errorf("new user text lacks %q:\n%s", want, *opened)
		}
	}
	if got := e.lastCall(); got != `dir add {"fields":{"room":["7"]},"parent":"ou-people","sn":"North","uid":"nina"}` {
		t.Errorf("add: %s", got)
	}
	if v := e.view(); !strings.Contains(v, "created uid=nina,ou=people,dc=example,dc=org") {
		t.Errorf("view after add:\n%s", v)
	}

	// e: kate.king as she is; the mail changes, the phone is removed.
	opened = e.editWith(func(old string) string {
		old = strings.Replace(old, "mail=kate.king@example.org\n", "mail=kate@example.org\n", 1)
		return strings.Replace(old, "telephoneNumber=+1 555 0100\n", "", 1)
	})
	e.press("e")
	for _, want := range []string{"# User CN=Kate King", "uid=kate.king\n", "telephoneNumber=+1 555 0100\n", "disabled=false\n", "uidNumber=10001\n", "room=12\n", "mobile=\n"} {
		if !strings.Contains(*opened, want) {
			t.Errorf("user text lacks %q:\n%s", want, *opened)
		}
	}
	if got := e.lastCall(); got != `dir patch 6f1c2a9e-0000-4000-8000-000000000001 {"mail":"kate@example.org","telephoneNumber":[],"version":3}` {
		t.Errorf("patch: %s", got)
	}
	if v := e.view(); !strings.Contains(v, "changed uid=kate.king,ou=people,dc=example,dc=org (version 4)") {
		t.Errorf("view after patch:\n%s", v)
	}

	// The text as it was: nothing is sent.
	calls := len(e.api.callList())
	e.editWith(func(old string) string { return old })
	e.press("e")
	if n := len(e.api.callList()); n != calls+1 || !strings.Contains(e.view(), "no changes") {
		t.Errorf("unchanged text: calls %v\n%s", e.api.callList()[calls:], e.view())
	}

	// Refused: the text is kept and opened again by e.
	e.api.dirErr = errors.New("API: mail: another user has this mail address (exists, HTTP 409)")
	e.editWith(func(old string) string { return strings.Replace(old, "title=\n", "title=Lead\n", 1) })
	e.press("e")
	if v := e.view(); !strings.Contains(v, "not saved (e opens your text again): API: mail: another user") || e.m.userDraft == nil {
		t.Fatalf("refused change:\n%s", v)
	}
	opened = e.editWith(func(old string) string { return old })
	e.press("e")
	if !strings.Contains(*opened, "title=Lead\n") || !strings.Contains(e.lastCall(), `"title":"Lead"`) || e.m.userDraft != nil {
		t.Errorf("draft not reopened: %q\n%s", e.lastCall(), *opened)
	}

	// A line without "=" and a new user without its parent line.
	e.editWith(func(old string) string { return old + "just words\n" })
	e.press("e")
	if v := e.view(); !strings.Contains(v, "want NAME=VALUE") || e.m.userDraft == nil {
		t.Errorf("bad line:\n%s", v)
	}
	e.m.userDraft = nil
	e.editWith(func(old string) string {
		return strings.Replace(strings.Replace(old, "parent=\n", "", 1), "uid=\n", "uid=omar\n", 1)
	})
	e.press("n")
	if v := e.view(); !strings.Contains(v, "parent: the line is required") {
		t.Errorf("no parent:\n%s", v)
	}

	// leo.lane is not in the own directory: the error is shown.
	e.m.userDraft = nil
	e.press("down", "e")
	if v := e.view(); !strings.Contains(v, "no such entry") || e.m.userEditing != nil {
		t.Errorf("e on an account outside the own directory:\n%s", v)
	}
	e.checkFits(100, 30, "users")
}

// TestChangedLines: only names whose values differ are sent, removed
// names and empty values clear.
func TestChangedLines(t *testing.T) {
	from := "# c\nuid=a\nmail=a@example.org\nmobile=1\nmobile=2\ntitle=\n"
	for _, tc := range []struct {
		name, to string
		want     []string
	}{
		{"same", from, nil},
		{"comments only", "uid=a\nmail=a@example.org\nmobile=1\nmobile=2\n# new\n", nil},
		{"one value of several", "uid=a\nmail=a@example.org\nmobile=2\ntitle=\n", []string{"mobile=2"}},
		{"cleared and removed", "uid=a\nmail=\ntitle=Boss\n", []string{"mail=", "mobile=", "title=Boss"}},
		{"new name", from + "room=5\n", []string{"room=5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := changedLines(from, tc.to)
			if err != nil || strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestTUI_UsersOwnDirectory drives n and e of the Users tab through the
// real client and API over the own directory: the user is created and
// changed, and a change made in between is not overwritten.
func TestTUI_UsersOwnDirectory(t *testing.T) {
	r := newDirAPI(t)
	c, err := newClient(connOpts{url: r.url, tokenFile: tokenFile(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.sendJSON(ctx, "POST", "/v1/dir/fields", map[string]any{"name": "room", "kind": "user", "type": "string",
		"labels": map[string]string{"en": "Room", "uk": "Кімната"}}, nil); err != nil {
		t.Fatal(err)
	}
	e := &tuiEnv{t: t, m: newModel(ctx, c, tuiOptions{now: func() time.Time { return fixedNow }})}
	e.m.tab = tabUsers
	e.editWith(func(old string) string {
		return strings.NewReplacer("uid=\n", "uid=nina\n", "sn=\n", "sn=North\n", "parent=\n", "parent=people\n", "room=\n", "room=B-7\n").Replace(old)
	})
	// This API has no store, so the refresh after a change reports that
	// the accounts are not available: the API is checked instead.
	e.press("n")
	const dn = "uid=nina,ou=people,dc=example,dc=org"
	u, err := c.DirUserFind(ctx, "nina", dn)
	if err != nil || u.SN != "North" || u.Fields["room"][0] != "B-7" {
		t.Fatalf("created user: %+v %v", u, err)
	}

	// e: the mail is set and the room cleared; the rest stays.
	e.m.users = []userView{{Account: "nina", DN: dn}}
	e.editWith(func(old string) string {
		return strings.NewReplacer("mail=\n", "mail=nina@example.org\n", "room=B-7\n", "").Replace(old)
	})
	e.press("e")
	if got, err := c.DirUser(ctx, u.ID); err != nil || got.Mail != "nina@example.org" || len(got.Fields["room"]) != 0 || got.SN != "North" || got.Version != u.Version+1 {
		t.Fatalf("changed user: %+v %v\n%s", got, err, e.view())
	}

	// A change made while the editor is open is not overwritten.
	e.m.users = []userView{{Account: "nina", DN: dn}}
	e.editWith(func(old string) string {
		if err := c.sendJSON(ctx, "PATCH", "/v1/dir/users/"+u.ID, map[string]any{"title": "Lead"}, nil); err != nil {
			t.Error(err)
		}
		return strings.Replace(old, "title=\n", "title=Chief\n", 1)
	})
	e.press("e")
	if v := e.view(); !strings.Contains(v, "not saved: the user was changed in the meantime") || e.m.userDraft != nil {
		t.Errorf("a change in between:\n%s", v)
	}
	if got, _ := c.DirUser(ctx, u.ID); got.Title != "Lead" {
		t.Errorf("title = %q, want the change made in between", got.Title)
	}
	e.m.users = []userView{{Account: "nina", DN: dn}}
	opened := e.editWith(func(old string) string { return old })
	e.press("e")
	if strings.Contains(*opened, "title=Chief") || !strings.Contains(*opened, "title=Lead") {
		t.Errorf("the kept text was opened over a newer user:\n%s", *opened)
	}
}
