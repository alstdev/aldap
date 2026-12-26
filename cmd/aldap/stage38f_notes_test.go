package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
)

// TestStage38f_LastKey: the last copy tells the key the records of an
// account have in the store: by the scheme it was read with, also when it
// was read while the records moved, before this change or during it.
func TestStage38f_LastKey(t *testing.T) {
	const dn = "uid=bob,ou=people,dc=example,dc=org"
	id, former := dirstate.IDKey("b"), dirstate.IDKey("1")
	for name, tt := range map[string]struct {
		a    dirstate.Account
		keys dirstate.KeyScheme
		from string
		want string
	}{
		"read by the former scheme":         {dirstate.Account{DN: dn, ID: "b"}, dirstate.KeyScheme{Attr: "uid", Entries: true}, "uid", id},
		"by the former one, still moving":   {dirstate.Account{DN: dn, ID: "b", PrevKey: former}, dirstate.KeyScheme{Attr: "uid", Moving: true, From: "employeeNumber", Entries: true}, "uid", id},
		"by the DN":                         {dirstate.Account{DN: dn}, dirstate.KeyScheme{Entries: true}, "", dirstate.AccountKey("", dn)},
		"by the new scheme":                 {dirstate.Account{DN: dn, ID: "b", PrevKey: former}, dirstate.KeyScheme{Attr: "uid", Moving: true, From: "employeeNumber", Entries: true}, "employeeNumber", former},
		"by the new scheme, value gone":     {dirstate.Account{DN: dn, ID: "b", FormerUnknown: true, LastKey: former}, dirstate.KeyScheme{Attr: "uid", Moving: true, From: "employeeNumber", Entries: true}, "employeeNumber", former},
		"by the former scheme, value gone":  {dirstate.Account{DN: dn, NoID: true, LastKey: former}, dirstate.KeyScheme{Attr: "employeeNumber", Entries: true}, "employeeNumber", former},
		"by the former scheme, never one":   {dirstate.Account{DN: dn, NoID: true}, dirstate.KeyScheme{Attr: "employeeNumber", Entries: true}, "employeeNumber", ""},
		"by another scheme":                 {dirstate.Account{DN: dn, ID: "b"}, dirstate.KeyScheme{Attr: "uid", Entries: true}, "employeeNumber", ""},
		"of a former version":               {dirstate.Account{DN: dn, ID: "b"}, dirstate.KeyScheme{}, "uid", id},
		"of a former version, while moving": {dirstate.Account{DN: dn, ID: "b", PrevKey: former}, dirstate.KeyScheme{}, "employeeNumber", former},
	} {
		if got := lastKey(&tt.a, tt.keys, tt.from); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// TestStage38f_EntryNotes: the notes are read from the keys of the settings
// alone, others are left out.
func TestStage38f_EntryNotes(t *testing.T) {
	const dn = "uid=bob,ou=people,dc=example,dc=org"
	var n entryNotes
	entry := dirstate.EntryID("u")
	n.load([]string{noteKey("k1", entry), noteKey("k2", entry), noteKey("k3", dirstate.AccountKey("", dn)), "entrynote/", "entrynote/k4", "entrynote//m", "keyattr/x/y"})
	if got := slices.Sorted(slices.Values(n.all())); !slices.Equal(got, []string{"k1", "k2", "k3"}) {
		t.Errorf("record keys %q", got)
	}
	if got := n.of(&dirstate.Account{DN: dn, Entry: entry}); !slices.Equal(got, []string{"k1", "k2", "k3"}) {
		t.Errorf("the keys of the entry %q", got)
	}
	if got := n.of(&dirstate.Account{DN: dn, GUID: "g", Entry: entry}); got != nil {
		t.Errorf("an account of Active Directory: %q", got)
	}
	if got := n.of(&dirstate.Account{DN: "uid=ann,dc=example,dc=org"}); len(got) != 0 {
		t.Errorf("another account: %q", got)
	}
	if got := (*keyMover)(nil).noted(&dirstate.Account{DN: dn}); got != nil {
		t.Errorf("without a store: %q", got)
	}
}

// TestStage38f_BlocksGoneAlert: the alert names the accounts, a long list is
// cut, and it holds since the first of them.
func TestStage38f_BlocksGoneAlert(t *testing.T) {
	if _, ok := blocksGone(nil); ok {
		t.Error("an alert without a block")
	}
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	gone := map[string]goneBlock{}
	for i := range goneNames + 5 {
		gone[fmt.Sprint(i)] = goneBlock{at: at.Add(time.Duration(i) * time.Minute), account: fmt.Sprintf("user%02d", i)}
	}
	a, ok := blocksGone(gone)
	names := strings.Split(a.Object, ", ")
	if !ok || a.Reason != api.RecordsBlockGone || a.Accounts != goneNames+5 || !a.Since.Equal(at) || len(names) != goneNames+1 || names[0] != "user00" || names[goneNames] != "…" {
		t.Errorf("%+v", a)
	}
}
