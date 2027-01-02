package dirstate

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

func loginsAt(t *testing.T, st *store.Store, at *time.Time) *Logins {
	t.Helper()
	l := NewLogins(st, func() time.Time { return *at })
	if err := l.Load(); err != nil {
		t.Fatal(err)
	}
	return l
}

func note(t *testing.T, l *Logins, accts ...Account) {
	t.Helper()
	if err := l.Note(accts); err != nil {
		t.Fatal(err)
	}
}

// TestLogins (N42): a name a person had still leads to the person after a
// rename, whatever the form it is typed in; a name given to another person
// leads to that one, and a restart changes nothing.
func TestLogins(t *testing.T) {
	t.Parallel()
	st := newFixture(t).st
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, st, &at)
	jane := Account{GUID: strings.Repeat("j", 16), SAM: "JDoe", UPN: "jdoe@example.org", DN: "CN=Jane Doe,OU=People,DC=example,DC=org"}
	bob := Account{GUID: strings.Repeat("b", 16), SAM: "bob"}
	if l.Owner("jdoe") != "" || l.Of(jane.Key()) != nil {
		t.Fatal("names before any copy")
	}
	note(t, l, jane, bob, Account{SAM: "nobody", NoID: true})
	at = at.Add(time.Hour)
	jane.SAM, jane.UPN, jane.DN = "jroe", "jroe@example.org", "CN=Jane Roe,OU=People,DC=example,DC=org"
	note(t, l, jane, bob)
	check := func(when, name, want string) {
		t.Helper()
		if got := l.Owner(name); got != want {
			t.Errorf("%s: %q leads to %q, want %q", when, name, got, want)
		}
	}
	for _, name := range []string{"jdoe", " JDOE ", "jdoe@Example.org", "cn=jane doe, ou=people, dc=example, dc=org", "Jane Doe", "jroe"} {
		check("renamed", name, jane.Key())
	}
	check("renamed", "nobody", "")
	if got := l.Owner("unknown", "jdoe"); got != jane.Key() {
		t.Errorf("the second form: %q", got)
	}

	at = at.Add(time.Hour)
	bob.SAM = "jdoe"
	note(t, l, bob)
	check("given to another", "jdoe", bob.Key())
	at = at.Add(time.Hour)
	bob.SAM = "bob"
	note(t, l, bob)
	check("the last who had it", "jdoe", bob.Key())
	at = at.Add(time.Hour)
	jane.SAM = "jdoe"
	note(t, l, jane)
	check("taken back", "jdoe", jane.Key())

	l = loginsAt(t, st, &at)
	check("restarted", "jdoe", jane.Key())
	check("restarted", "jroe", jane.Key())
	if got := l.Of(jane.Key()); !slices.Equal(got, []string{"jdoe@example.org", "cn=jane doe,ou=people,dc=example,dc=org", "jane doe", "jroe", "jroe@example.org", "cn=jane roe,ou=people,dc=example,dc=org", "jane roe", "jdoe"}) {
		t.Errorf("the names of the account: %q", got)
	}
	if err := l.Forget(jane.Key(), "unknown"); err != nil {
		t.Fatal(err)
	}
	check("forgotten", "jroe", "")
	check("forgotten", "jdoe", bob.Key())
	if err := l.Clear(); err != nil {
		t.Fatal(err)
	}
	check("cleared", "bob", "")
	if keys, err := st.Keys(store.BucketLogins); err != nil || len(keys) != 0 {
		t.Errorf("records left: %v, %v", keys, err)
	}
}

// TestLogins_Several: a name two accounts have at once names neither.
func TestLogins_Several(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, newFixture(t).st, &at)
	note(t, l, Account{GUID: strings.Repeat("a", 16), SAM: "admin"}, Account{GUID: strings.Repeat("b", 16), SAM: "admin"})
	if got := l.Owner("admin"); got != "" {
		t.Errorf("a name of two: %q", got)
	}
	// Namesakes seen one after another, each with the name now.
	one, two := Account{GUID: strings.Repeat("c", 16), DN: "CN=John Smith,OU=A,DC=example,DC=org"}, Account{GUID: strings.Repeat("d", 16), DN: "CN=John Smith,OU=B,DC=example,DC=org"}
	note(t, l, one)
	at = at.Add(time.Hour)
	note(t, l, one, two)
	if got := l.Owner("John Smith"); got != "" {
		t.Errorf("a name of two namesakes: %q", got)
	}
	at = at.Add(time.Hour)
	two.DN = "CN=John Smith-Roe,OU=B,DC=example,DC=org"
	note(t, l, one, two)
	if got := l.Owner(two.DN); got != two.Key() {
		t.Errorf("the DN of one: %q", got)
	}
}

// TestLogins_Writes: a copy without a new name writes nothing, and the
// names of one account are bounded: those it has stay.
func TestLogins_Writes(t *testing.T) {
	t.Parallel()
	st := newFixture(t).st
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	l := loginsAt(t, st, &at)
	a := Account{GUID: strings.Repeat("a", 16), SAM: "name-0", UPN: "always@example.org"}
	note(t, l, a)
	before, err := st.Get(store.BucketLogins, a.Key())
	if err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	note(t, l, a)
	if after, err := st.Get(store.BucketLogins, a.Key()); err != nil || string(after) != string(before) {
		t.Errorf("the same names: %s, then %s, %v", before, after, err)
	}
	for i := 1; i <= 2*maxLogins; i++ {
		at = at.Add(time.Hour)
		a.SAM = fmt.Sprintf("name-%d", i)
		note(t, l, a)
	}
	names := l.Of(a.Key())
	if len(names) != maxLogins || !slices.Contains(names, "always@example.org") || !slices.Contains(names, a.SAM) || l.Owner("name-0") != "" {
		t.Errorf("%d names: %q", len(names), names)
	}
}

// TestLogins_Locked: a locked store knows nobody and keeps no name; a
// damaged record is an error and does not stop the names of the others.
func TestLogins_Locked(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	st := f.st
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	if err := st.Put(store.BucketLogins, "k", []byte("no JSON")); err != nil {
		t.Fatal(err)
	}
	l := NewLogins(st, func() time.Time { return at })
	if err := l.Load(); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("a damaged record: %v", err)
	}
	if err := l.Note([]Account{{GUID: strings.Repeat("a", 16), SAM: "ann"}}); err != nil || l.Owner("ann") == "" {
		t.Errorf("a name noted next to a damaged record: %v", err)
	}
	f.open(t, false)
	l = NewLogins(f.st, nil)
	if err := l.Note([]Account{{GUID: strings.Repeat("a", 16), SAM: "ann"}}); !errors.Is(err, store.ErrLocked) || l.Owner("ann") != "" {
		t.Errorf("a locked store: %v", err)
	}
}
