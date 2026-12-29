package directory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

func newValuesFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.values = 90
	f.reopen(t)
	return f
}

// values are the records of the user id, the oldest first, as
// «by field from → to».
func (f *fixture) valuesOf(t *testing.T, id string) []string {
	t.Helper()
	list, more, err := f.d.Values(id, "", 0)
	if err != nil || more {
		t.Fatalf("Values: %v, %v", more, err)
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s := v.By + " " + v.Field + " " + strings.Join(v.From, ",") + " → " + strings.Join(v.To, ",")
		if v.Secret {
			s += " secret"
		}
		out = append(out, s)
	}
	slices.Reverse(out)
	return out
}

func wantValues(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %s\nwant %s", what, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// must fails the test when the call of a change failed.
func must[T any](t *testing.T) func(T, error) T {
	t.Helper()
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// TestValues_Changes (SPEC §42.3, TESTING 449): a change of a field, of the
// login, of the groups, of the state and of the place of a user is a record
// with the values before and after; the creation is none, and neither is a
// change that sets what was there.
func TestValues_Changes(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	sales := must[OU](t)(f.d.CreateOU(OUInput{Name: sp("sales"), Parent: sp(people)}, "alice"))
	f.field(t, "roomNumber", KindUser, TypeString)
	u := f.user(t, "ivan", people, func(in *UserInput) { in.Mail = sp("ivan@example.org") })
	wantValues(t, "created", f.valuesOf(t, u.ID))

	user := must[User](t)
	user(f.d.UpdateUser(u.ID, UserInput{Mail: sp("i.melnyk@example.org"), Mobile: ls("+380501112233"), GivenName: sp("Ivan"),
		Fields: map[string][]string{"roomNumber": {"12"}}}, "alice"))
	user(f.d.UpdateUser(u.ID, UserInput{UID: sp("i.melnyk"), Parent: sp(sales.ID), Fields: map[string][]string{"roomNumber": {}}}, "olha"))
	user(f.d.UpdateUser(u.ID, UserInput{Disabled: bp(true), Expires: sp("2027-01-31T00:00:00Z")}, "alice"))
	user(f.d.UpdateUser(u.ID, UserInput{Disabled: bp(false)}, "alice"))
	g := must[Group](t)(f.d.CreateGroup(GroupInput{CN: sp("remote-access"), Parent: sp(groups), Members: ls(u.ID)}, "alice"))
	must[Group](t)(f.d.UpdateGroup(g.ID, GroupInput{Description: sp("Remote access")}, "alice"))
	must[Group](t)(f.d.UpdateGroup(g.ID, GroupInput{RemoveMembers: []string{u.ID}}, "olha"))
	user(f.d.DeleteUser(u.ID, nil, "alice"))
	user(f.d.RestoreUser(u.ID, "alice"))
	if err := f.d.NoteSecret(u.ID, "password", "i.melnyk"); err != nil {
		t.Fatal(err)
	}
	wantValues(t, "changed", f.valuesOf(t, u.ID),
		"alice mail ivan@example.org → i.melnyk@example.org",
		"alice mobile  → +380501112233",
		"alice roomNumber  → 12",
		"olha uid ivan → i.melnyk",
		"olha parent ou=people,dc=example,dc=org → ou=sales,ou=people,dc=example,dc=org",
		"olha roomNumber 12 → ",
		"alice disabled  → true",
		"alice expires  → 2027-01-31T00:00:00Z",
		"alice disabled true → ",
		"alice groups  → remote-access",
		"olha groups remote-access → ",
		"alice marked_for_deletion  → 2026-12-12T10:00:00Z",
		"alice marked_for_deletion 2026-12-12T10:00:00Z → ",
		"i.melnyk password  →  secret",
	)

	// The pages, the newest first.
	first, more, err := f.d.Values(u.ID, "", 5)
	if err != nil || !more || len(first) != 5 || first[0].Field != "password" || !first[0].At.Equal(f.now) {
		t.Fatalf("first page = %+v, %v, %v", first, more, err)
	}
	next, more, err := f.d.Values(u.ID, first[4].ID, 100)
	if err != nil || more || len(next) != 9 || next[0].Field != "disabled" || next[8].Field != "mail" {
		t.Fatalf("next page = %+v, %v, %v", next, more, err)
	}
	if _, _, err := f.d.Values("none", "", 5); !errors.Is(err, ErrNotFound) {
		t.Errorf("no user: %v", err)
	}
	if err := f.d.NoteSecret("none", "password", "alice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no user: %v", err)
	}
	// No event names a value.
	for _, e := range f.ev.take() {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"melnyk@", "+38050", "2027-01-31"} {
			if bytes.Contains(b, []byte(v)) {
				t.Errorf("event %s holds a value: %s", e.Event, b)
			}
		}
	}
	// The records are there after a restart, sealed.
	f.reopen(t)
	if n := len(f.valuesOf(t, u.ID)); n != 14 {
		t.Errorf("%d records after a restart", n)
	}
	raw, err := os.ReadFile(filepath.Join(f.dir, store.DirectoryFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"i.melnyk", "+380501112233", "ou=sales", "remote-access", "2027-01-31"} {
		if bytes.Contains(raw, []byte(v)) {
			t.Errorf("the file holds %q in clear", v)
		}
	}
}

// TestValues_SSHKeys: the record of a key is its fingerprint, without the
// key and its comment.
func TestValues_SSHKeys(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	u := f.user(t, "ivan", f.ouID(t, "ou=people,dc=example,dc=org"))
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := authorized(t, pub, "ivan@laptop")
	u = must[User](t)(f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(line)}, "ivan"))
	fp := u.SSHKeys[0].Fingerprint
	must[User](t)(f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls()}, "alice"))
	wantValues(t, "keys", f.valuesOf(t, u.ID), "ivan sshPublicKey  → "+fp, "alice sshPublicKey "+fp+" → ")
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("fingerprint %q", fp)
	}
}

// TestValues_EveryField: the log of values follows every field a user has.
func TestValues_EveryField(t *testing.T) {
	t.Parallel()
	names := map[string]bool{}
	for _, v := range (&userData{}).fields() {
		if len(v.values) != 0 {
			t.Errorf("%s of an empty user = %q", v.name, v.values)
		}
		names[v.name] = true
	}
	typ := reflect.TypeFor[userData]()
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name != "sshKeyAdded" && !names[name] { // the date of a key, not a value of the card
			t.Errorf("the log of values does not follow %s", name)
		}
	}
	for _, name := range []string{ValueGroups, ValueParent, ValueMarked} {
		if checkFieldName(name) == nil {
			t.Errorf("a custom field may be named %s", name)
		}
	}
}

// TestValues_Batch: an import writes the values of the users that were
// there; a change undone inside it, and an import that fails, leave none.
func TestValues_Batch(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	u := f.user(t, "ivan", people)
	stop := errors.New("stop")
	run := func(end error) error {
		return f.d.Batch("import", func(tx *Tx) error {
			if _, _, err := tx.UpdateUser(u.ID, UserInput{Title: sp("Engineer")}, ""); err != nil {
				return err
			}
			n, _, err := tx.CreateUser(UserInput{UID: sp("olha"), SN: sp("Bondar"), Parent: sp(people)}, "")
			if err != nil {
				return err
			}
			if _, _, err := tx.CreateGroup(GroupInput{CN: sp("vpn"), Parent: sp(groups), Members: ls(u.ID, n.ID)}, ""); err != nil {
				return err
			}
			mark := tx.Savepoint()
			if _, _, err := tx.UpdateUser(u.ID, UserInput{Mail: sp("ivan@example.org")}, ""); err != nil {
				return err
			}
			tx.RollbackTo(mark)
			return end
		})
	}
	if err := run(stop); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	wantValues(t, "failed import", f.valuesOf(t, u.ID))
	if err := run(nil); err != nil {
		t.Fatal(err)
	}
	wantValues(t, "import", f.valuesOf(t, u.ID), "import title  → Engineer", "import groups  → vpn")
}

// TestValues_Fields: the conversion of a custom field to a new type is a
// change of the values it converts.
func TestValues_Fields(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	f.field(t, "desk", KindUser, TypeString)
	u := f.user(t, "ivan", f.ouID(t, "ou=people,dc=example,dc=org"), func(in *UserInput) { in.Fields = map[string][]string{"desk": {"007"}} })
	must[Field](t)(f.d.UpdateField("desk", FieldInput{Type: sp(TypeInteger), Confirm: ip(1)}, "alice"))
	wantValues(t, "conversion", f.valuesOf(t, u.ID), "alice desk 007 → 7")
}

// TestValues_Term (TESTING 450): the records past the term go, with a term
// of 0 all of them, and then none is written.
func TestValues_Term(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	u := f.user(t, "ivan", f.ouID(t, "ou=people,dc=example,dc=org"))
	set := func(title string) { must[User](t)(f.d.UpdateUser(u.ID, UserInput{Title: sp(title)}, "alice")) }
	prune := func(before time.Time, all bool, want int) {
		t.Helper()
		if n, err := f.d.PruneValues(before, all); err != nil || n != want {
			t.Errorf("PruneValues = %d, %v, want %d", n, err, want)
		}
	}
	t0 := f.now
	set("Trainee")
	f.now = t0.AddDate(0, 0, 10)
	set("Engineer")
	prune(t0, false, 0)
	prune(t0.Add(time.Second), false, 1)
	wantValues(t, "after the term", f.valuesOf(t, u.ID), "alice title Trainee → Engineer")

	f.d.Configure(Settings{BaseDN: "dc=example,dc=org"})
	set("Lead")
	if err := f.d.NoteSecret(u.ID, "password", "ivan"); err != nil {
		t.Fatal(err)
	}
	wantValues(t, "no log", f.valuesOf(t, u.ID), "alice title Trainee → Engineer")
	prune(time.Time{}, true, 1)
	wantValues(t, "term 0", f.valuesOf(t, u.ID))
	if _, err := New(f.st, Options{}).PruneValues(f.now, true); !errors.Is(err, ErrUnavailable) {
		t.Errorf("not loaded: %v", err)
	}
}

// TestValues_Erase (TESTING 450): the records of an anonymised user go at
// once, of any age; as the author of other records the user becomes an
// entryUUID, under a former login too. The end of a group is a change of
// its members.
func TestValues_Erase(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	people, groups := f.ouID(t, "ou=people,dc=example,dc=org"), f.ouID(t, "ou=groups,dc=example,dc=org")
	ivan, olha := f.user(t, "ivan", people), f.user(t, "olha", people)
	g := must[Group](t)(f.d.CreateGroup(GroupInput{CN: sp("vpn"), Parent: sp(groups), Members: ls(ivan.ID, olha.ID)}, "olha"))
	must[User](t)(f.d.UpdateUser(ivan.ID, UserInput{Title: sp("Engineer")}, "olha"))
	must[User](t)(f.d.UpdateUser(olha.ID, UserInput{UID: sp("o.bondar"), Disabled: bp(true)}, "alice"))
	must[User](t)(f.d.UpdateUser(ivan.ID, UserInput{Title: sp("Lead")}, "o.bondar"))
	if n := len(f.valuesOf(t, olha.ID)); n != 3 {
		t.Fatalf("%d records of olha", n)
	}
	if err := f.d.Anonymise(olha.ID, f.now); err != nil {
		t.Fatal(err)
	}
	wantValues(t, "authors", f.valuesOf(t, ivan.ID), olha.ID+" groups  → vpn", olha.ID+" title  → Engineer", olha.ID+" title Engineer → Lead")
	if _, _, err := f.d.Values(olha.ID, "", 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("records of an anonymised user: %v", err)
	}
	keys := func() (out []string) {
		if err := f.st.DirectoryView(func(tx *store.DirTx) (err error) { out, err = tx.Keys(store.BucketDirValues); return err }); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if ks := keys(); slices.ContainsFunc(ks, func(k string) bool { return strings.HasPrefix(k, olha.ID) }) || len(ks) != 3 {
		t.Errorf("records left: %v", ks)
	}
	must[Group](t)(f.d.DeleteGroup(g.ID, nil, "alice"))
	if n, err := f.d.PurgeGroups(f.now); err != nil || n != 1 {
		t.Fatalf("PurgeGroups = %d, %v", n, err)
	}
	got := f.valuesOf(t, ivan.ID)
	wantValues(t, "purged group", got[len(got)-1:], "aldap groups vpn → ")
}

// TestValues_Damaged: a record that does not open is an error, never
// silently left out.
func TestValues_Damaged(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	u := f.user(t, "ivan", f.ouID(t, "ou=people,dc=example,dc=org"), func(in *UserInput) { in.Disabled = bp(true) })
	if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		return tx.Put(store.BucketDirValues, historyKey(u.ID, 1), []byte("not JSON"))
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.d.Values(u.ID, "", 0); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("Values: %v", err)
	}
	if _, err := f.d.PruneValues(f.now, false); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("PruneValues: %v", err)
	}
	// The erasure does not read what it deletes.
	if err := f.d.Anonymise(u.ID, f.now); err != nil {
		t.Errorf("Anonymise: %v", err)
	}
}

// checkValues compares the log of values with its chain and the seals.
func (f *fixture) checkValues(t *testing.T, o chain.CheckOptions) (string, chain.State) {
	t.Helper()
	if o.Lawful.IsZero() {
		o.Lawful = f.now.AddDate(0, 0, -90)
	}
	st, err := f.d.CheckValues(o)
	if err != nil {
		t.Fatal(err)
	}
	if st.Bad == nil {
		return "", st
	}
	return st.Bad.Reason, st
}

// TestValues_Chain is TESTING.md 482 and 483 for the values of the cards:
// the chain holds over changes, an erasure, the author of others erased and
// the end of the term, and what was changed behind the program is found.
func TestValues_Chain(t *testing.T) {
	t.Parallel()
	f := newValuesFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ivan, olha := f.user(t, "ivan", people), f.user(t, "olha", people)
	must[User](t)(f.d.UpdateUser(ivan.ID, UserInput{Title: sp("Engineer")}, "olha"))
	must[User](t)(f.d.UpdateUser(olha.ID, UserInput{Title: sp("Lead"), Disabled: bp(true)}, "alice"))
	must[User](t)(f.d.UpdateUser(ivan.ID, UserInput{Title: sp("Lead")}, "alice"))
	var seals []chain.Point
	matches := func(what string) {
		t.Helper()
		if why, st := f.checkValues(t, chain.CheckOptions{Points: seals}); why != "" {
			t.Fatalf("%s: %+v", what, st.Bad)
		}
		_, head, ok, err := f.d.ValuesEnd()
		if err != nil || !ok {
			t.Fatalf("%s: the end %v, %v", what, ok, err)
		}
		seals = append(seals, chain.Point{Day: f.now.Format(time.RFC3339), At: f.now, Head: head})
	}
	matches("as written")

	// Behind the program: another value, another author, no record.
	for _, c := range []struct{ from, to, want string }{
		{"Engineer", "Director", chain.Changed}, {`"alice"`, `"eve"`, chain.Changed}, {"Engineer", "", chain.Missing},
	} {
		var key string
		var was []byte
		if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
			keys, err := tx.Keys(store.BucketDirValues)
			if err != nil {
				return err
			}
			for _, k := range keys {
				raw, err := tx.Get(store.BucketDirValues, k)
				if err != nil {
					return err
				}
				if !strings.Contains(string(raw), c.from) {
					continue
				}
				key, was = k, slices.Clone(raw)
				if c.to == "" {
					return tx.Delete(store.BucketDirValues, k)
				}
				return tx.Put(store.BucketDirValues, k, []byte(strings.Replace(string(raw), c.from, c.to, 1)))
			}
			return errors.New("no such record")
		}); err != nil {
			t.Fatal(err)
		}
		if why, st := f.checkValues(t, chain.CheckOptions{Points: seals}); why != c.want {
			t.Errorf("%s → %q: %+v, want %q", c.from, c.to, st.Bad, c.want)
		}
		if err := f.st.DirectoryUpdate(func(tx *store.DirTx) error { return tx.Put(store.BucketDirValues, key, was) }); err != nil {
			t.Fatal(err)
		}
	}
	matches("as it was")

	if err := f.d.Anonymise(olha.ID, f.now); err != nil {
		t.Fatal(err)
	}
	matches("a person erased, who changed others too")
	if _, st := f.checkValues(t, chain.CheckOptions{}); st.Removed == 0 {
		t.Errorf("no record removed with the person: %+v", st)
	}
	f.now = f.now.AddDate(0, 0, 91)
	must[User](t)(f.d.UpdateUser(ivan.ID, UserInput{Title: sp("Director")}, "alice"))
	if n, err := f.d.PruneValues(f.now.AddDate(0, 0, -90), false); err != nil || n == 0 {
		t.Fatalf("PruneValues = %d, %v", n, err)
	}
	matches("after the term")
	f.reopen(t)
	matches("after a restart")
	if why, st := f.checkValues(t, chain.CheckOptions{Points: seals, Kept: 1, Lawful: f.now.AddDate(-1, 0, 0)}); why != chain.Early {
		t.Errorf("deleted before the term: %+v", st.Bad)
	}
}
