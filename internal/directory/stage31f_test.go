package directory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

// TestDateOfBirth_Rules covers scenario 232: one date, YYYY-MM-DD or
// YYYYMMDD in, YYYY-MM-DD in the API and YYYYMMDD in LDAP; a day that
// does not exist, a day after today and a day before 1900 are refused; a
// custom field cannot take the name.
func TestDateOfBirth_Rules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "ivan", people, func(in *UserInput) { in.DateOfBirth = sp("1990-05-14") })
	if u.DateOfBirth != "1990-05-14" {
		t.Fatalf("created: %q", u.DateOfBirth)
	}
	attrs := func() []string {
		for _, e := range f.d.Snapshot(f.now) {
			if e.DN == "uid=ivan,ou=people,dc=example,dc=org" {
				return e.Attrs["dateOfBirth"]
			}
		}
		t.Fatal("no entry of ivan")
		return nil
	}
	if got := attrs(); !slices.Equal(got, []string{"19900514"}) {
		t.Errorf("LDAP value = %v", got)
	}
	u, err := f.d.UpdateUser(u.ID, UserInput{DateOfBirth: sp(" 19851231 ")}, "alice")
	if err != nil || u.DateOfBirth != "1985-12-31" {
		t.Fatalf("update = %q, %v", u.DateOfBirth, err)
	}
	for _, bad := range []string{"1990-02-30", "19900230", "1990-13-01", "14.05.1990", "1990-5-14", "2026-12-13", "1899-12-31"} {
		if _, err := f.d.UpdateUser(u.ID, UserInput{DateOfBirth: sp(bad)}, "alice"); !isField(err, "dateOfBirth", ErrInvalid) {
			t.Errorf("%q = %v", bad, err)
		}
	}
	if u, err = f.d.User(u.ID); err != nil || u.DateOfBirth != "1985-12-31" {
		t.Fatalf("after refusals = %q, %v", u.DateOfBirth, err)
	}
	for _, ok := range []string{"2026-12-12", "1900-01-01"} {
		if u, err = f.d.UpdateUser(u.ID, UserInput{DateOfBirth: sp(ok)}, "alice"); err != nil || u.DateOfBirth != ok {
			t.Errorf("%q = %q, %v", ok, u.DateOfBirth, err)
		}
	}
	if u, err = f.d.UpdateUser(u.ID, UserInput{DateOfBirth: sp("")}, "alice"); err != nil || u.DateOfBirth != "" {
		t.Fatalf("clear = %q, %v", u.DateOfBirth, err)
	}
	if got := attrs(); got != nil {
		t.Errorf("LDAP value after clearing = %v", got)
	}
	for _, name := range []string{"dateOfBirth", "DATEOFBIRTH"} {
		_, err := f.d.CreateField(FieldInput{Name: sp(name), Kind: sp(KindUser), Type: sp(TypeDate), Labels: &Labels{EN: "Birthday", UK: "День народження"}}, "alice")
		if !isField(err, "name", ErrInvalid) {
			t.Errorf("custom field %s = %v", name, err)
		}
	}
}

// customDOB makes the custom field dateOfBirth the way a directory of an
// earlier version kept it: it creates the field dob with the values and
// renames it in the store, where the API would refuse the name.
func customDOB(t *testing.T, f *fixture, kind string, multi bool, values map[string][]string) {
	t.Helper()
	if _, err := f.d.CreateField(FieldInput{Name: sp("dob"), Kind: sp(kind), Type: sp(TypeString), Multi: &multi, Labels: &Labels{EN: "Birthday", UK: "День народження"}}, "alice"); err != nil {
		t.Fatal(err)
	}
	for id, vals := range values {
		var err error
		if kind == KindUser {
			_, err = f.d.UpdateUser(id, UserInput{Fields: map[string][]string{"dob": vals}}, "alice")
		} else {
			_, err = f.d.UpdateGroup(id, GroupInput{Fields: map[string][]string{"dob": vals}}, "alice")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		b, err := tx.Get(store.BucketDirMeta, metaFields)
		if err != nil {
			return err
		}
		var defs []*Field
		if err := json.Unmarshal(b, &defs); err != nil {
			return err
		}
		for _, d := range defs {
			if d.Name == "dob" {
				d.Name = "dateOfBirth"
			}
		}
		if err := putJSON(tx, store.BucketDirMeta, metaFields, defs); err != nil {
			return err
		}
		for id := range values {
			b, err := tx.Get(store.BucketDirEntries, id)
			if err != nil {
				return err
			}
			var e entry
			if err := json.Unmarshal(b, &e); err != nil {
				return err
			}
			e.Fields["dateOfBirth"] = e.Fields["dob"]
			delete(e.Fields, "dob")
			if err := putJSON(tx, store.BucketDirEntries, id, &e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestAdoptField covers scenario 244: the directory with a custom field
// dateOfBirth is not read and names the command; the command moves the
// dates, keeps the other values under a new name and lists them; no value
// is lost; a second run changes nothing.
func TestAdoptField(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ids := map[string]string{}
	for _, uid := range []string{"a.dash", "b.digits", "c.gentime", "d.feb30", "e.text", "f.two", "g.future", "h.none"} {
		ids[uid] = f.user(t, uid, people).ID
	}
	values := map[string][]string{
		ids["a.dash"]: {"1990-05-14"}, ids["b.digits"]: {"19851231"}, ids["c.gentime"]: {"20000101000000Z"},
		ids["d.feb30"]: {"1990-02-30"}, ids["e.text"]: {"in spring"}, ids["f.two"]: {"1990-05-14", "1991-05-14"},
		ids["g.future"]: {"2030-01-01"},
	}
	customDOB(t, f, KindUser, true, values)

	err := New(f.st, Options{Settings: Settings{BaseDN: "dc=example,dc=org"}}).Load()
	if !errors.Is(err, ErrAdopt) || !strings.Contains(err.Error(), "aldapctl dir field adopt dateOfBirth") {
		t.Fatalf("Load = %v", err)
	}
	d := New(f.st, Options{Settings: Settings{BaseDN: "dc=example,dc=org"}, Now: func() time.Time { return f.now }})
	if _, err := d.AdoptField("mail", "aldapctl"); !isField(err, "name", ErrInvalid) {
		t.Fatalf("adopt mail = %v", err)
	}
	r, err := d.AdoptField("dateofbirth", "aldapctl")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Found || r.Kind != KindUser || r.Moved != 3 || r.Renamed != "dateOfBirth-old" || len(r.Kept) != 4 {
		t.Fatalf("report = %+v", r)
	}
	want := map[string]string{"d.feb30": KeptNotDate, "e.text": KeptNotDate, "f.two": KeptSeveral, "g.future": KeptRange}
	for _, k := range r.Kept {
		if want[k.Entry] != k.Reason || !strings.HasPrefix(k.DN, "uid="+k.Entry+",") || !slices.Equal(k.Values, values[ids[k.Entry]]) {
			t.Errorf("kept %+v", k)
		}
	}

	// The directory is read again; every value is in one of the fields.
	f.reopen(t)
	for uid, dob := range map[string]string{"a.dash": "1990-05-14", "b.digits": "1985-12-31", "c.gentime": "2000-01-01"} {
		u, err := f.d.User(ids[uid])
		if err != nil || u.DateOfBirth != dob || len(u.Fields) != 0 {
			t.Errorf("%s = %q %v, %v", uid, u.DateOfBirth, u.Fields, err)
		}
		h, err := f.d.History(ids[uid])
		if err != nil || h[0].By != "aldapctl" || !slices.Equal(h[0].Fields, []string{"dateOfBirth"}) {
			t.Errorf("%s history = %+v, %v", uid, h, err)
		}
	}
	for uid := range want {
		u, err := f.d.User(ids[uid])
		if err != nil || u.DateOfBirth != "" || !slices.Equal(u.Fields["dateOfBirth-old"], values[ids[uid]]) {
			t.Errorf("%s = %q %v, %v", uid, u.DateOfBirth, u.Fields, err)
		}
	}
	fields, err := f.d.Fields(KindUser)
	if err != nil || len(fields) != 1 || fields[0].Name != "dateOfBirth-old" || fields[0].Labels.EN != "Birthday" || fields[0].Entries != 4 {
		t.Fatalf("fields = %+v, %v", fields, err)
	}

	// A second run finds nothing and changes nothing.
	before, _ := f.d.User(ids["d.feb30"])
	r, err = f.d.AdoptField("dateOfBirth", "aldapctl")
	if err != nil || r.Found || r.Moved != 0 || len(r.Kept) != 0 {
		t.Fatalf("second run = %+v, %v", r, err)
	}
	if after, _ := f.d.User(ids["d.feb30"]); after.Version != before.Version {
		t.Errorf("version %d → %d", before.Version, after.Version)
	}
}

// TestAdoptField_AllMoved: with every value moved the definition goes; a
// field of groups keeps all its values under the new name, the next free
// one.
func TestAdoptField_AllMoved(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "ivan", people)
	customDOB(t, f, KindUser, false, map[string][]string{u.ID: {"1990-05-14"}})
	d := New(f.st, Options{Settings: Settings{BaseDN: "dc=example,dc=org"}, Now: func() time.Time { return f.now }})
	r, err := d.AdoptField("dateOfBirth", "aldapctl")
	if err != nil || r.Moved != 1 || r.Renamed != "" || len(r.Kept) != 0 {
		t.Fatalf("report = %+v, %v", r, err)
	}
	if fields, err := d.Fields(KindUser); err != nil || len(fields) != 0 {
		t.Fatalf("fields = %+v, %v", fields, err)
	}

	g := newFixture(t)
	groups := g.ouID(t, "ou=groups,dc=example,dc=org")
	grp := g.group(t, "team", groups)
	if _, err := g.d.CreateField(FieldInput{Name: sp("dateOfBirth-old"), Kind: sp(KindUser), Type: sp(TypeString), Labels: &Labels{EN: "Old", UK: "Старе"}}, "alice"); err != nil {
		t.Fatal(err)
	}
	customDOB(t, g, KindGroup, false, map[string][]string{grp.ID: {"1990-05-14"}})
	d = New(g.st, Options{Settings: Settings{BaseDN: "dc=example,dc=org"}, Now: func() time.Time { return g.now }})
	r, err = d.AdoptField("dateOfBirth", "aldapctl")
	if err != nil || r.Kind != KindGroup || r.Moved != 0 || r.Renamed != "dateOfBirth-old-2" || len(r.Kept) != 1 || r.Kept[0].Reason != KeptGroup {
		t.Fatalf("report = %+v, %v", r, err)
	}
	if gr, err := d.Group(grp.ID); err != nil || !slices.Equal(gr.Fields["dateOfBirth-old-2"], []string{"1990-05-14"}) {
		t.Fatalf("group = %+v, %v", gr.Fields, err)
	}
}
