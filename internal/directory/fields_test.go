package directory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
)

func bp(b bool) *bool { return &b }

func ip(n int) *int { return &n }

func (f *fixture) field(t *testing.T, name, kind, typ string, more ...func(*FieldInput)) Field {
	t.Helper()
	in := FieldInput{Name: sp(name), Kind: sp(kind), Type: sp(typ), Labels: &Labels{EN: "Label", UK: "Підпис"}}
	for _, m := range more {
		m(&in)
	}
	fd, err := f.d.CreateField(in, "alice")
	if err != nil {
		t.Fatalf("CreateField %s: %v", name, err)
	}
	return fd
}

// TestFields_Types covers scenario 105: every type takes its values in
// one stored form and refuses others; the profiles see dates as
// generalized time and booleans as TRUE or FALSE.
func TestFields_Types(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ann := f.user(t, "ann", people)
	cases := []struct {
		typ      string
		good     []string
		stored   []string
		ldap     []string
		bad      []string
		maxLen   int
		multiple bool
	}{
		{TypeString, []string{"Room 4"}, []string{"Room 4"}, []string{"Room 4"}, []string{"two\nlines", strings.Repeat("x", 257)}, 0, false},
		{TypeText, []string{"line one\r\nline two"}, []string{"line one\nline two"}, []string{"line one\nline two"}, []string{"bell\a"}, 0, false},
		{TypeInteger, []string{"+042"}, []string{"42"}, []string{"42"}, []string{"4.2", "x", "99999999999999999999"}, 0, false},
		{TypeBoolean, []string{"true"}, []string{"TRUE"}, []string{"TRUE"}, []string{"yes", "1"}, 0, false},
		{TypeDate, []string{"2027-03-01"}, []string{"2027-03-01"}, []string{"20270301000000Z"}, []string{"01.03.2027", "2027-02-30"}, 0, false},
		{TypeEmail, []string{"a@example.org", "b@example.org"}, []string{"a@example.org", "b@example.org"}, []string{"a@example.org", "b@example.org"}, []string{"not an address", "Ann <a@example.org>"}, 0, true},
		{TypePhone, []string{"+380 44 000 0000"}, []string{"+380 44 000 0000"}, []string{"+380 44 000 0000"}, []string{"call me", "12"}, 0, false},
		{TypeURL, []string{"https://example.org/a"}, []string{"https://example.org/a"}, []string{"https://example.org/a"}, []string{"javascript:alert(1)", "ftp://example.org", "https://u:p@example.org", "https://"}, 0, false},
		{TypeString, []string{"abc"}, []string{"abc"}, []string{"abc"}, []string{"abcd"}, 3, false},
	}
	for i, c := range cases {
		name := "f" + string(rune('a'+i)) + c.typ
		f.field(t, name, KindUser, c.typ, func(in *FieldInput) {
			in.Multi = bp(c.multiple)
			if c.maxLen > 0 {
				in.MaxLength = ip(c.maxLen)
			}
		})
		u, err := f.d.UpdateUser(ann.ID, UserInput{Fields: map[string][]string{name: c.good}}, "alice")
		if err != nil || !slices.Equal(u.Fields[name], c.stored) {
			t.Errorf("%s: %v %v, want %v", name, err, u.Fields[name], c.stored)
			continue
		}
		a := byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"].Attrs
		if !slices.Equal(a[name], c.ldap) {
			t.Errorf("%s in the snapshot = %v, want %v", name, a[name], c.ldap)
		}
		for _, v := range c.bad {
			if _, err := f.d.UpdateUser(ann.ID, UserInput{Fields: map[string][]string{name: {v}}}, "alice"); !isField(err, name, ErrInvalid) {
				t.Errorf("%s %q: err = %v", name, v, err)
			}
		}
	}
}

// TestFields_Rules covers scenario 105: required, unique and single
// values; names of built-in attributes are refused.
func TestFields_Rules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groups := f.ouID(t, "ou=groups,dc=example,dc=org")
	for _, name := range []string{"cn", "CN", "mail", "uidNumber", "memberOf", "objectclass", "entryUUID", "userPassword",
		"aldapAccountDisabled", "aldapAnything", "disabled", "sAMAccountName", "1abc", "a_b", "", strings.Repeat("a", 65)} {
		_, err := f.d.CreateField(FieldInput{Name: sp(name), Kind: sp(KindUser), Type: sp(TypeString), Labels: &Labels{EN: "L", UK: "П"}}, "alice")
		if !isField(err, "name", ErrInvalid) {
			t.Errorf("name %q: err = %v", name, err)
		}
	}
	for _, c := range []struct {
		name  string
		in    FieldInput
		field string
	}{
		{"no_kind", FieldInput{Name: sp("x1"), Type: sp(TypeString), Labels: &Labels{EN: "L", UK: "П"}}, "kind"},
		{"bad_type", FieldInput{Name: sp("x2"), Kind: sp(KindUser), Type: sp("blob"), Labels: &Labels{EN: "L", UK: "П"}}, "type"},
		{"no_labels", FieldInput{Name: sp("x3"), Kind: sp(KindUser), Type: sp(TypeString)}, "labels.en"},
		{"no_uk", FieldInput{Name: sp("x4"), Kind: sp(KindUser), Type: sp(TypeString), Labels: &Labels{EN: "L"}}, "labels.uk"},
		{"len_of_int", FieldInput{Name: sp("x5"), Kind: sp(KindUser), Type: sp(TypeInteger), MaxLength: ip(3), Labels: &Labels{EN: "L", UK: "П"}}, "max_length"},
		{"len_too_big", FieldInput{Name: sp("x6"), Kind: sp(KindUser), Type: sp(TypeString), MaxLength: ip(5000), Labels: &Labels{EN: "L", UK: "П"}}, "max_length"},
		{"multi_bool", FieldInput{Name: sp("x7"), Kind: sp(KindUser), Type: sp(TypeBoolean), Multi: bp(true), Labels: &Labels{EN: "L", UK: "П"}}, "multi"},
	} {
		if _, err := f.d.CreateField(c.in, "alice"); !isField(err, c.field, ErrInvalid) {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
	f.field(t, "room", KindUser, TypeString)
	if _, err := f.d.CreateField(FieldInput{Name: sp("ROOM"), Kind: sp(KindGroup), Type: sp(TypeString), Labels: &Labels{EN: "L", UK: "П"}}, "alice"); !isField(err, "name", ErrExists) {
		t.Errorf("same name in another case: %v", err)
	}
	// A required field cannot be created while users exist.
	f.user(t, "ann", people)
	if _, err := f.d.CreateField(FieldInput{Name: sp("badge"), Kind: sp(KindUser), Type: sp(TypeInteger), Required: bp(true), Labels: &Labels{EN: "L", UK: "П"}}, "alice"); !isField(err, "required", ErrConflict) {
		t.Errorf("required with users: %v", err)
	}
	// Group fields: required while no group lacks it is impossible (the
	// default group exists); unique works across groups.
	f.field(t, "code", KindGroup, TypeString, func(in *FieldInput) { in.Unique = bp(true) })
	g := f.group(t, "team", groups)
	if _, err := f.d.UpdateGroup(g.ID, GroupInput{Fields: map[string][]string{"code": {"T-1"}}}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.CreateGroup(GroupInput{CN: sp("ops"), Parent: sp(groups), Fields: map[string][]string{"code": {"t-1"}}}, "alice"); !isField(err, "code", ErrExists) {
		t.Errorf("unique across groups, case ignored: %v", err)
	}
	if _, err := f.d.UpdateGroup(g.ID, GroupInput{Fields: map[string][]string{"room": {"1"}}}, "alice"); !isField(err, "room", ErrInvalid) {
		t.Errorf("a user field on a group: %v", err)
	}
	// Single value, the same value twice, unknown fields.
	bob := f.user(t, "bob", people)
	for _, c := range []struct {
		name string
		in   map[string][]string
		fld  string
	}{
		{"two_values", map[string][]string{"room": {"1", "2"}}, "room"},
		{"unknown", map[string][]string{"nope": {"1"}}, "nope"},
	} {
		if _, err := f.d.UpdateUser(bob.ID, UserInput{Fields: c.in}, "alice"); !isField(err, c.fld, ErrInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	f.field(t, "tags", KindUser, TypeString, func(in *FieldInput) { in.Multi = bp(true) })
	if _, err := f.d.UpdateUser(bob.ID, UserInput{Fields: map[string][]string{"tags": {"a", "A"}}}, "alice"); !isField(err, "tags", ErrInvalid) {
		t.Errorf("the same value twice: %v", err)
	}
	u, err := f.d.UpdateUser(bob.ID, UserInput{Fields: map[string][]string{"tags": {"a", " ", "b"}, "room": {"7"}}}, "alice")
	if err != nil || !slices.Equal(u.Fields["tags"], []string{"a", "b"}) {
		t.Fatalf("multi: %v %v", err, u.Fields)
	}
	h, _ := f.d.User(bob.ID)
	if !slices.Equal(h.History[0].Fields, []string{"room", "tags"}) {
		t.Errorf("history fields = %v", h.History[0].Fields)
	}
	u, err = f.d.UpdateUser(bob.ID, UserInput{Fields: map[string][]string{"tags": {}}}, "alice")
	if err != nil || u.Fields["tags"] != nil || !slices.Equal(u.Fields["room"], []string{"7"}) {
		t.Errorf("clearing: %v %v", err, u.Fields)
	}
}

// TestFields_Changes covers SPEC §25.5: a change of a definition that the
// values do not allow is refused with the number of entries; a new type
// needs the number of entries it converts.
func TestFields_Changes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.field(t, "room", KindUser, TypeString, func(in *FieldInput) { in.Multi = bp(true) })
	ann := f.user(t, "ann", people, func(in *UserInput) { in.Fields = map[string][]string{"room": {"12", "14"}} })
	f.user(t, "bob", people, func(in *UserInput) { in.Fields = map[string][]string{"room": {"12"}} })
	f.user(t, "cid", people)

	conflicts := []struct {
		name  string
		in    FieldInput
		field string
		count string
	}{
		{"required", FieldInput{Required: bp(true)}, "required", "1 entries"},
		{"unique", FieldInput{Unique: bp(true)}, "unique", "2 entries"},
		{"single", FieldInput{Multi: bp(false)}, "multi", "1 entries"},
		{"shorter", FieldInput{MaxLength: ip(1)}, "max_length", "2 entries"},
	}
	for _, c := range conflicts {
		_, err := f.d.UpdateField("room", c.in, "alice")
		if !isField(err, c.field, ErrConflict) || !strings.Contains(err.Error(), c.count) {
			t.Errorf("%s: err = %v, want a conflict of %s", c.name, err, c.count)
		}
	}
	for _, c := range []struct {
		name string
		in   FieldInput
	}{
		{"rename", FieldInput{Name: sp("office")}},
		{"kind", FieldInput{Kind: sp(KindGroup)}},
	} {
		if _, err := f.d.UpdateField("room", c.in, "alice"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A new type: the count is asked first, then every value converts.
	_, err := f.d.UpdateField("room", FieldInput{Type: sp(TypeInteger)}, "alice")
	var ce *ConfirmError
	if !errors.As(err, &ce) || ce.Count != 2 {
		t.Fatalf("type without confirm = %v", err)
	}
	if _, err := f.d.UpdateField("room", FieldInput{Type: sp(TypeInteger), Confirm: ip(3)}, "alice"); !errors.As(err, &ce) {
		t.Errorf("type with a wrong count = %v", err)
	}
	fd, err := f.d.UpdateField("ROOM", FieldInput{Type: sp(TypeInteger), Confirm: ip(2), Labels: &Labels{EN: "Room", UK: "Кімната"}}, "alice")
	if err != nil || fd.Type != TypeInteger || fd.Entries != 2 || fd.Version != 2 {
		t.Fatalf("type change: %v %+v", err, fd)
	}
	if _, err := f.d.UpdateField("room", FieldInput{Type: sp(TypeDate), Confirm: ip(2)}, "alice"); !isField(err, "type", ErrConflict) {
		t.Errorf("values that do not convert: %v", err)
	}
	if _, err := f.d.UpdateField("room", FieldInput{Version: i64(1), Personal: bp(false)}, "alice"); !errors.Is(err, ErrChanged) {
		t.Errorf("old version: %v", err)
	}
	f.ev.take()
	if _, err := f.d.UpdateField("room", FieldInput{Personal: bp(false)}, "alice"); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Data["kind"] != KindField || evs[0].Data["target"] != "room" || !slices.Equal(evs[0].Data["fields"].([]string), []string{"personal"}) {
		t.Errorf("event of a definition: %+v", evs)
	}
	schematest.CheckEvents(t, evs...)
	if same, err := f.d.UpdateField("room", FieldInput{Personal: bp(false)}, "alice"); err != nil || same.Version != fd.Version+1 || len(f.ev.take()) != 0 {
		t.Errorf("a change without effect: %v %d", err, same.Version)
	}
	u, _ := f.d.User(ann.ID)
	if !slices.Equal(u.Fields["room"], []string{"12", "14"}) {
		t.Errorf("converted values = %v", u.Fields["room"])
	}
}

// TestFields_DeleteRestore covers SPEC §25.5: a field without values goes
// at once; a field with values needs the count, is hidden from the
// profiles and the API, keeps its values and comes back whole.
func TestFields_DeleteRestore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.field(t, "empty", KindUser, TypeString)
	if _, err := f.d.DeleteField("empty", nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Field("empty"); !errors.Is(err, ErrNotFound) {
		t.Errorf("field without values after delete: %v", err)
	}
	f.field(t, "empty", KindUser, TypeString)

	f.field(t, "badge", KindUser, TypeInteger, func(in *FieldInput) { in.Unique = bp(true) })
	ann := f.user(t, "ann", people, func(in *UserInput) { in.Fields = map[string][]string{"badge": {"7"}} })
	_, err := f.d.DeleteField("badge", nil, "alice")
	var ce *ConfirmError
	if !errors.As(err, &ce) || ce.Count != 1 || !errors.Is(err, ErrConfirm) || !strings.Contains(err.Error(), "1 entries") {
		t.Fatalf("delete with values without confirm = %v", err)
	}
	fd, err := f.d.DeleteField("badge", ip(1), "alice")
	if err != nil || fd.Deleted == nil {
		t.Fatalf("delete with confirm: %v %+v", err, fd)
	}
	a := byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"].Attrs
	if a["badge"] != nil {
		t.Errorf("a deleted field in the snapshot: %v", a["badge"])
	}
	if u, _ := f.d.User(ann.ID); u.Fields["badge"] != nil {
		t.Errorf("a deleted field in the API: %v", u.Fields)
	}
	if _, err := f.d.UpdateUser(ann.ID, UserInput{Fields: map[string][]string{"badge": {"8"}}}, "alice"); !isField(err, "badge", ErrInvalid) {
		t.Errorf("a value of a deleted field: %v", err)
	}
	if _, err := f.d.CreateField(FieldInput{Name: sp("Badge"), Kind: sp(KindUser), Type: sp(TypeString), Labels: &Labels{EN: "L", UK: "П"}}, "alice"); !isField(err, "name", ErrExists) {
		t.Errorf("a new field over a deleted one: %v", err)
	}
	fs, _ := f.d.Fields(KindUser)
	if len(fs) != 2 || fs[0].Name != "badge" || fs[0].Deleted == nil || fs[0].Entries != 1 {
		t.Errorf("list with a deleted field: %+v", fs)
	}
	f.reopen(t)
	fd, err = f.d.RestoreField("badge", "alice")
	if err != nil || fd.Deleted != nil {
		t.Fatalf("restore: %v %+v", err, fd)
	}
	if u, _ := f.d.User(ann.ID); !slices.Equal(u.Fields["badge"], []string{"7"}) {
		t.Errorf("values after the restore: %v", u.Fields)
	}
	evs := f.ev.take()
	schematest.CheckEvents(t, evs...)
	var actions []string
	for _, e := range evs {
		if e.Data["kind"] == KindField {
			actions = append(actions, e.Data["action"].(string))
		}
	}
	if !slices.Equal(actions, []string{"create", "delete", "create", "create", "delete", "restore"}) {
		t.Errorf("field events = %v", actions)
	}
	// A required field marked deleted cannot come back while entries made
	// in between lack it; it can once it is optional.
	f.field(t, "level", KindUser, TypeInteger)
	if _, err := f.d.UpdateUser(ann.ID, UserInput{Fields: map[string][]string{"level": {"1"}}}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.UpdateField("level", FieldInput{Required: bp(true)}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.CreateUser(UserInput{UID: sp("bob"), SN: sp("B"), Parent: sp(people)}, "alice"); !isField(err, "level", ErrInvalid) {
		t.Errorf("a required field missing: %v", err)
	}
	if _, err := f.d.DeleteField("level", ip(1), "alice"); err != nil {
		t.Fatal(err)
	}
	f.user(t, "bob", people)
	if _, err := f.d.RestoreField("level", "alice"); !isField(err, "required", ErrConflict) || !strings.Contains(err.Error(), "1 entries") {
		t.Errorf("restore of a required field with a gap: %v", err)
	}
	if _, err := f.d.UpdateField("level", FieldInput{Required: bp(false)}, "alice"); err != nil {
		t.Fatal(err)
	}
	if fd, err := f.d.RestoreField("level", "alice"); err != nil || fd.Deleted != nil || fd.Entries != 1 {
		t.Errorf("restore after the rule was relaxed: %v %+v", err, fd)
	}
}

// TestFields_StoredDefinitions keeps definitions across a restart and
// refuses a damaged record of them.
func TestFields_StoredDefinitions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.field(t, "room", KindUser, TypeString, func(in *FieldInput) { in.Personal = bp(false); in.MaxLength = ip(10) })
	f.reopen(t)
	fd, err := f.d.Field("room")
	if err != nil || fd.Personal || fd.MaxLength != 10 || fd.Labels.UK != "Підпис" {
		t.Fatalf("after a restart: %v %+v", err, fd)
	}
	err = f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		b, _ := json.Marshal([]Field{{Name: "cn", Kind: KindUser, Type: TypeString, Labels: Labels{EN: "L", UK: "П"}}})
		return tx.Put(store.BucketDirMeta, metaFields, b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := New(f.st, Options{}).Load(); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("Load with a damaged definition = %v", err)
	}
}

// TestFields_NoValuesInEvents: events and the history name fields, never
// their values.
func TestFields_NoValuesInEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.field(t, "secretRoom", KindUser, TypeString)
	f.user(t, "ann", people, func(in *UserInput) { in.Fields = map[string][]string{"secretRoom": {"Vault-of-ann-42"}} })
	for _, e := range f.ev.take() {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "Vault-of-ann-42") {
			t.Errorf("an event carries a value: %s", b)
		}
		if e.Event != events.DirChanged {
			t.Errorf("event %s", e.Event)
		}
	}
}
