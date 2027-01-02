package testdir

import "testing"

// TestDirectory_Remove: a removed entry is found neither by its DN nor by a
// search, and its DN can be given again.
func TestDirectory_Remove(t *testing.T) {
	d, err := NewDirectory(&Entry{DN: "dc=example,dc=org"}, &Entry{DN: "uid=bob,dc=example,dc=org"}, &Entry{DN: "uid=ann,dc=example,dc=org"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time there is nothing to remove
		if err := d.Remove("UID=Bob,DC=example,DC=org"); err != nil {
			t.Fatal(err)
		}
	}
	if d.Lookup("uid=bob,dc=example,dc=org") != nil || d.Len() != 2 {
		t.Errorf("still there, %d entries", d.Len())
	}
	if err := d.Upsert(&Entry{DN: "uid=bob,dc=example,dc=org"}); err != nil || d.Len() != 3 {
		t.Errorf("given again: %v, %d entries", err, d.Len())
	}
	if err := d.Remove("not a dn"); err == nil {
		t.Error("a text that is no DN was accepted")
	}
}

// TestDirectory_EntryUUID: an entry gets its identifier when it is created,
// keeps it when it is changed, and one created again gets another.
func TestDirectory_EntryUUID(t *testing.T) {
	const dn = "uid=bob,dc=example,dc=org"
	d, err := NewDirectory(&Entry{DN: "dc=example,dc=org"}, &Entry{DN: dn})
	if err != nil {
		t.Fatal(err)
	}
	first := d.Lookup(dn).First(AttrUUID)
	put := func(e *Entry) string {
		t.Helper()
		if err := d.Upsert(e); err != nil {
			t.Fatal(err)
		}
		return d.Lookup(e.DN).First(AttrUUID)
	}
	if len(first) != 36 || put(&Entry{DN: dn}) != first {
		t.Errorf("the identifier %q did not stay", first)
	}
	if err := d.Remove(dn); err != nil {
		t.Fatal(err)
	}
	if again := put(&Entry{DN: dn}); again == first || again == d.Lookup("dc=example,dc=org").First(AttrUUID) {
		t.Errorf("an identifier was given twice: %q", again)
	}
	if none := put(&Entry{DN: dn, Attrs: []Attribute{{Name: AttrUUID}}}); none != "" {
		t.Errorf("an entry without an identifier got %q", none)
	}
}
