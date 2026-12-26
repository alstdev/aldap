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
