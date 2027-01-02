package identity

import (
	"strings"
	"testing"
)

const tUUID = "0f8b2c1e-5a77-4d1e-9f3b-2c6d8e9a0b1c"

// TestRead: exactly one value of the right form is an identifier (SPEC
// §50.2, rule 2; scenario 671).
func TestRead(t *testing.T) {
	guid := "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
	for _, c := range []struct {
		name   string
		s      Scheme
		values []string
		id     string
		ok     bool
	}{
		{"uuid", UUID, []string{tUUID}, tUUID, true},
		{"uuid in upper case", UUID, []string{strings.ToUpper(tUUID)}, tUUID, true},
		{"no value", UUID, nil, "", false},
		{"empty value", UUID, []string{""}, "", false},
		{"two values", UUID, []string{tUUID, tUUID}, "", false},
		{"nil uuid", UUID, []string{uuidForm}, uuidForm, false},
		{"without hyphens", UUID, []string{strings.ReplaceAll(tUUID, "-", "")}, "", false},
		{"in braces", UUID, []string{"{" + tUUID + "}"}, "", false},
		{"with a space", UUID, []string{tUUID + " "}, "", false},
		{"hyphen in the wrong place", UUID, []string{"0f8b2c1-e5a77-4d1e-9f3b-2c6d8e9a0b1c"}, "", false},
		{"a letter that is no digit", UUID, []string{"gf8b2c1e-5a77-4d1e-9f3b-2c6d8e9a0b1c"}, "", false},
		{"a name", UUID, []string{"alice.adams"}, "", false},
		{"guid", GUID, []string{guid}, guid, true},
		{"short guid", GUID, []string{guid[:15]}, "", false},
		{"long guid", GUID, []string{guid + "\x11"}, "", false},
		{"zero guid", GUID, []string{strings.Repeat("\x00", 16)}, "", false},
		{"two guids", GUID, []string{guid, guid}, "", false},
		{"uuid as a guid", GUID, []string{tUUID}, "", false},
		{"nothing kept", None, []string{tUUID}, "", false},
	} {
		id, ok := c.s.Read(c.values)
		if ok != c.ok || ok && id != c.id {
			t.Errorf("%s: %q, %t, want %q, %t", c.name, id, ok, c.id, c.ok)
		}
	}
}

// TestKey: the keys of Active Directory and of the other directories are
// never equal, even for the same bytes.
func TestKey(t *testing.T) {
	guid := "\x0f\x8b\x2c\x1e\x5a\x77\x4d\x1e\x9f\x3b\x2c\x6d\x8e\x9a\x0b\x1c"
	ad, other := GUIDKey(guid), UUIDKey(tUUID)
	if ad != strings.ReplaceAll(tUUID, "-", "") || other != "019e00f46e4a1da5076dba78824f3301adb85679f6d0e14d7b786d83f5d74edf" {
		t.Errorf("keys: %s, %s", ad, other)
	}
	if IsUUIDKey(ad) || !IsUUIDKey(other) || IsUUIDKey(strings.Repeat("z", 64)) {
		t.Errorf("IsUUIDKey: %t, %t", IsUUIDKey(ad), IsUUIDKey(other))
	}
	if None.Attr() != "" || GUID.Attr() != "objectGUID" || UUID.Attr() != "entryUUID" || Of("ad") != GUID || Of("generic") != UUID {
		t.Error("attributes of the schemes")
	}
}
