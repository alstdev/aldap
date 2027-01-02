// Package identity decides who a person is (SPEC §50.2): by the identifier
// the directory gives an entry when it creates it, never changes and never
// gives again, and by nothing else. The package has no input and no output:
// the copies of the directories, the sign-ins, the selection of
// administrators and the model of the rules ask it the same questions.
package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Attributes that hold the identifier of an entry.
const (
	AttrGUID = "objectGUID" // Active Directory
	AttrUUID = "entryUUID"  // RFC 4530
)

// Scheme says by what the records of the people of a directory are kept.
type Scheme int

const (
	// None is for a deployment that keeps nothing about people (no [store]):
	// nobody needs a key, and the directory is asked for none.
	None Scheme = iota
	// GUID is the objectGUID of kind = "ad".
	GUID
	// UUID is the entryUUID of kind = "generic" and of the own directory
	// (server.mode = standalone).
	UUID
)

// Of is the scheme of a directory of this kind, when something is kept about
// its people.
func Of(kind string) Scheme {
	if kind == "ad" {
		return GUID
	}
	return UUID
}

// Attr is the attribute the scheme reads from an entry; "" for None.
func (s Scheme) Attr() string {
	switch s {
	case GUID:
		return AttrGUID
	case UUID:
		return AttrUUID
	case None:
	}
	return ""
}

// Read takes the identifier from the values of Attr of an entry; ok is false
// without exactly one value of the right form: such an entry has no key and
// does not exist for the applications (SPEC §50.2, rule 2).
func (s Scheme) Read(values []string) (id string, ok bool) {
	if len(values) != 1 {
		return "", false
	}
	switch s {
	case GUID:
		return values[0], ValidGUID(values[0])
	case UUID:
		id = strings.ToLower(values[0])
		return id, ValidUUID(id)
	case None:
	}
	return "", false
}

// guidLen is the length of a raw objectGUID.
const guidLen = 16

// ValidGUID reports whether raw is an objectGUID as the directory returns
// it: 16 bytes that are not all zero.
func ValidGUID(raw string) bool {
	return len(raw) == guidLen && strings.Trim(raw, "\x00") != ""
}

// GUIDKey is the record key of a person of Active Directory: the raw
// objectGUID in hexadecimal digits.
func GUIDKey(raw string) string { return hex.EncodeToString([]byte(raw)) }

// GUIDString writes a raw objectGUID as a UUID: the first three parts are
// stored little-endian. "" for anything else than 16 bytes.
func GUIDString(raw string) string {
	b := []byte(raw)
	if len(b) != guidLen {
		return ""
	}
	h := hex.EncodeToString([]byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]})
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// uuidForm is the form of an entryUUID: 8-4-4-4-12 hexadecimal digits.
const uuidForm = "00000000-0000-0000-0000-000000000000"

// ValidUUID reports whether id is an entryUUID in lower-case digits that is
// not the nil one.
func ValidUUID(id string) bool {
	if len(id) != len(uuidForm) || id == uuidForm {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if uuidForm[i] == '-' {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// uuidKeyLen is the length of a key made of an entryUUID.
const uuidKeyLen = 2 * sha256.Size

// UUIDKey is the record key of a person of any other directory: the SHA-256
// of the entryUUID in lower-case digits (ValidUUID), in hexadecimal digits.
func UUIDKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// IsUUIDKey reports whether a record key has the form of UUIDKey. The keys
// that versions before 0.122.0 made of a DN or of an attribute have it too:
// the mark of the store tells them apart (SPEC §50.5).
func IsUUIDKey(key string) bool {
	if len(key) != uuidKeyLen {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}
