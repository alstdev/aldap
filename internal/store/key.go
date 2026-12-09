package store

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// MinHalfBytes is the least size of a key half after decoding.
const MinHalfBytes = 32

// HalfBytes is the size of a half that NewHalf generates.
const HalfBytes = 32

// errHalfFormat says what a half must look like, never what it was.
var errHalfFormat = fmt.Errorf("a key half is standard base64 of at least %d bytes", MinHalfBytes)

// NewHalf returns a random key half in its text form (standard base64 and
// a newline), as written to a secret file.
func NewHalf() ([]byte, error) {
	raw := make([]byte, HalfBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	out := make([]byte, base64.StdEncoding.EncodedLen(len(raw))+1)
	base64.StdEncoding.Encode(out, raw)
	out[len(out)-1] = '\n'
	clear(raw)
	return out, nil
}

// ParseHalf decodes a key half from a secret file or a Keyholder answer:
// standard base64 with padding, surrounding blanks ignored, at least
// MinHalfBytes bytes. The error never contains the input.
func ParseHalf(text []byte) ([]byte, error) {
	t := bytes.TrimSpace(text)
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(t)))
	n, err := base64.StdEncoding.Strict().Decode(raw, t)
	if err != nil || n < MinHalfBytes {
		clear(raw)
		return nil, errHalfFormat
	}
	return raw[:n], nil
}

func checkHalf(h []byte) error {
	if len(h) < MinHalfBytes {
		return errHalfFormat
	}
	return nil
}

// Header keys of the meta bucket. The header is not encrypted.
var (
	bucketMeta = []byte("meta")
	keyMagic   = []byte("magic")
	keyID      = []byte("id")
	keySchema  = []byte("schema")
	keyDEK     = []byte("dek")
	keyChk     = []byte("check")
	keyDigest  = []byte("digest")
)

const (
	magic       = "aldap-store"
	idBytes     = 16
	dekBytes    = 32
	kekInfo     = "aldap-kek-v1"
	checkLabel  = "aldap-key-check-v1"
	dekAADLabel = "aldap-dek-v1"
	digestLabel = "aldap-header-v1"
)

// header is the open part of vault.db.
type header struct {
	id     [idBytes]byte
	schema uint32
	dek    []byte // nonce ‖ AES-256-GCM(KEK, DEK)
	check  []byte // HMAC-SHA256(KEK, checkLabel)
}

func (h *header) idHex() string { return hex.EncodeToString(h.id[:]) }

// newHeader creates a store identifier and a data key and wraps it.
func newHeader(half1, half2 []byte) (header, error) {
	h := header{schema: SchemaVersion}
	if _, err := rand.Read(h.id[:]); err != nil {
		return h, err
	}
	dek := make([]byte, dekBytes)
	defer clear(dek)
	if _, err := rand.Read(dek); err != nil {
		return h, err
	}
	return h.rewrap(dek, half1, half2)
}

// kek derives the key-encryption key (SPEC §16.2).
func (h *header) kek(half1, half2 []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(half1)+len(half2))
	ikm = append(append(ikm, half1...), half2...)
	defer clear(ikm)
	return hkdf.Key(sha256.New, ikm, h.id[:], kekInfo, 32)
}

func keyCheck(kek []byte) []byte {
	m := hmac.New(sha256.New, kek)
	m.Write([]byte(checkLabel))
	return m.Sum(nil)
}

func (h *header) dekAAD() []byte {
	return append([]byte(dekAADLabel), h.id[:]...)
}

// rewrap returns a copy of h whose DEK is wrapped under the KEK of the
// given halves.
func (h header) rewrap(dek, half1, half2 []byte) (header, error) {
	kek, err := h.kek(half1, half2)
	if err != nil {
		return h, err
	}
	defer clear(kek)
	aead, err := newAEAD(kek)
	if err != nil {
		return h, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return h, err
	}
	h.dek = aead.Seal(nonce, nonce, dek, h.dekAAD())
	h.check = keyCheck(kek)
	return h, nil
}

// open checks the key against the header and returns the data key.
func (h *header) open(half1, half2 []byte) ([]byte, error) {
	if len(half1) < MinHalfBytes || len(half2) < MinHalfBytes {
		return nil, ErrWrongKey
	}
	kek, err := h.kek(half1, half2)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	if subtle.ConstantTimeCompare(keyCheck(kek), h.check) != 1 {
		return nil, ErrWrongKey
	}
	aead, err := newAEAD(kek)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(h.dek) < n {
		return nil, ErrCorrupted
	}
	dek, err := aead.Open(nil, h.dek[:n], h.dek[n:], h.dekAAD())
	if err != nil || len(dek) != dekBytes {
		return nil, ErrCorrupted
	}
	return dek, nil
}

// digest covers every header field, so a damaged header reads as damaged,
// not as a wrong key.
func (h *header) digest() []byte {
	d := sha256.New()
	d.Write([]byte(digestLabel))
	d.Write([]byte(magic))
	d.Write(h.id[:])
	var s [4]byte
	binary.BigEndian.PutUint32(s[:], h.schema)
	d.Write(s[:])
	writeField(d, h.dek)
	writeField(d, h.check)
	return d.Sum(nil)
}

func writeField(w interface{ Write([]byte) (int, error) }, b []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b))) //nolint:gosec // header fields are a few dozen bytes
	_, _ = w.Write(n[:])                             //nolint:errcheck // hash writes never fail
	_, _ = w.Write(b)                                //nolint:errcheck // hash writes never fail
}

func (h *header) write(tx *bolt.Tx) error {
	b, err := tx.CreateBucketIfNotExists(bucketMeta)
	if err != nil {
		return err
	}
	var s [4]byte
	binary.BigEndian.PutUint32(s[:], h.schema)
	for _, kv := range []struct{ k, v []byte }{
		{keyMagic, []byte(magic)}, {keyID, h.id[:]}, {keySchema, s[:]},
		{keyDEK, h.dek}, {keyChk, h.check}, {keyDigest, h.digest()},
	} {
		if err := b.Put(kv.k, kv.v); err != nil {
			return err
		}
	}
	return nil
}

func readHeader(tx *bolt.Tx) (header, error) {
	var h header
	b := tx.Bucket(bucketMeta)
	if b == nil || string(b.Get(keyMagic)) != magic {
		return h, ErrCorrupted
	}
	id, schema := b.Get(keyID), b.Get(keySchema)
	if len(id) != idBytes || len(schema) != 4 {
		return h, ErrCorrupted
	}
	copy(h.id[:], id)
	h.schema = binary.BigEndian.Uint32(schema)
	h.dek = bytes.Clone(b.Get(keyDEK))
	h.check = bytes.Clone(b.Get(keyChk))
	if subtle.ConstantTimeCompare(h.digest(), b.Get(keyDigest)) != 1 {
		return h, ErrCorrupted
	}
	return h, nil
}

// IsKeyError reports whether err means the key halves are wrong.
func IsKeyError(err error) bool { return errors.Is(err, ErrWrongKey) }
