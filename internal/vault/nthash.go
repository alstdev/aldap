package vault

// This file: the NT hash of an own password (SPEC §26.5). It is kept in
// the sealed password record of the members of the group of
// [vault.nt_hash] only, computed when a password is set, changed or kept;
// nothing reads it yet. It is equivalent to the password: no API, event,
// log or copy of data has it.

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // The NT hash is MD4 by definition (MS-NLMP, NTOWFv1); it protects nothing here.

	"aldap/internal/store"
)

// ntState is the group of [vault.nt_hash] and the keys of its members as
// last read. An empty group is off; nil members are not known yet, and
// no NT hash is computed or removed until they are.
type ntState struct {
	group   string
	members map[string]struct{}
}

// SetNT sets the group of [vault.nt_hash] and the account keys of its
// members: a password set, changed or kept for a member from now on gets
// an NT hash. An empty group turns it off; nil members mean not known yet.
func (v *Vault) SetNT(group string, members map[string]struct{}) {
	v.nt.Store(&ntState{group: group, members: members})
}

// NTGroup returns the group of the last SetNT: "" while it is off.
func (v *Vault) NTGroup() string {
	if s := v.nt.Load(); s != nil {
		return s.group
	}
	return ""
}

// ntOf returns the NT hash of password when the account is a member of
// the group, else "". ntMu is held for reading (putOwn).
func (v *Vault) ntOf(key string, password []byte) string {
	s := v.nt.Load()
	if s == nil || s.group == "" || s.members == nil {
		return ""
	}
	if _, ok := s.members[key]; !ok {
		return ""
	}
	return ntHash(password)
}

// PruneNT removes the NT hash of every account that is not a member as
// of the last SetNT, and every NT hash while it is off. With members not
// known yet it removes nothing. It returns how many were removed.
func (v *Vault) PruneNT() (int, error) {
	s := v.nt.Load()
	if s != nil && s.group != "" && s.members == nil {
		return 0, nil
	}
	keep := func(key string) bool {
		if s == nil || s.group == "" {
			return false
		}
		_, ok := s.members[key]
		return ok
	}
	// The records being written with the state before the last SetNT are
	// in the store once the lock is taken.
	v.ntMu.Lock()
	keys, err := v.ntKeys()
	v.ntMu.Unlock()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, key := range keys {
		if keep(key) {
			continue
		}
		removed, err := v.removeNT(key)
		if err != nil {
			return n, err
		}
		if removed {
			n++
		}
	}
	return n, nil
}

// removeNT removes the NT hash of one account; false when it is gone
// already, with the password or without it.
func (v *Vault) removeNT(key string) (bool, error) {
	defer v.passwords.lock(key)()
	r, err := v.password(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	case r.NT == "":
		return false, nil
	}
	r.NT = ""
	return true, v.putPassword(key, r)
}

// NTCount returns how many accounts have an NT hash.
func (v *Vault) NTCount() (int, error) {
	keys, err := v.ntKeys()
	return len(keys), err
}

// ntKeys returns the keys of the password records with an NT hash.
func (v *Vault) ntKeys() ([]string, error) {
	var keys []string
	err := v.st.ForEach(store.BucketPasswords, func(key string, raw []byte) error {
		var r struct {
			NT string `json:"nt"`
		}
		if json.Unmarshal(raw, &r) == nil && r.NT != "" {
			keys = append(keys, key)
		}
		return nil
	})
	return keys, storeErr(err)
}

// ntHash is MD4 over the password in UTF-16LE, in hex (MS-NLMP §3.3.1,
// NTOWFv1).
func ntHash(password []byte) string {
	units := utf16.Encode([]rune(string(password)))
	b := make([]byte, 0, 2*len(units))
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	h := md4.New()    //nolint:gosec // MD4 is the NT hash itself (MS-NLMP, NTOWFv1).
	_, _ = h.Write(b) // a hash.Hash never fails to write
	clear(b)
	return hex.EncodeToString(h.Sum(nil))
}
