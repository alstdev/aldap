package vault

// This file: password hashes imported from another directory (SPEC
// §26.3). A hash of an allowed scheme is kept as it came; the first
// sign-in that matches it replaces it with an argon2id hash and marks the
// password «must be changed» when it breaks the policy. Unsalted, MD5
// based and plain values are refused.

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // {SSHA} of imported hashes is SHA-1 by definition; it is replaced at the first sign-in
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"aldap/internal/store"
)

// ViaImport marks a password kept as the hash of another directory.
const ViaImport = "import"

// Limits of imported hashes: a cost above them would make one sign-in
// hold a hash slot for seconds.
const (
	MaxImportedShaCryptRounds = 1000000
	MaxImportedBcryptCost     = 14
	// MaxImportedArgon2Factor bounds the memory, the time and the use of
	// the processor of an imported argon2 hash: this many times those of
	// [vault.hash].
	MaxImportedArgon2Factor = 4
	minImportedSalt         = 4
	// maxShaCryptPassword is the longest password SHA-crypt is computed
	// for, in bytes; the crypt library takes no longer one, and every round
	// hashes the whole password.
	maxShaCryptPassword = 512
)

// Refusals of imported hashes. Their texts never carry the value.
var (
	// ErrWeakHash refuses an unsalted, MD5-based or plain value.
	ErrWeakHash = errors.New("vault: the password value is unsalted, MD5-based or plain text")
	// ErrUnknownHash refuses a scheme that is not imported or a value
	// that does not parse.
	ErrUnknownHash = errors.New("vault: the password hash scheme is not supported")
	// ErrHashCost refuses a hash whose costs are above the limits.
	ErrHashCost = errors.New("vault: the costs of the password hash are above the limits")
)

// Scheme names of the report; a scheme that is not known is SchemeOther.
const (
	SchemePlain = "plain"
	SchemeOther = "other"
)

// legacyKind is the kind of an imported hash.
type legacyKind int

const (
	kindSSHA legacyKind = iota + 1
	kindArgon2
	kindShaCrypt
	kindBcrypt
)

// legacyHash is a parsed imported hash.
type legacyHash struct {
	kind legacyKind
	// salted SHA: the digest, the salt and the hash function.
	newHash func() hash.Hash
	digest  []byte
	salt    []byte
	// argon2: argon2id or argon2i, the costs.
	argon2id bool
	params   Params
	// SHA-crypt: SHA-512 or SHA-256, the rounds and the encoded hash.
	sha512 bool
	rounds int
	enc    string
	// bcrypt: the whole crypt string.
	raw []byte
}

// ImportedScheme names the scheme of a userPassword value of another
// directory («{SSHA}», «{CRYPT}», «plain», …) and refuses it with
// ErrWeakHash, ErrUnknownHash or ErrHashCost when it is not imported. The
// value itself never appears in the result.
func ImportedScheme(value string) (string, error) {
	scheme, _, err := parseImported(value)
	return scheme, err
}

// ImportedScheme is ImportedScheme of the package that also refuses an
// argon2 hash above the limits of [vault.hash] in force.
func (v *Vault) ImportedScheme(value string) (string, error) {
	scheme, l, err := parseImported(value)
	if err == nil {
		err = v.importedWithin(l)
	}
	return scheme, err
}

// importedWithin refuses an argon2 hash that costs more than
// MaxImportedArgon2Factor times [vault.hash] with ErrHashCost: an unknown
// name costs as much as the slowest stored hash (Dummy). The limit is
// never below that of the lowest [vault.hash].
func (v *Vault) importedWithin(l legacyHash) error {
	if l.kind != kindArgon2 {
		return nil
	}
	own, least := v.h.params(), Params{Memory: MinMemoryKiB, Time: MinTime, Threads: MinThreads}
	if l.params.Memory > MaxImportedArgon2Factor*max(own.Memory, least.Memory) ||
		l.params.work() > MaxImportedArgon2Factor*max(own.work(), least.work()) ||
		l.params.passes() > MaxImportedArgon2Factor*max(own.passes(), least.passes()) {
		return ErrHashCost
	}
	return nil
}

// parseImported parses a userPassword value of another directory.
func parseImported(value string) (string, legacyHash, error) {
	if !strings.HasPrefix(value, "{") {
		return SchemePlain, legacyHash{}, ErrWeakHash
	}
	end := strings.IndexByte(value, '}')
	if end < 2 || end > 16 {
		return SchemeOther, legacyHash{}, ErrUnknownHash
	}
	name := strings.ToUpper(value[1:end])
	for _, r := range name {
		if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return SchemeOther, legacyHash{}, ErrUnknownHash
		}
	}
	scheme, rest := "{"+name+"}", value[end+1:]
	var l legacyHash
	var err error
	switch name {
	case "SSHA":
		l, err = parseSSHA(sha1.New, rest)
	case "SSHA256":
		l, err = parseSSHA(sha256.New, rest)
	case "SSHA512":
		l, err = parseSSHA(sha512.New, rest)
	case "ARGON2":
		l, err = parseArgon2(rest)
	case "CRYPT":
		l, err = parseCrypt(rest)
	case "MD5", "SMD5", "SHA", "SHA256", "SHA384", "SHA512", "CLEARTEXT", "CLEAR", "PLAIN":
		err = ErrWeakHash
	default:
		err = ErrUnknownHash
	}
	return scheme, l, err
}

// parseSSHA parses base64(digest + salt) of a salted SHA.
func parseSSHA(newHash func() hash.Hash, s string) (legacyHash, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return legacyHash{}, ErrUnknownHash
	}
	size := newHash().Size()
	if len(raw) < size+minImportedSalt {
		return legacyHash{}, ErrWeakHash
	}
	if len(raw) > size+64 {
		return legacyHash{}, ErrUnknownHash
	}
	return legacyHash{kind: kindSSHA, newHash: newHash, digest: raw[:size], salt: raw[size:]}, nil
}

// parseArgon2 parses «$argon2id$v=19$m=…,t=…,p=…$salt$hash» (or argon2i)
// with the bounds of the own hashes.
func parseArgon2(s string) (legacyHash, error) {
	f := strings.Split(s, "$")
	if len(f) != 6 || f[0] != "" || (f[1] != "argon2id" && f[1] != "argon2i") || f[2] != "v="+strconv.Itoa(argon2.Version) {
		return legacyHash{}, ErrUnknownHash
	}
	p, ok := decodeCosts(f[3])
	if !ok {
		return legacyHash{}, ErrHashCost
	}
	salt, err1 := b64.DecodeString(strings.TrimRight(f[4], "="))
	key, err2 := b64.DecodeString(strings.TrimRight(f[5], "="))
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return legacyHash{}, ErrUnknownHash
	}
	return legacyHash{kind: kindArgon2, argon2id: f[1] == "argon2id", params: p, salt: salt, digest: key}, nil
}

// parseCrypt parses the value of {CRYPT}: SHA-crypt ($5$, $6$) and bcrypt
// ($2a$, $2b$, $2y$) are imported; DES, MD5-crypt and the rest are weak.
func parseCrypt(s string) (legacyHash, error) {
	switch {
	case strings.HasPrefix(s, "$5$"), strings.HasPrefix(s, "$6$"):
		return parseShaCrypt(s)
	case strings.HasPrefix(s, "$2a$"), strings.HasPrefix(s, "$2b$"), strings.HasPrefix(s, "$2y$"):
		return parseBcrypt(s)
	}
	return legacyHash{}, ErrWeakHash
}

// parseShaCrypt parses «$5$[rounds=N$]salt$hash».
func parseShaCrypt(s string) (legacyHash, error) {
	l := legacyHash{kind: kindShaCrypt, sha512: s[1] == '6', rounds: shaCryptDefaultRounds}
	rest := s[3:]
	if r, ok := strings.CutPrefix(rest, "rounds="); ok {
		n, after, found := strings.Cut(r, "$")
		v, err := strconv.ParseUint(n, 10, 32)
		if !found || err != nil || n == "" || n[0] == '0' && n != "0" {
			return legacyHash{}, ErrUnknownHash
		}
		l.rounds = int(min(max(v, shaCryptMinRounds), shaCryptMaxRounds))
		rest = after
	}
	salt, enc, found := strings.Cut(rest, "$")
	want := 43
	if l.sha512 {
		want = 86
	}
	if !found || len(salt) > shaCryptMaxSalt || strings.ContainsAny(salt, "\n:") || len(enc) != want || !cryptChars(enc) {
		return legacyHash{}, ErrUnknownHash
	}
	if l.rounds > MaxImportedShaCryptRounds {
		return legacyHash{}, ErrHashCost
	}
	l.salt, l.enc = []byte(salt), enc
	return l, nil
}

// parseBcrypt parses «$2b$NN$» and 53 characters of salt and hash.
func parseBcrypt(s string) (legacyHash, error) {
	if len(s) != 60 || s[6] != '$' || !cryptChars(s[7:]) {
		return legacyHash{}, ErrUnknownHash
	}
	cost, err := strconv.Atoi(s[4:6])
	if err != nil || cost < bcrypt.MinCost {
		return legacyHash{}, ErrUnknownHash
	}
	if cost > MaxImportedBcryptCost {
		return legacyHash{}, ErrHashCost
	}
	return legacyHash{kind: kindBcrypt, raw: []byte(s)}, nil
}

func cryptChars(s string) bool {
	for i := range len(s) {
		if strings.IndexByte(cryptAlphabet, s[i]) < 0 {
			return false
		}
	}
	return true
}

// verify compares password with the hash in constant time.
func (l legacyHash) verify(password []byte) bool {
	switch l.kind {
	case kindSSHA:
		h := l.newHash()
		h.Write(password)
		h.Write(l.salt)
		return subtle.ConstantTimeCompare(h.Sum(nil), l.digest) == 1
	case kindArgon2:
		n := uint32(len(l.digest)) //nolint:gosec // parseArgon2 bounds the length
		var got []byte
		if l.argon2id {
			got = argon2.IDKey(password, l.salt, l.params.Time, l.params.Memory, l.params.Threads, n)
		} else {
			got = argon2.Key(password, l.salt, l.params.Time, l.params.Memory, l.params.Threads, n)
		}
		return subtle.ConstantTimeCompare(got, l.digest) == 1
	case kindShaCrypt:
		if len(password) > maxShaCryptPassword {
			return false
		}
		got := shaCrypt(l.sha512, password, l.salt, l.rounds)
		return subtle.ConstantTimeCompare([]byte(got), []byte(l.enc)) == 1
	case kindBcrypt:
		return bcrypt.CompareHashAndPassword(l.raw, password) == nil
	}
	return false
}

// verifyImported compares password with an imported hash in a hash slot.
func (v *Vault) verifyImported(ctx context.Context, value string, password []byte) (bool, error) {
	_, l, err := parseImported(value)
	if err != nil {
		return false, fmt.Errorf("vault: imported password hash: %w", store.ErrCorrupted)
	}
	start := time.Now()
	release, err := v.h.acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	ok := l.verify(password)
	if c, timed := l.importedCostOf(); timed && len(password) <= maxShaCryptPassword {
		v.imported.note(c, len(password), time.Since(start))
	}
	return ok, nil
}

// sameAs compares password with a stored hash: an own argon2id hash or an
// imported one.
func (v *Vault) sameAs(ctx context.Context, stored string, password []byte) (bool, error) {
	if strings.HasPrefix(stored, "{") {
		return v.verifyImported(ctx, stored, password)
	}
	ok, _, err := v.h.verify(ctx, stored, password)
	return ok, err
}

// ImportHash keeps value, the password hash of another directory, for an
// account without an own password, or in place of the hash imported for
// it before (SPEC §26.3). It reports whether the record changed. An
// account with an own password keeps it: ErrHasPassword. A value of a
// scheme that is not imported is refused as ImportedScheme refuses it.
func (v *Vault) ImportHash(a Account, value string) (bool, error) {
	if a.Key == "" {
		return false, errors.New("vault: account key is required")
	}
	if _, err := v.ImportedScheme(value); err != nil {
		return false, err
	}
	defer v.passwords.lock(a.Key)()
	cur, err := v.password(a.Key)
	switch {
	case err == nil && !cur.Imported:
		return false, ErrHasPassword
	case err == nil && cur.Hash == value:
		return false, nil
	case err != nil && !errors.Is(err, ErrNotFound):
		return false, err
	}
	names := append([]string{a.Name}, a.Names...)
	if err := v.putPassword(a.Key, &passwordRecord{Hash: value, Set: v.now().UTC(), Via: ViaImport, Imported: true, Names: names}); err != nil {
		return false, err
	}
	return true, nil
}

// HasOwn reports whether the account has an own password that is not an
// imported hash waiting for the first sign-in.
func (v *Vault) HasOwn(key string) (bool, error) {
	r, err := v.password(key)
	switch {
	case err == nil:
		return !r.Imported, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// HasImported reports whether value is the hash an import kept for the
// account, still waiting for the first sign-in.
func (v *Vault) HasImported(key, value string) (bool, error) {
	r, err := v.password(key)
	switch {
	case err == nil:
		return r.Imported && subtle.ConstantTimeCompare([]byte(r.Hash), []byte(value)) == 1, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// MustChange reports whether the password of the account was kept
// although it breaks the policy or is breached: the user page asks for a
// new one (SPEC §26.3).
func (v *Vault) MustChange(key string) (bool, error) {
	r, err := v.password(key)
	switch {
	case err == nil:
		return r.MustChange, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// checkImported is Check for an imported hash, which start began: a
// wrong password takes as long as the placeholder hash of an unknown name
// (SPEC §18.1). It waits the rest of that time and computes nothing more;
// before the first placeholder it computes one, which also gives the
// average.
func (v *Vault) checkImported(ctx context.Context, key string, r *passwordRecord, password []byte, start time.Time) (Outcome, error) {
	ok, err := v.verifyImported(ctx, r.Hash, password)
	if err != nil {
		return Wrong, err
	}
	if !ok {
		target := v.DummyCost(len(password))
		if target == 0 {
			if err := v.h.dummy(ctx, password); err != nil {
				return Wrong, err
			}
			v.waitImported(ctx, start, len(password))
			return Wrong, nil
		}
		if wait := target - time.Since(start); wait > 0 {
			v.sleep(ctx, wait)
		}
		return Wrong, nil
	}
	v.replaceImported(ctx, key, r, password)
	return OK, nil
}

// replaceImported keeps an argon2id hash of a password that matched an
// imported hash, marked «must be changed» when it breaks the policy or
// is breached. The sign-in already succeeded: a failure is only logged,
// and the imported hash stays until the next sign-in.
func (v *Vault) replaceImported(ctx context.Context, key string, r *passwordRecord, password []byte) {
	fresh, err := v.h.hash(ctx, password)
	if err != nil {
		v.log.Warn("imported password hash not replaced", "err", err)
		return
	}
	must := true
	if pol, err := v.Policy(); err == nil {
		must = v.checkNew(pol, pol.CheckOwn(password, r.Names), Account{Names: r.Names}, password) != nil
	}
	defer v.passwords.lock(key)()
	cur, err := v.password(key)
	if err != nil || !cur.Imported || !bytes.Equal([]byte(cur.Hash), []byte(r.Hash)) {
		return // changed meanwhile
	}
	// It is the same password: everything else the record says about it
	// stays, such as a change an administrator requires (SPEC §31.9).
	cur.Hash, cur.Imported, cur.Names, cur.MustChange = fresh, false, nil, must
	if err := v.putOwn(key, cur, password); err != nil {
		v.log.Warn("imported password hash not replaced", "err", err)
	}
}
