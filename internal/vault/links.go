package vault

// This file: the links for setting a password (SPEC §18.5), for signing
// in to the admin console (SPEC §32.1, §32.2) and for connecting 2FA
// (SPEC §35.4).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Purposes of a link.
const (
	// PurposePassword sets an own password (a new user or a forgotten
	// password).
	PurposePassword = "password"
	// PurposeConsole sets the password of the admin console of an
	// account with a role and connects its 2FA when no 2FA is connected
	// with a link (SPEC §32.1, §32.2).
	PurposeConsole = "console"
	// PurposeTOTP connects 2FA to an account that signs in with the
	// password of the directory (SPEC §35.4).
	PurposeTOTP = "totp"
)

// Reasons a link is revoked (event data.reason).
const (
	RevokedReplaced = "replaced"
	RevokedAttempts = "attempts"
	RevokedExpired  = "expired"
	RevokedByAdmin  = "revoked"
	// RevokedUpgrade: a link for connecting the 2FA of the console that
	// was made before one 2FA per account (SPEC §32.1).
	RevokedUpgrade = "upgrade"
	// RevokedRole: a console link of an account that lost its role in
	// the console (SPEC §32.2).
	RevokedRole = "role"
)

// Code of a link: 60 random bits as twelve Crockford Base32 symbols,
// written XXXX-XXXX-XXXX.
const (
	codeSymbols  = 12
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	// maxCodeInput bounds what ParseCode reads.
	maxCodeInput = 64
	macLabelLink = "link"
)

// errCodeFormat reports a string that is not a code; the text never
// carries the string.
var errCodeFormat = errors.New("vault: not a link code")

// newCode returns a random code in its canonical form (twelve symbols).
func newCode() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	v := binary.BigEndian.Uint64(b[:]) >> 4 // 60 bits
	out := make([]byte, codeSymbols)
	for i := codeSymbols - 1; i >= 0; i-- {
		out[i] = codeAlphabet[v&31]
		v >>= 5
	}
	return string(out), nil
}

// FormatCode writes a canonical code as XXXX-XXXX-XXXX.
func FormatCode(canonical string) string {
	if len(canonical) != codeSymbols {
		return canonical
	}
	return canonical[:4] + "-" + canonical[4:8] + "-" + canonical[8:]
}

// ParseCode reads a code as people type it and returns its canonical
// form: case and hyphens do not count, spaces are dropped, and the
// letters Crockford Base32 reads as digits are accepted (O as 0, I and L
// as 1).
func ParseCode(s string) (string, error) {
	if len(s) > maxCodeInput {
		return "", errCodeFormat
	}
	out := make([]byte, 0, codeSymbols)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(codeAlphabet, c) < 0 || len(out) == codeSymbols {
			return "", errCodeFormat
		}
		out = append(out, c)
	}
	if len(out) != codeSymbols {
		return "", errCodeFormat
	}
	return string(out), nil
}

// linkRecord is the value of one account in the links bucket. The code is
// not in it: only its HMAC under a key of the store.
type linkRecord struct {
	MAC      []byte    `json:"mac"`
	Purpose  string    `json:"purpose"`
	Account  string    `json:"account"`
	By       string    `json:"by"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	Attempts int       `json:"attempts,omitempty"`
	// MACKey is the account key the code was bound to when the record
	// moved to a new key since (SPEC §16.1); empty: the record key.
	MACKey string `json:"mac_key,omitempty"`
}

// MovedLink returns the edit of a link record that moves from the account
// key from to another (SPEC §16.1): the code stays bound to from, so the
// link keeps working under the new key.
func MovedLink(from string) func([]byte) ([]byte, error) {
	return func(raw []byte) ([]byte, error) {
		var r linkRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("vault: link record: %w", store.ErrCorrupted)
		}
		if r.MACKey == "" {
			r.MACKey = from
		}
		return json.Marshal(r)
	}
}

// Link is a created link. Code is shown once and kept nowhere.
type Link struct {
	Code    string
	Purpose string
	Expires time.Time
}

// LinkInfo describes the link of an account without its code.
type LinkInfo struct {
	Purpose string
	By      string
	Created time.Time
	Expires time.Time
}

func validPurpose(p string) bool {
	return p == PurposePassword || p == PurposeConsole || p == PurposeTOTP
}

// linkBucket returns the bucket of the links of a purpose: an account
// has at most one link of each purpose.
func linkBucket(purpose string) string {
	switch purpose {
	case PurposeConsole:
		return store.BucketConsoleLinks
	case PurposeTOTP:
		return store.BucketTOTPLinks
	}
	return store.BucketLinks
}

// linkBuckets are the buckets of every purpose.
var linkBuckets = []string{store.BucketLinks, store.BucketConsoleLinks, store.BucketTOTPLinks}

// linkMAC is what the store keeps of a code: bound to the account and the
// purpose, so a code moved to another record does not match.
func (v *Vault) linkMAC(key, purpose, code string) ([]byte, error) {
	return v.st.MAC(macLabelLink, []byte(key), []byte(purpose), []byte(code))
}

func (v *Vault) link(bucket, key string) (*linkRecord, error) {
	raw, err := v.st.Get(bucket, key)
	if err != nil {
		return nil, storeErr(err)
	}
	var r linkRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("vault: link record: %w", store.ErrCorrupted)
	}
	return &r, nil
}

func (v *Vault) putLink(bucket, key string, r *linkRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return v.st.Put(bucket, key, raw)
}

// putLinkCheck writes r, a record that no code matches, under its own key
// of the settings bucket: the same sealing and the same write to disk as
// a counted attempt of a live link.
func (v *Vault) putLinkCheck(r *linkRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return v.st.Put(store.BucketSettings, settingLinkCheck, raw)
}

func (v *Vault) linkEvent(kind, level string, r *linkRecord, by, reason string) {
	data := map[string]any{"purpose": r.Purpose, "by": by, "expires": r.Expires.UTC().Format(time.RFC3339)}
	if reason != "" {
		data["reason"] = reason
	}
	v.ev.Emit(events.Event{Event: kind, Level: level, Account: r.Account, Data: data})
}

// revoke removes a link and reports it. A guessed code is worth a look:
// that reason is reported one level higher.
func (v *Vault) revoke(bucket, key string, r *linkRecord, by, reason string) error {
	if err := v.st.Delete(bucket, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	level := events.LevelLow
	if reason == RevokedAttempts {
		level = events.LevelMedium
	}
	v.linkEvent(events.PasswordLinkRevoked, level, r, by, reason)
	return nil
}

// CreateLink creates the link of an account for a purpose; a link of the
// same purpose the account already has is revoked (SPEC §18.5). by names
// the administrator. The code is returned once.
func (v *Vault) CreateLink(a Account, purpose, by string) (Link, error) {
	if a.Key == "" {
		return Link{}, errors.New("vault: account key is required")
	}
	if !validPurpose(purpose) {
		return Link{}, fmt.Errorf("vault: unknown link purpose %q", purpose)
	}
	code, err := newCode()
	if err != nil {
		return Link{}, err
	}
	mac, err := v.linkMAC(a.Key, purpose, code)
	if err != nil {
		return Link{}, err
	}
	now := v.now().UTC()
	rec := &linkRecord{MAC: mac, Purpose: purpose, Account: a.Name, By: by, Created: now, Expires: now.Add(v.LinkTTL())}
	bucket := linkBucket(purpose)
	defer v.links.lock(a.Key)()
	old, err := v.link(bucket, a.Key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Link{}, err
	}
	if err := v.putLink(bucket, a.Key, rec); err != nil {
		return Link{}, err
	}
	if old != nil {
		v.linkEvent(events.PasswordLinkRevoked, events.LevelLow, old, by, RevokedReplaced)
	}
	v.linkEvent(events.PasswordLinkCreated, events.LevelMedium, rec, by, "")
	return Link{Code: FormatCode(code), Purpose: purpose, Expires: rec.Expires}, nil
}

// LinkOf describes the link of a purpose of an account that is still
// valid.
func (v *Vault) LinkOf(key, purpose string) (LinkInfo, bool, error) {
	r, err := v.link(linkBucket(purpose), key)
	if errors.Is(err, ErrNotFound) {
		return LinkInfo{}, false, nil
	}
	if err != nil {
		return LinkInfo{}, false, err
	}
	if !v.now().Before(r.Expires) {
		return LinkInfo{}, false, nil
	}
	return LinkInfo{Purpose: r.Purpose, By: r.By, Created: r.Created, Expires: r.Expires}, true, nil
}

// Links describes every link of a purpose that is still valid, by
// account key.
func (v *Vault) Links(purpose string) (map[string]LinkInfo, error) {
	now := v.now()
	out := map[string]LinkInfo{}
	err := v.st.ForEach(linkBucket(purpose), func(k string, raw []byte) error {
		var r linkRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("vault: link record: %w", store.ErrCorrupted)
		}
		if now.Before(r.Expires) {
			out[k] = LinkInfo{Purpose: r.Purpose, By: r.By, Created: r.Created, Expires: r.Expires}
		}
		return nil
	})
	return out, err
}

// RevokeLink removes the link of a purpose of an account; ErrNotFound
// when it has none.
func (v *Vault) RevokeLink(a Account, purpose, by string) error {
	bucket := linkBucket(purpose)
	defer v.links.lock(a.Key)()
	r, err := v.link(bucket, a.Key)
	if err != nil {
		return err
	}
	return v.revoke(bucket, a.Key, r, by, RevokedByAdmin)
}

// SweepLinks removes the links of every purpose whose time has passed at
// now.
func (v *Vault) SweepLinks(now time.Time) int {
	past := func(r *linkRecord) bool { return !now.Before(r.Expires) }
	n := 0
	for _, bucket := range linkBuckets {
		var expired []string
		err := v.st.ForEach(bucket, func(k string, raw []byte) error {
			var r linkRecord
			if json.Unmarshal(raw, &r) == nil && past(&r) {
				expired = append(expired, k)
			}
			return nil
		})
		if err != nil {
			return n // locked or unreadable: the next sweep tries again
		}
		for _, k := range expired {
			switch gone, err := v.revokeIf(bucket, k, RevokedExpired, past); {
			case err != nil:
				v.log.Warn("expired link not removed", "err", err)
			case gone:
				n++
			}
		}
	}
	return n
}

// revokeIf removes the link of one account when match holds for it as it
// is now (nil: always); false without such a link.
func (v *Vault) revokeIf(bucket, key, reason string, match func(r *linkRecord) bool) (bool, error) {
	defer v.links.lock(key)()
	r, err := v.link(bucket, key)
	if errors.Is(err, ErrNotFound) || err == nil && match != nil && !match(r) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, v.revoke(bucket, key, r, "", reason)
}

// verifyLink checks the pair of account and code for a purpose. Every
// failure is ErrLink, and every failure costs the same work: a nil
// account (unknown name) and a malformed code are compared against a
// record that cannot match. A wrong code counts against the link; after
// max_attempts of them the link is revoked. A refusal without a link
// writes a record that no code matches in place of that count, so that
// the answer time does not tell which names have a link. The lock of the
// links of the account is held.
func (v *Vault) verifyLink(a *Account, code, purpose string) error {
	canonical, perr := ParseCode(code)
	bucket := linkBucket(purpose)
	key := ""
	if a != nil {
		key = a.Key
	}
	var rec *linkRecord
	if a != nil {
		var err error
		rec, err = v.link(bucket, key)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	macKey := key
	if rec != nil && rec.MACKey != "" {
		macKey = rec.MACKey
	}
	got, err := v.linkMAC(macKey, purpose, canonical)
	if err != nil {
		return err
	}
	want := make([]byte, len(got))
	if rec != nil {
		want = rec.MAC
	}
	match := hmac.Equal(got, want) && perr == nil && rec != nil && rec.Purpose == purpose
	if rec == nil {
		now := v.now()
		check := linkRecord{MAC: want, Purpose: purpose, Created: now, Expires: now, Attempts: 1}
		if err := v.putLinkCheck(&check); err != nil {
			return err
		}
		return ErrLink
	}
	if !v.now().Before(rec.Expires) {
		if err := v.revoke(bucket, key, rec, "", RevokedExpired); err != nil {
			return err
		}
		return ErrLink
	}
	if match {
		return nil
	}
	rec.Attempts++
	if rec.Attempts >= v.config().LinkMaxAttempts {
		if err := v.revoke(bucket, key, rec, "", RevokedAttempts); err != nil {
			return err
		}
		return ErrLink
	}
	if err := v.putLink(bucket, key, rec); err != nil {
		return err
	}
	return ErrLink
}

// RedeemLink uses the link of an account once: the pair of account and
// code is checked for the purpose, then action runs, and when it
// succeeds the link is removed. a is nil for a name that denotes no
// account: the answer and the work are the same as for a wrong code.
// When action fails its error is returned and the link stays valid, so a
// refused new password does not cost the link. A password link also
// revokes the passwords of applications of the account.
func (v *Vault) RedeemLink(a *Account, code, purpose string, action func() error) error {
	if !validPurpose(purpose) {
		return fmt.Errorf("vault: unknown link purpose %q", purpose)
	}
	if a != nil {
		defer v.links.lock(a.Key)()
	}
	if err := v.verifyLink(a, code, purpose); err != nil {
		return err
	}
	if err := action(); err != nil {
		return err
	}
	bucket := linkBucket(purpose)
	rec, err := v.link(bucket, a.Key)
	if err != nil {
		return err
	}
	if purpose == PurposePassword {
		// A password set with a link of an administrator is a reset: the
		// passwords of applications stop too (SPEC §31.5). On a failure
		// the link stays valid.
		if _, err := v.RevokeAppPasswords(*a, rec.By); err != nil {
			return err
		}
	}
	if err := v.st.Delete(bucket, a.Key); err != nil {
		return storeErr(err)
	}
	v.linkEvent(events.PasswordLinkUsed, events.LevelLow, rec, rec.By, "")
	return nil
}

// SetPasswordByLink sets the own password of an account with its link
// (SPEC §18.5): ErrLink for every wrong pair of name and code, a
// PolicyError for a password the policy refuses (the link stays valid).
func (v *Vault) SetPasswordByLink(ctx context.Context, a *Account, code string, password []byte) error {
	return v.RedeemLink(a, code, PurposePassword, func() error {
		return v.SetPassword(ctx, *a, password, ViaLink)
	})
}
