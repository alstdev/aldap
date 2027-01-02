package dirstate

// This file: the access state of a directory account (SPEC §17.2), read
// from the service fields kept with the directory copy (SPEC §17.1).

import (
	"math"
	"strconv"
	"strings"
	"time"

	"aldap/internal/identity"
)

// Service attributes of an Active Directory account (SPEC §17.1). The
// copy keeps them besides the attributes of the profile; clients receive
// them only through the profile rules.
const (
	AttrSAMAccountName     = "sAMAccountName"
	AttrUserPrincipalName  = "userPrincipalName"
	AttrUserAccountControl = "userAccountControl"
	AttrAccountExpires     = "accountExpires"
	AttrLockoutTime        = "lockoutTime"
)

// uacAccountDisable is the ACCOUNTDISABLE flag of userAccountControl
// (MS-ADTS 2.2.16).
const uacAccountDisable = 0x2

// Refusal reasons of the access state (bind_fail.reason).
const (
	ReasonDisabled = "disabled"
	ReasonExpired  = "expired"
	ReasonLockout  = "locked_in_ad"
)

// Account holds the service fields of one directory account. DN is the
// upstream DN. UAC, Expires and Lockout are the raw AD values (accountExpires
// and lockoutTime in 100 ns intervals since 1601-01-01 UTC); zero means not
// set.
type Account struct {
	// GUID is the raw objectGUID of an Active Directory account, ID the
	// entryUUID in lower-case digits of any other one: what its records are
	// found by, and nothing else is (SPEC §50.2).
	GUID    string `json:"guid,omitempty"`
	ID      string `json:"id,omitempty"`
	DN      string `json:"dn"`
	SAM     string `json:"sam,omitempty"`
	UPN     string `json:"upn,omitempty"`
	UAC     int64  `json:"uac,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Lockout int64  `json:"lockout,omitempty"`
	// NoID: the account has no record key, and for the applications it does
	// not exist. Shared, with NoID: it has one, and another entry has it too
	// (identity.Repeated), so the records would be of both; a block or a lock
	// under the key holds for both (OwnKey).
	NoID   bool `json:"no_id,omitempty"`
	Shared bool `json:"shared,omitempty"`
}

// Identify reads the identifier of the account from the values of its entry.
func (a *Account) Identify(s identity.Scheme, values func(attr string) []string) {
	if s == identity.None {
		return
	}
	id, ok := s.Read(values(s.Attr()))
	switch {
	case !ok:
		a.NoID = true
	case s == identity.GUID:
		a.GUID = id
	default:
		a.ID = id
	}
}

// Key is the key of the records of the account: the hex objectGUID, or the
// SHA-256 of the entryUUID. An account with NoID has none ("").
func (a *Account) Key() string {
	if a.NoID {
		return ""
	}
	return a.OwnKey()
}

// OwnKey is Key, also of an account that shares its key with another entry:
// for what keeps people out and for the search of such accounts, never for a
// password or 2FA. An identifier that a version before 0.122.0 stored and
// that is no entryUUID gives none.
func (a *Account) OwnKey() string {
	switch {
	case a.GUID != "":
		return identity.GUIDKey(a.GUID)
	case identity.ValidUUID(a.ID):
		return identity.UUIDKey(a.ID)
	}
	return ""
}

// Identifier is the scheme and the value of the identifier of the account:
// what its entry is looked for by in the directory.
func (a *Account) Identifier() (identity.Scheme, string) {
	if a.GUID != "" {
		return identity.GUID, a.GUID
	}
	return identity.UUID, a.ID
}

// Share sets or takes away Shared of an account with a key.
func (a *Account) Share(on bool) { a.Shared, a.NoID = on, on }

// Name is the account name for people: sAMAccountName, else the UPN,
// else the DN.
func (a *Account) Name() string {
	switch {
	case a.SAM != "":
		return a.SAM
	case a.UPN != "":
		return a.UPN
	}
	return a.DN
}

// Disabled reports the ACCOUNTDISABLE flag.
func (a *Account) Disabled() bool { return a.UAC&uacAccountDisable != 0 }

// MarkDisabled sets the ACCOUNTDISABLE flag: an account of a generic
// directory that matches [upstream] disabled_filter (SPEC §3), so Refusal
// reads it like a disabled Active Directory account.
func (a *Account) MarkDisabled() { a.UAC |= uacAccountDisable }

// ExpiresAt returns the end of the account (ok = false: never expires).
func (a *Account) ExpiresAt() (time.Time, bool) { return FileTime(a.Expires) }

// Refusal returns why the account has no access at now ("" = it has):
// disabled, expired, or — with respectLockout — locked out by the
// directory at the last sync.
func (a *Account) Refusal(now time.Time, respectLockout bool) string {
	switch {
	case a.Disabled():
		return ReasonDisabled
	case a.expiredAt(now):
		return ReasonExpired
	case respectLockout && a.Lockout > 0:
		return ReasonLockout
	}
	return ""
}

func (a *Account) expiredAt(now time.Time) bool {
	t, ok := a.ExpiresAt()
	return ok && !now.Before(t)
}

// ParseInt reads an integer attribute value; anything else is 0.
func ParseInt(v string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// fileTimeEpoch is 1601-01-01 UTC in Unix seconds.
const fileTimeEpoch = -11644473600

// FileTime converts an AD timestamp (100 ns intervals since 1601-01-01
// UTC) to a time. 0 and the largest value mean "never" (ok = false).
func FileTime(v int64) (time.Time, bool) {
	if v <= 0 || v == math.MaxInt64 {
		return time.Time{}, false
	}
	sec := v / 10_000_000
	nsec := (v % 10_000_000) * 100
	return time.Unix(fileTimeEpoch+sec, nsec).UTC(), true
}

// ToFileTime converts a time to an AD timestamp (the own directory,
// tests and fixtures); FileTime is its inverse.
func ToFileTime(t time.Time) int64 {
	return (t.Unix()-fileTimeEpoch)*10_000_000 + int64(t.Nanosecond()/100)
}

// Service attributes of an account of the own directory (server.mode =
// standalone, SPEC §25.3): the own directory gives them to its profiles
// only when a request names them (vdir.Own).
const (
	// AttrOwnDisabled is "TRUE" for a disabled account.
	AttrOwnDisabled = "aldapAccountDisabled"
	// AttrOwnExpires is the end of the account as a generalized time
	// (20270301000000Z); absent: never.
	AttrOwnExpires = "aldapAccountExpires"
)

// GeneralizedTime is the form of AttrOwnExpires.
const GeneralizedTime = "20060102150405Z"

// SetOwnState sets the access fields of an account of the own directory
// from its service attributes: disabled as the ACCOUNTDISABLE flag, the
// end of the account as an AD timestamp, so Refusal reads both.
func (a *Account) SetOwnState(values func(attr string) []string) {
	if v := values(AttrOwnDisabled); len(v) > 0 && strings.EqualFold(v[0], "TRUE") {
		a.UAC |= uacAccountDisable
	}
	if v := values(AttrOwnExpires); len(v) > 0 {
		if t, err := time.Parse(GeneralizedTime, v[0]); err == nil {
			a.Expires = ToFileTime(t)
		}
	}
}
