package dirstate

// This file: the access state of a directory account (SPEC §17.2), read
// from the service fields kept with the directory copy (SPEC §17.1).

import (
	"math"
	"strconv"
	"strings"
	"time"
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

// Account holds the service fields of one directory account. GUID is the
// raw objectGUID (empty for kind = generic), DN the upstream DN. UAC,
// Expires and Lockout are the raw AD values (accountExpires and
// lockoutTime in 100 ns intervals since 1601-01-01 UTC); zero means not
// set.
type Account struct {
	GUID    string `json:"guid,omitempty"`
	DN      string `json:"dn"`
	SAM     string `json:"sam,omitempty"`
	UPN     string `json:"upn,omitempty"`
	UAC     int64  `json:"uac,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Lockout int64  `json:"lockout,omitempty"`
	// ID is the value of [upstream] id_attribute of a kind = "generic"
	// account (SPEC §16.1). NoID marks an account whose entry has no
	// value of it or several while it is set: such an account has no key
	// and no access in auth = "local" profiles and on the user page.
	ID   string `json:"id,omitempty"`
	NoID bool   `json:"no_id,omitempty"`
	// Shared: a person of another directory has the same record key, so the
	// records would be of both. The account is one without a key (NoID is set
	// too); a block or a lock under that key holds for both (OwnKey).
	Shared bool `json:"shared,omitempty"`
	// PrevKey is the key of the account under the scheme the store still
	// uses while its records move to a new one (KeyScheme.Moving); empty
	// otherwise, or when that scheme cannot key the account.
	PrevKey string `json:"prev_key,omitempty"`
	// LeftKeys are the keys of the account under the schemes before: a
	// record that stayed there when the records moved is found by them
	// (KeyScheme.Former).
	LeftKeys []string `json:"left_keys,omitempty"`
	// Unsure: the store is locked and does not tell how it keys the
	// records (KeyScheme.Unknown).
	Unsure bool `json:"unsure,omitempty"`
	// FormerUnknown: the records are moving, and the entry has no single
	// value of the attribute they are still keyed by. LastKey is the key the
	// last copy before had for the account with this DN, when its entry does
	// not tell it any more (FormerUnknown, NoID); only a block and a lock are
	// looked for under it: the DN may have been given to another account.
	FormerUnknown bool   `json:"former_unknown,omitempty"`
	LastKey       string `json:"last_key,omitempty"`
	// Entry names the entry for good, whatever DN it gets (EntryID); ""
	// when the directory does not say.
	Entry string `json:"entry,omitempty"`
}

// Key is the key of the records of the account: the hex objectGUID, else
// the SHA-256 of the value of id_attribute (IDKey), else the SHA-256 of
// the DN (AccountKey). An account with NoID has none ("").
func (a *Account) Key() string {
	if a.Shared {
		return ""
	}
	return a.OwnKey()
}

// OwnKey is Key, also of an account that shares its key with a person of
// another directory: for what keeps people out and for the search of such
// accounts, never for a password or 2FA.
func (a *Account) OwnKey() string {
	switch {
	case a.GUID != "":
		return AccountKey(a.GUID, a.DN)
	case a.ID != "":
		return IDKey(a.ID)
	case a.NoID && !a.Shared:
		return ""
	}
	return AccountKey("", a.DN)
}

// Share sets or takes away Shared of an account with a key of its own.
func (a *Account) Share(on bool) { a.Shared, a.NoID = on, on }

// EntryKey identifies the directory entry of the account (objectGUID or
// DN) whatever the key scheme of its records: two copies are compared by
// it.
func (a *Account) EntryKey() string { return AccountKey(a.GUID, a.DN) }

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
	// OwnIDAttr keys the records of the accounts of the own directory
	// (SPEC §25.2: entryUUID is the fixed identity of an account).
	OwnIDAttr = "entryUUID"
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
