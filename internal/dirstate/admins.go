package dirstate

// This file: the administrator selection (SPEC §17.1, §19.2): the members
// of the role groups of [web.admin], nested ones included, kept in the
// store. Panel sign-in (a later stage) reads it; the highest role wins.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
	"aldap/internal/upstream"
)

// Searcher reads the directory of the administrator groups.
type Searcher interface {
	Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error)
}

// RoleGroup is one role with the DN of its group, highest role first in
// a list.
type RoleGroup struct {
	Role string
	DN   string
}

// Admin is one administrator of the selection.
type Admin struct {
	// Role is the role by the last reading of the groups; "" for an account
	// the reading did not find while its loss of the role is not confirmed.
	Role    string  `json:"role"`
	Account Account `json:"account"`
	// Repeated: two members have the key of the account, so it shares it
	// whatever the other directories say.
	Repeated bool `json:"repeated,omitempty"`
	// Was is the higher role it had before a reading that was not complete
	// (SPEC §50.2, rule 8), Since the time of that reading. A complete
	// reading or an administrator confirms the loss.
	Was   string    `json:"was,omitempty"`
	Since time.Time `json:"since,omitzero"`
}

// Had is the role the limits of the account go by: a role whose loss is not
// confirmed still counts.
func (a *Admin) Had() string {
	if a.Was != "" {
		return a.Was
	}
	return a.Role
}

// Reading is what one read of the role groups gave.
type Reading struct {
	Admins []Admin
	// Unclear are the groups that were not found or have a member without a
	// record key, Empty those without a member.
	Unclear, Empty []RoleGroup
}

// After is the selection after before (SPEC §50.2, rule 8), with the groups
// that were not read in full: an unclear one, or an empty one somebody had the
// role of. Without such a group the selection is what was read. Otherwise whoever
// is missing or has a lower role than before keeps the former one as not
// confirmed (Admin.Was); a role whose group is not configured any more is not
// kept. groups come highest role first.
func (r Reading) After(before []Admin, groups []RoleGroup, now time.Time) ([]Admin, []RoleGroup) {
	unclear := slices.Clone(r.Unclear)
	for _, g := range r.Empty {
		if slices.ContainsFunc(before, func(a Admin) bool { return a.Role == g.Role || a.Was == g.Role }) {
			unclear = append(unclear, g)
		}
	}
	if len(unclear) == 0 {
		return r.Admins, nil
	}
	rank, at := map[string]int{}, map[string]int{}
	for i, g := range groups {
		rank[g.Role] = len(groups) - i
	}
	out := slices.Clone(r.Admins)
	for i := range out {
		at[out[i].Account.OwnKey()] = i
	}
	for _, a := range before {
		key, role := a.Account.OwnKey(), a.Had()
		i, here := at[key]
		if key == "" || rank[role] == 0 || here && rank[out[i].Role] >= rank[role] {
			continue
		}
		if a.Since.IsZero() {
			a.Since = now
		}
		if here {
			out[i].Was, out[i].Since = role, a.Since
			continue
		}
		a.Role, a.Was = "", role
		out = append(out, a)
	}
	sortAdmins(out)
	return out, unclear
}

func sortAdmins(admins []Admin) {
	sort.Slice(admins, func(i, j int) bool { return admins[i].Account.OwnKey() < admins[j].Account.OwnKey() })
}

// ruleInChain is LDAP_MATCHING_RULE_IN_CHAIN (MS-ADTS 3.1.1.3.4.4.3):
// AD resolves nested membership itself.
const ruleInChain = "1.2.840.113556.1.4.1941"

// maxGroupDepth bounds the walk of nested groups of a generic directory.
const maxGroupDepth = 10

// errTruncated reports a member search that the directory cut at its size
// limit: the selection it gives is not complete.
var errTruncated = errors.New("the directory cut the result at its size limit")

// AdminSource reads the administrator groups from one upstream.
type AdminSource struct {
	Up Searcher
	// Kind is the upstream kind (ad or generic); BaseDN its base_dn.
	Kind   string
	BaseDN string
	// RespectLockout keeps lockoutTime with the accounts.
	RespectLockout bool
	// Disabled is [upstream] disabled_filter of a generic directory (SPEC
	// §3): the directory evaluates it on each account read, and a match
	// marks the account disabled (nil = not checked).
	Disabled *ldapfilter.Filter
	// IncludeDisabled keeps the members that the directory marks as
	// disabled or whose end has passed ([web.admin] include_disabled,
	// SPEC §32.3); without it the selection neither reads nor keeps them.
	IncludeDisabled bool
	// Now is the clock of the end of an account (nil: time.Now).
	Now func() time.Time
}

// now returns the time of the source clock.
func (s AdminSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// adEnabled leaves out the Active Directory accounts with the
// ACCOUNTDISABLE flag of userAccountControl (LDAP_MATCHING_RULE_BIT_AND,
// MS-ADTS 3.1.1.3.4.4.1).
var adEnabled = &ldapfilter.Filter{Kind: ldapfilter.Not, Children: []*ldapfilter.Filter{{
	Kind: ldapfilter.Extensible, Attr: AttrUserAccountControl, MatchingRule: "1.2.840.113556.1.4.803", Value: "2",
}}}

// ADEnabled returns the clause that leaves out the disabled accounts of
// Active Directory.
func ADEnabled() *ldapfilter.Filter { return adEnabled }

// Members returns the selection for groups (highest role first): every
// account that is a member of a group, nested ones included, with the
// highest role it has. Any failed search, or one the directory cut at its
// size limit, fails the whole read, so a partial selection never replaces
// a complete one. Two members with one key are one record that shares it
// (Account.Shared): neither has the role.
func (s AdminSource) Members(ctx context.Context, groups []RoleGroup) (Reading, error) {
	var read Reading
	byKey := map[string]Admin{}
	now := s.now()
	for _, g := range groups {
		accts, found, err := s.groupMembers(ctx, g.DN)
		if err != nil {
			return Reading{}, fmt.Errorf("group %s: %w", g.DN, err)
		}
		switch {
		case !found || slices.ContainsFunc(accts, func(a Account) bool { return a.NoID }):
			read.Unclear = append(read.Unclear, g)
		case len(accts) == 0:
			read.Empty = append(read.Empty, g)
		}
		for _, a := range accts {
			if a.NoID {
				continue // no key: it does not exist (SPEC §50.2)
			}
			if !s.IncludeDisabled {
				if r := a.Refusal(now, false); r == ReasonDisabled || r == ReasonExpired {
					continue // neither kept nor shown (SPEC §32.3)
				}
			}
			key := a.OwnKey()
			if adm, ok := byKey[key]; !ok { // groups come highest role first
				byKey[key] = Admin{Role: g.Role, Account: a}
			} else if !adm.Repeated && canonicalDN(adm.Account.DN) != canonicalDN(a.DN) {
				adm.Account.Share(true)
				adm.Repeated = true
				byKey[key] = adm
			}
		}
	}
	read.Admins = make([]Admin, 0, len(byKey))
	for _, a := range byKey {
		read.Admins = append(read.Admins, a)
	}
	sortAdmins(read.Admins)
	return read, nil
}

func (s AdminSource) attrs() []string {
	out := []string{identity.Of(s.Kind).Attr(), AttrSAMAccountName, AttrUserPrincipalName, AttrUserAccountControl, AttrAccountExpires}
	if s.RespectLockout {
		out = append(out, AttrLockoutTime)
	}
	return out
}

func (s AdminSource) account(e upstream.Entry) Account {
	a := Account{DN: e.DN}
	a.Identify(identity.Of(s.Kind), e.Get)
	if s.Kind != "ad" {
		return a
	}
	a.SAM = e.First(AttrSAMAccountName)
	a.UPN = e.First(AttrUserPrincipalName)
	a.UAC = ParseInt(e.First(AttrUserAccountControl))
	a.Expires = ParseInt(e.First(AttrAccountExpires))
	if s.RespectLockout {
		a.Lockout = ParseInt(e.First(AttrLockoutTime))
	}
	return a
}

// groupMembers returns the accounts of a group; found is false when the
// directory has no such group. With Active Directory a group whose members are
// all disabled gives these, for Members to leave out: it is not empty.
func (s AdminSource) groupMembers(ctx context.Context, groupDN string) (accts []Account, found bool, err error) {
	if s.Kind != "ad" {
		g, err := s.read(ctx, groupDN)
		if err != nil || g == nil {
			return nil, false, err
		}
		err = s.walk(ctx, *g, 0, map[string]bool{canonicalDN(groupDN): true}, &accts)
		return accts, true, err
	}
	accts, err = s.inChain(ctx, groupDN, !s.IncludeDisabled)
	if err != nil || len(accts) > 0 {
		return accts, true, err
	}
	if g, err := s.read(ctx, groupDN); err != nil || g == nil {
		return nil, false, err
	}
	if !s.IncludeDisabled {
		accts, err = s.inChain(ctx, groupDN, false)
	}
	return accts, true, err
}

// inChain returns the members of a group of Active Directory, without the
// disabled ones when enabled is set.
func (s AdminSource) inChain(ctx context.Context, groupDN string, enabled bool) ([]Account, error) {
	f := &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{
		{Kind: ldapfilter.Equality, Attr: "objectCategory", Value: "person"},
		{Kind: ldapfilter.Equality, Attr: "objectClass", Value: "user"},
		{Kind: ldapfilter.Extensible, Attr: "memberOf", MatchingRule: ruleInChain, Value: groupDN},
	}}
	if enabled {
		f.Children = append(f.Children, adEnabled)
	}
	r, err := s.Up.Search(ctx, upstream.SearchRequest{Base: s.BaseDN, Scope: upstream.ScopeSub, Filter: f, Attrs: s.attrs()})
	if err != nil {
		return nil, err
	}
	if r.Truncated {
		return nil, errTruncated
	}
	out := make([]Account, 0, len(r.Entries))
	for _, e := range r.Entries {
		out = append(out, s.account(e))
	}
	return out, nil
}

// walk reads the member values of a generic group: a member with members
// of its own is a nested group (followed up to maxGroupDepth), any other
// existing entry is an account.
func (s AdminSource) walk(ctx context.Context, g upstream.Entry, depth int, seen map[string]bool, out *[]Account) error {
	for _, mdn := range append(g.Get("member"), g.Get("uniqueMember")...) {
		if seen[canonicalDN(mdn)] {
			continue
		}
		m, err := s.read(ctx, mdn)
		if err != nil {
			return err
		}
		if m != nil && isGroup(*m) && depth+1 >= maxGroupDepth {
			continue // another way to it may be shorter
		}
		seen[canonicalDN(mdn)] = true
		switch {
		case m == nil:
		case isGroup(*m):
			if err := s.walk(ctx, *m, depth+1, seen, out); err != nil {
				return err
			}
		default:
			a := s.account(*m)
			off, err := s.disabled(ctx, mdn)
			if err != nil {
				return err
			}
			if off {
				a.MarkDisabled() // left out by Members without IncludeDisabled
			}
			*out = append(*out, a)
		}
	}
	return nil
}

// disabled reports whether the account dn matches Disabled.
func (s AdminSource) disabled(ctx context.Context, dn string) (bool, error) {
	if s.Disabled == nil {
		return false, nil
	}
	r, err := s.Up.Search(ctx, upstream.SearchRequest{Base: dn, Scope: upstream.ScopeBase, Filter: s.Disabled, Attrs: []string{"1.1"}, SizeLimit: 1})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return false, nil
		}
		return false, fmt.Errorf("disabled_filter on %s: %w", dn, err)
	}
	return len(r.Entries) > 0, nil
}

func (s AdminSource) read(ctx context.Context, dn string) (*upstream.Entry, error) {
	r, err := s.Up.Search(ctx, upstream.SearchRequest{Base: dn, Scope: upstream.ScopeBase, Filter: ldapfilter.True(), Attrs: []string{"objectClass", "member", "uniqueMember", identity.AttrUUID}})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, nil
		}
		return nil, err
	}
	if len(r.Entries) == 0 {
		return nil, nil
	}
	return &r.Entries[0], nil
}

func isGroup(e upstream.Entry) bool {
	if len(e.Get("member")) > 0 || len(e.Get("uniqueMember")) > 0 {
		return true
	}
	for _, oc := range e.Get("objectClass") {
		switch strings.ToLower(oc) {
		case "group", "groupofnames", "groupofuniquenames":
			return true
		}
	}
	return false
}

// SaveAdmins replaces the selection in the store in one transaction.
func SaveAdmins(st interface {
	ReplaceBucket(bucket string, records map[string][]byte) error
}, admins []Admin) error {
	recs := make(map[string][]byte, len(admins))
	for _, a := range admins {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		recs[a.Account.OwnKey()] = b
	}
	return st.ReplaceBucket(store.BucketAdmins, recs)
}

// LoadAdmins reads the selection.
func LoadAdmins(st interface {
	ForEach(bucket string, fn func(key string, value []byte) error) error
}) ([]Admin, error) {
	var out []Admin
	err := st.ForEach(store.BucketAdmins, func(_ string, v []byte) error {
		var a Admin
		if err := json.Unmarshal(v, &a); err != nil {
			return fmt.Errorf("administrator record: %w", store.ErrCorrupted)
		}
		out = append(out, a)
		return nil
	})
	return out, err
}

// accountJSON is Account with the binary objectGUID in hex.
type accountJSON struct {
	GUID    string `json:"guid,omitempty"`
	DN      string `json:"dn"`
	SAM     string `json:"sam,omitempty"`
	UPN     string `json:"upn,omitempty"`
	UAC     int64  `json:"uac,omitempty"`
	Expires int64  `json:"expires,omitempty"`
	Lockout int64  `json:"lockout,omitempty"`
	ID      string `json:"id,omitempty"`
	NoID    bool   `json:"no_id,omitempty"`
	Shared  bool   `json:"shared,omitempty"`
}

// MarshalJSON writes the objectGUID in hex: JSON strings cannot carry
// arbitrary bytes.
func (a Account) MarshalJSON() ([]byte, error) {
	return json.Marshal(accountJSON{GUID: hex.EncodeToString([]byte(a.GUID)), DN: a.DN, SAM: a.SAM, UPN: a.UPN, UAC: a.UAC, Expires: a.Expires, Lockout: a.Lockout,
		ID: a.ID, NoID: a.NoID, Shared: a.Shared})
}

// UnmarshalJSON reads what MarshalJSON writes.
func (a *Account) UnmarshalJSON(b []byte) error {
	var j accountJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	guid, err := hex.DecodeString(j.GUID)
	if err != nil {
		return fmt.Errorf("account guid: %w", err)
	}
	*a = Account{GUID: string(guid), DN: j.DN, SAM: j.SAM, UPN: j.UPN, UAC: j.UAC, Expires: j.Expires, Lockout: j.Lockout,
		ID: j.ID, NoID: j.NoID, Shared: j.Shared}
	return nil
}
