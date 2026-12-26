package vdir

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// errNoReplica reports a replica profile that has not synced yet.
var errNoReplica = errors.New("replica not synced")

// errTruncated reports a search of a replica sync that the directory cut
// at its size limit: a copy is complete or it is not taken.
var errTruncated = errors.New("the directory cut the result at its size limit")

// replicaData is one synced copy of a replica profile (SPEC §5.1): every
// user of the profile bases × filter with its virtual entry, and the group
// membership computed at the same time. Virtual DNs (RDN collision
// suffix) are decided over the whole set, so a user has the same DN in
// searches and in group member values.
type replicaData struct {
	users []replicaUser // sorted by virtual DN
	mem   *membership
	// byKey indexes users by account key (dirstate.Account.Key), byUp by
	// the canonical upstream DN. A user without a key (NoID) is in
	// neither byKey nor the indexes of the binds; byShared has those who
	// share their key with a person of another directory.
	// byEntry indexes them by what names their entries for good
	// (dirstate.Account.Entry), where the directory says it.
	byKey    map[string]int
	byShared map[string]int
	byUp     map[string]int
	byEntry  map[string]int
	// byName, byAlias and byDN index users for the binds of an auth =
	// "local" profile: by the lower-cased account name (sAMAccountName,
	// uid), the lower-cased userPrincipalName (mail) and the canonical
	// virtual DN. A name several users share lists them all.
	byName, byAlias, byDN map[string][]int
	// byMail indexes users by the lower-cased mail addresses the copy
	// keeps; built when somebody is looked up by one first.
	byMail   map[string][]int
	mailOnce sync.Once
	// keys is the key scheme the copy was read with; synced is set for a
	// copy read from the directory in this process (not from replica.db).
	keys   dirstate.KeyScheme
	synced bool
	// respelled is set when a former version gave the DN of a user another
	// record key (dirstate.FormerDNKey).
	respelled bool
}

// ReplicaKeyScheme returns the key scheme a copy of the profile was read
// with and whether it was read from the directory in this process: only
// such a copy names the former keys of its accounts for a move.
func ReplicaKeyScheme(data any) (dirstate.KeyScheme, bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return dirstate.KeyScheme{}, false
	}
	return rd.keys, rd.synced
}

// ReplicaRespelled reports whether a former version gave the DN of a user
// of a copy of the profile another record key (dirstate.FormerDNKey).
func ReplicaRespelled(data any) bool {
	rd, ok := data.(*replicaData)
	return ok && rd != nil && rd.respelled
}

type replicaUser struct {
	rdn  string
	full *entry // transformed, unmasked
	// guid and up identify the account for the ALDAP blocks.
	guid, up string
	// acct holds the service fields (SPEC §17.1): with Options.Access
	// only; clients never see them unless the profile returns them.
	acct dirstate.Account
}

// index builds the indexes and freezes the entries: from here on the copy
// is shared by every search and bind of the profile and only read.
func (rd *replicaData) index() {
	rd.byKey, rd.byUp = make(map[string]int, len(rd.users)), make(map[string]int, len(rd.users))
	rd.byEntry, rd.byShared = map[string]int{}, map[string]int{}
	rd.byName, rd.byAlias, rd.byDN = map[string][]int{}, map[string][]int{}, map[string][]int{}
	for i := range rd.users {
		u := &rd.users[i]
		u.full.freeze()
		if dn, err := ldapfilter.ParseDN(u.up); err == nil {
			rd.byUp[dn.Canonical()] = i
		}
		if u.acct.Entry != "" {
			rd.byEntry[u.acct.Entry] = i
		}
		rd.respelled = rd.respelled || u.acct.GUID == "" && dirstate.FormerDNKey(u.up) != ""
		if u.acct.NoID {
			if u.acct.Shared {
				rd.byShared[u.acct.OwnKey()] = i
			}
			continue // no key: unknown to the binds of local profiles (SPEC §16.1)
		}
		rd.byKey[u.acct.Key()] = i
		if n := strings.ToLower(u.acct.SAM); n != "" {
			rd.byName[n] = append(rd.byName[n], i)
		}
		if a := strings.ToLower(u.acct.UPN); a != "" {
			rd.byAlias[a] = append(rd.byAlias[a], i)
		}
		if dn, err := ldapfilter.ParseDN(u.full.dn); err == nil {
			rd.byDN[dn.Canonical()] = append(rd.byDN[dn.Canonical()], i)
		}
	}
}

// lookupEntry returns the user of the upstream entry a bind resolved: by
// objectGUID in Active Directory, else by the upstream DN, whatever key
// its records have.
func (rd *replicaData) lookupEntry(guid, dn string, ad bool) *replicaUser {
	if ad {
		return rd.lookup(dirstate.AccountKey(guid, dn))
	}
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return nil
	}
	if i, ok := rd.byUp[p.Canonical()]; ok {
		return &rd.users[i]
	}
	return nil
}

// keepKey carries over from the copy before the key of an account whose
// entry has no single value of id_attribute any more (Account.LastKey).
func (rd *replicaData) keepKey(a *dirstate.Account) {
	if rd == nil || !a.NoID || a.Shared || a.LastKey != "" {
		return
	}
	if u := rd.lookupEntry("", a.DN, false); u != nil {
		if a.LastKey = u.acct.LastKey; u.acct.ID != "" {
			a.LastKey = u.acct.OwnKey()
		}
	}
}

// holder returns the user with this record key, shared or not.
func (rd *replicaData) holder(key string) *replicaUser {
	if u := rd.lookup(key); u != nil {
		return u
	}
	if i, ok := rd.byShared[key]; ok {
		return &rd.users[i]
	}
	return nil
}

// ReplicaHolder returns the account of a copy of the profile with a record
// key, also one that shares the key (dirstate.Account.Shared).
func ReplicaHolder(data any, key string) (dirstate.Account, bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil || key == "" {
		return dirstate.Account{}, false
	}
	u := rd.holder(key)
	if u == nil {
		return dirstate.Account{}, false
	}
	return u.acct, true
}

// ReplicaShared returns the accounts of a copy of the profile that share
// their record key with a person of another directory.
func ReplicaShared(data any) []dirstate.Account {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil
	}
	out := make([]dirstate.Account, 0, len(rd.byShared))
	for _, i := range rd.byShared {
		out = append(out, rd.users[i].acct)
	}
	return out
}

// ShareKeys returns the copy with exactly those accounts marked as sharing
// their record key (dirstate.Account.Share) that shared names: the same copy
// when nothing changed, else a new one, for a copy in use is only read.
func ShareKeys(data any, shared func(key string, a *dirstate.Account) bool) (marked any, changed bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return data, false
	}
	marks := map[string]bool{}
	for key, i := range rd.byKey {
		if shared(key, &rd.users[i].acct) {
			marks[key], changed = true, true
		}
	}
	for key, i := range rd.byShared {
		if shared(key, &rd.users[i].acct) {
			marks[key] = true
		} else {
			changed = true
		}
	}
	if !changed {
		return data, false
	}
	out := &replicaData{users: slices.Clone(rd.users), mem: rd.mem, keys: rd.keys, synced: rd.synced}
	for i := range out.users {
		if a := &out.users[i].acct; a.GUID == "" {
			if key := a.OwnKey(); key != "" {
				a.Share(marks[key])
			}
		}
	}
	out.index()
	return out, true
}

// lookup returns the user with this account key.
func (rd *replicaData) lookup(key string) *replicaUser {
	if i, ok := rd.byKey[key]; ok {
		return &rd.users[i]
	}
	return nil
}

// SyncReplica fetches a complete copy of the profile from the upstream
// for cache.mode = replica: every source with its mandatory filter and
// every attribute the profile can return, then the group membership. It
// returns the copy (for ReplicaSource) and its user count. The cache is
// not used; any failure discards the partial copy, and so does a result
// the directory cut at its size limit (errTruncated), in every mode.
func (d *Directory) SyncReplica(ctx context.Context) (any, int, error) {
	if d.up == nil {
		return nil, 0, errors.New("replica: profile has no upstream")
	}
	sc := &searchCtx{all: true}
	// One key scheme for the whole copy: the store may finish moving the
	// records while the sync runs.
	keys := d.keyScheme()
	attrs := d.withServiceAttrs(d.upstreamAttrs(sc), keys)
	reqs, err := d.scoped("", upstream.ScopeSub, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("replica: %w", err)
	}
	var users []upstream.Entry
	seen := map[string]bool{}
	exclude := d.excludeDisabled()
	now := d.now()
	for _, rq := range reqs {
		f := rq.filter
		if exclude {
			f = d.withoutDisabled(f)
		}
		r, err := d.up.Search(ctx, upstream.SearchRequest{Base: rq.base, Scope: rq.scope, Filter: f, Attrs: attrs})
		if err != nil {
			return nil, 0, fmt.Errorf("replica: base %s: %w", rq.base, err)
		}
		// A copy that the directory cut is never taken (SPEC §5.1): only a
		// complete sync replaces the copy, in the proxy mode too
		// (docs/DECISIONS.md, «Cut replica sync in both modes»).
		if r.Truncated {
			return nil, 0, fmt.Errorf("replica: base %s: %w", rq.base, errTruncated)
		}
		es, err := d.dropFiltered(ctx, rq.src, r.Entries)
		if err != nil {
			return nil, 0, fmt.Errorf("replica: %w", err)
		}
		for _, e := range es {
			if exclude && d.endPassed(e, now) {
				continue // past its end: neither kept nor returned (SPEC §32.3)
			}
			if k := d.dedupeKey(e); !seen[k] {
				seen[k] = true
				users = append(users, e)
			}
		}
	}
	var disabled map[string]bool
	if !exclude {
		if disabled, err = d.disabledAccounts(ctx, reqs); err != nil {
			return nil, 0, fmt.Errorf("replica: %w", err)
		}
	}
	// Membership comes from the upstream at the same time (src is the
	// upstream itself in replica mode).
	all := users
	for _, h := range d.rules.Honeytokens() {
		all = append(all, honeytokenEntry(h))
	}
	mem, err := d.computeMembership(ctx, all)
	if err != nil {
		return nil, 0, fmt.Errorf("replica: %w", err)
	}
	var memberOf *membership
	if d.rules.HasGroups() {
		memberOf = mem
	}
	rd := &replicaData{mem: mem, users: make([]replicaUser, 0, len(users)), keys: keys, synced: true}
	before, _ := d.replicaData() //nolint:errcheck // none before the first sync
	for _, e := range users {
		rdn := d.virtualRDN(e)
		acct := d.serviceFields(e, keys)
		before.keepKey(&acct)
		if disabled[canonicalDN(e.DN)] {
			acct.MarkDisabled()
		}
		rd.users = append(rd.users, replicaUser{rdn: rdn, full: d.transform(e, memberOf, mem.collides(rdn, e.DN)), guid: e.First(attrObjectGUID), up: e.DN,
			acct: acct})
	}
	sort.Slice(rd.users, func(i, j int) bool { return rd.users[i].full.dn < rd.users[j].full.dn })
	rd.index()
	return rd, len(rd.users), nil
}

// adEnabled is the clause of a sync of an Active Directory copy that
// leaves out the accounts with the ACCOUNTDISABLE flag of
// userAccountControl (LDAP_MATCHING_RULE_BIT_AND, MS-ADTS 3.1.1.3.4.4.1).
var adEnabled = &ldapfilter.Filter{Kind: ldapfilter.Not, Children: []*ldapfilter.Filter{{
	Kind: ldapfilter.Extensible, Attr: dirstate.AttrUserAccountControl, MatchingRule: "1.2.840.113556.1.4.803", Value: "2",
}}}

// excludeDisabled reports whether the copy leaves out the accounts that
// the directory marks as disabled or whose end has passed (SPEC §32.3):
// a copy of the vault mode without include_disabled. The proxy mode and
// the own directory keep their copies as they are.
func (d *Directory) excludeDisabled() bool {
	return d.o.Access != nil && !d.o.Access.Own && !d.o.Access.IncludeDisabled
}

// withoutDisabled ANDs to the filter of a sync the clause that leaves out
// the disabled accounts: the ACCOUNTDISABLE flag in Active Directory,
// [upstream] disabled_filter in a generic directory (none: nothing to
// leave out).
func (d *Directory) withoutDisabled(f *ldapfilter.Filter) *ldapfilter.Filter {
	var not *ldapfilter.Filter
	switch {
	case d.rules.Kind == "ad":
		not = adEnabled
	case d.rules.Disabled != nil:
		not = &ldapfilter.Filter{Kind: ldapfilter.Not, Children: []*ldapfilter.Filter{d.rules.Disabled}}
	default:
		return f
	}
	if f == nil {
		return not
	}
	return &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{f, not}}
}

// endPassed reports an Active Directory account whose accountExpires
// has passed at now. A directory has no filter for a time it does not
// know, so the sync drops such an account before it keeps anything.
func (d *Directory) endPassed(e upstream.Entry, now time.Time) bool {
	if d.rules.Kind != "ad" {
		return false
	}
	t, ok := dirstate.FileTime(dirstate.ParseInt(e.First(dirstate.AttrAccountExpires)))
	return ok && !now.Before(t)
}

// disabledAccounts lists, by canonical DN, the accounts of the copy that
// the directory marks as disabled with [upstream] disabled_filter (kind =
// generic, SPEC §3): the directory evaluates the filter, under each source
// of the profile. Only a copy that keeps the access state (vault mode)
// asks; nil when there is no filter.
func (d *Directory) disabledAccounts(ctx context.Context, reqs []upReq) (map[string]bool, error) {
	if d.rules.Disabled == nil || d.o.Access == nil {
		return nil, nil
	}
	out := map[string]bool{}
	for _, rq := range reqs {
		f := d.rules.Disabled
		if rq.filter != nil {
			f = &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{rq.filter, d.rules.Disabled}}
		}
		r, err := d.up.Search(ctx, upstream.SearchRequest{Base: rq.base, Scope: rq.scope, Filter: f, Attrs: []string{"1.1"}})
		if err != nil {
			return nil, fmt.Errorf("disabled accounts under %s: %w", rq.base, err)
		}
		if r.Truncated {
			return nil, fmt.Errorf("disabled accounts under %s: %w", rq.base, errTruncated)
		}
		for _, e := range r.Entries {
			out[canonicalDN(e.DN)] = true
		}
	}
	return out, nil
}

// collides reports whether an RDN value is shared by several users of the
// set the membership was computed over (callers pass the virtual RDN, an
// opaque one for entries without rdn_attr).
func (m *membership) collides(rdn, _ string) bool {
	return m.rdns[strings.ToLower(rdn)] > 1
}

func (d *Directory) replicaData() (*replicaData, error) {
	if d.o.Replica == nil {
		return nil, errNoReplica
	}
	data, _, ok := d.o.Replica.Current()
	if !ok {
		return nil, errNoReplica
	}
	rd, ok := data.(*replicaData)
	if !ok {
		return nil, errNoReplica
	}
	return rd, nil
}

// namedUser finds the one user leaf names among those of the replica.
type namedUser struct {
	leaf  profile.Leaf
	rules *profile.Rules
	// found: leaf names one of them; others: there are others of the name.
	found, others bool
}

// is reports whether leaf names the entry with these names; without a leaf
// every entry is meant.
func (n *namedUser) is(name, guid, up, dn string) bool {
	switch {
	case n.leaf.Name == "":
		return true
	case !strings.EqualFold(name, n.leaf.Name):
		return false
	case n.leaf.ID != "" && leafID(guid, up) == n.leaf.ID, n.leaf.ID == "" && dn == n.rules.UserDN(name):
		n.found = true
		return true
	}
	n.others = true
	return false
}

// nobody reports whether leaf names none of the entries: several have the
// name, or none has the identifier.
func (n *namedUser) nobody() bool { return !n.found && (n.others || n.leaf.ID != "") }

// replicaUsers answers a user search from the replica: the client filter
// is evaluated on the virtual entries (like for honeytokens and mock
// profiles), then masking and projection as for upstream results. leaf
// restricts it to the one user it names, as in users.
func (d *Directory) replicaUsers(sc *searchCtx, leaf profile.Leaf) ([]listener.Entry, listener.Result) {
	rd, err := d.replicaData()
	if err != nil {
		return nil, d.upstreamError(sc, err)
	}
	sc.replica = true
	var out []listener.Entry
	shadow := d.shadowWanted(sc)
	keep := func(full *entry) {
		if !full.matches(sc.filter) {
			return
		}
		dn := full.dn
		if leaf.ID != "" {
			dn = d.rules.LeafDN(leaf) // the name asked for, though nobody shares it any more
		}
		e := &entry{dn: dn, attrs: append([]listener.Attribute(nil), full.attrs...)}
		d.mask(e)
		out = append(out, e.project(sc.want, sc.all))
	}
	who := namedUser{leaf: leaf, rules: d.rules}
	for _, u := range rd.users {
		if who.is(u.rdn, u.guid, u.up, u.full.dn) && !d.blockedUser(&u) && !d.ownRefused(&u) {
			if shadow {
				keep(d.withShadow(u.full, &u))
				continue
			}
			keep(u.full)
		}
	}
	var memberOf *membership
	if d.rules.HasGroups() {
		memberOf = rd.mem
	}
	for _, h := range d.rules.Honeytokens() {
		he := honeytokenEntry(h)
		hr := he.First(d.rules.RDNAttr)
		if leaf.Name != "" && !strings.EqualFold(hr, leaf.Name) {
			continue
		}
		if full := d.transform(he, memberOf, rd.mem.collides(hr, he.DN)); who.is(hr, he.First(attrObjectGUID), he.DN, full.dn) {
			keep(full)
		}
	}
	if who.nobody() {
		return d.nobody(sc)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DN < out[j].DN })
	return out, listener.Success
}
