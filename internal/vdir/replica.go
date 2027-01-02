package vdir

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/identity"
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
	// byKey indexes users by account key (dirstate.Account.Key); a user
	// without one (NoID) is not in it. byShared has the first of those who
	// share a key with another entry.
	byKey, byShared map[string]int
	// repeated are the keys that two entries of this directory have (SPEC
	// §50.2, rule 6), one of them maybe in the copy of another profile.
	repeated map[string]bool
	// people are the names of the users with a key, for the binds of an auth
	// = "local" profile; strays those of the others, which tell the event
	// why a bind was refused and never let anybody in.
	people, strays names
	// strayAt are the canonical DNs of strays in the directory.
	strayAt map[string]bool
	// byMail indexes users by the lower-cased mail addresses the copy
	// keeps; built when somebody is looked up by one first.
	byMail   map[string][]int
	mailOnce sync.Once
}

// names index users of a copy by the lower-cased account name
// (sAMAccountName, uid), the lower-cased userPrincipalName (mail) and the
// canonical virtual DN. A name several users share lists them all.
type names struct {
	byName, byAlias, byDN map[string][]int
}

func newNames() names {
	return names{byName: map[string][]int{}, byAlias: map[string][]int{}, byDN: map[string][]int{}}
}

// add indexes the user i.
func (n *names) add(i int, u *replicaUser) {
	if v := strings.ToLower(u.acct.SAM); v != "" {
		n.byName[v] = append(n.byName[v], i)
	}
	if v := strings.ToLower(u.acct.UPN); v != "" {
		n.byAlias[v] = append(n.byAlias[v], i)
	}
	if dn, err := ldapfilter.ParseDN(u.full.dn); err == nil {
		n.byDN[dn.Canonical()] = append(n.byDN[dn.Canonical()], i)
	}
}

type replicaUser struct {
	rdn  string
	full *entry // transformed, unmasked
	// guid and up tell users of one name apart (leafID); up is the DN in the
	// directory.
	guid, up string
	// acct holds the identifier and the service fields (SPEC §17.1); clients
	// never see them unless the profile returns them.
	acct dirstate.Account
}

// hidden reports a user without a record key, who does not exist for the
// applications (SPEC §50.2, rule 2). One who shares the key with another
// entry does exist and has no access.
func (u *replicaUser) hidden() bool { return u.acct.NoID && !u.acct.Shared }

// index builds the indexes and freezes the entries: from here on the copy
// is shared by every search and bind of the profile and only read.
func (rd *replicaData) index() {
	rd.byKey, rd.byShared = make(map[string]int, len(rd.users)), map[string]int{}
	rd.people, rd.strays, rd.strayAt = newNames(), newNames(), map[string]bool{}
	for i := range rd.users {
		u := &rd.users[i]
		u.full.freeze()
		key := u.acct.OwnKey()
		if rd.repeated[key] {
			u.acct.Share(true)
		}
		if !u.acct.NoID {
			rd.people.add(i, u)
			if key != "" {
				rd.byKey[key] = i
			}
			continue
		}
		rd.strays.add(i, u)
		if dn, err := ldapfilter.ParseDN(u.up); err == nil {
			rd.strayAt[dn.Canonical()] = true
		}
		if _, ok := rd.byShared[key]; u.acct.Shared && !ok {
			rd.byShared[key] = i
		}
	}
}

// known counts the users the applications can know.
func (rd *replicaData) known() int {
	n := 0
	for i := range rd.users {
		if !rd.users[i].hidden() {
			n++
		}
	}
	return n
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

// ReplicaRepeated reports whether two entries of the directory have the
// record key, by a copy of the profile.
func ReplicaRepeated(data any, key string) bool {
	rd, ok := data.(*replicaData)
	return ok && rd != nil && rd.repeated[key]
}

// ReplicaShared returns the accounts of a copy of the profile that share
// their record key with another entry.
func ReplicaShared(data any) []dirstate.Account {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil
	}
	var out []dirstate.Account
	for i := range rd.users {
		if rd.users[i].acct.Shared {
			out = append(out, rd.users[i].acct)
		}
	}
	return out
}

// ShareKeys returns the copy with exactly those accounts marked as sharing
// their record key (dirstate.Account.Share) whose key shared names or two
// entries of the directory have: the same copy when nothing changed, else a
// new one, for a copy in use is only read.
func ShareKeys(data any, shared func(key string) bool) (marked any, changed bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return data, false
	}
	var flip []int
	for i := range rd.users {
		a := &rd.users[i].acct
		if key := a.OwnKey(); key != "" && a.Shared != (rd.repeated[key] || shared(key)) {
			flip = append(flip, i)
		}
	}
	if len(flip) == 0 {
		return data, false
	}
	out := &replicaData{users: slices.Clone(rd.users), mem: rd.mem, repeated: rd.repeated}
	for _, i := range flip {
		a := &out.users[i].acct
		a.Share(!a.Shared)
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
	attrs := withAttrs(d.upstreamAttrs(sc), d.serviceAttrList())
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
			if k := d.readKey(e); !seen[k] {
				seen[k] = true
				users = append(users, e)
			}
		}
	}
	users, repeated, err := d.repeats(ctx, users)
	if err != nil {
		return nil, 0, fmt.Errorf("replica: %w", err)
	}
	var disabled map[string]bool
	if !exclude {
		if disabled, err = d.disabledAccounts(ctx, reqs); err != nil {
			return nil, 0, fmt.Errorf("replica: %w", err)
		}
	}
	// Membership comes from the upstream at the same time (src is the
	// upstream itself in replica mode).
	all := slices.Clip(d.identified(users))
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
	rd := &replicaData{mem: mem, users: make([]replicaUser, 0, len(users)), repeated: repeated}
	for _, e := range users {
		rdn := d.virtualRDN(e)
		acct := d.serviceFields(e)
		if disabled[canonicalDN(e.DN)] {
			acct.MarkDisabled()
		}
		rd.users = append(rd.users, replicaUser{rdn: rdn, full: d.transform(e, memberOf, mem.collides(rdn, e.DN)), guid: e.First(attrObjectGUID), up: e.DN,
			acct: acct})
	}
	sort.Slice(rd.users, func(i, j int) bool { return rd.users[i].full.dn < rd.users[j].full.dn })
	rd.index()
	return rd, rd.known(), nil
}

// readKey tells the entries a sync reads apart: by the DN where records are
// kept under the identifier, for two entries may have the same one (repeats).
func (d *Directory) readKey(e upstream.Entry) string {
	if d.keys() == identity.None {
		return d.dedupeKey(e)
	}
	return dnKeyPrefix + canonicalDN(e.DN)
}

// maxRepeats is how many entries a sync reads once more to tell a repeated
// key from an entry that was moved. One unit renamed moves many at once; the
// rest are taken for moved ones.
const maxRepeats = 200

// repeats finds the record keys that two entries of the directory have (SPEC
// §50.2, rule 6): among the entries of this sync and, with Options.Elsewhere,
// those of the copies of other profiles. An entry that was moved meanwhile is
// met under both its DNs, so the directory is asked for each DN once more:
// one that does not hold the key any more is left out.
func (d *Directory) repeats(ctx context.Context, users []upstream.Entry) ([]upstream.Entry, map[string]bool, error) {
	if d.keys() == identity.None {
		return users, nil, nil
	}
	dns := map[string][]string{}
	for _, e := range users {
		if a := d.entryAccount(e); !a.NoID {
			dns[a.Key()] = append(dns[a.Key()], e.DN)
		}
	}
	repeated, moved, asked := map[string]bool{}, map[string]bool{}, 0
	for _, key := range slices.Sorted(maps.Keys(dns)) {
		own := len(dns[key])
		all := dns[key]
		if d.o.Elsewhere != nil {
			for _, dn := range d.o.Elsewhere(key) {
				if !slices.ContainsFunc(all, func(o string) bool { return canonicalDN(o) == canonicalDN(dn) }) {
					all = append(all, dn)
				}
			}
		}
		if len(all) < 2 {
			continue
		}
		there := 0
		for i, dn := range all {
			if asked++; asked > maxRepeats && own < 2 {
				break
			}
			ok, err := d.holds(ctx, dn, key)
			switch {
			case err != nil:
				return nil, nil, err
			case ok:
				there++
			case i < own:
				moved[canonicalDN(dn)] = true
			}
		}
		if there > 1 {
			repeated[key] = true
		}
	}
	if len(moved) > 0 {
		users = slices.DeleteFunc(users, func(e upstream.Entry) bool { return moved[canonicalDN(e.DN)] })
	}
	return users, repeated, nil
}

// holds asks the directory whether the entry dn has the record key now.
func (d *Directory) holds(ctx context.Context, dn, key string) (bool, error) {
	r, err := d.up.Search(ctx, upstream.SearchRequest{Base: dn, Scope: upstream.ScopeBase, Filter: presentObjectClass, Attrs: d.keyAttrs()})
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("the entry of a repeated key: %w", err)
	}
	return len(r.Entries) == 1 && d.keyOf(r.Entries[0]) == key, nil
}

// keyOf is the record key of an entry; "" without one.
func (d *Directory) keyOf(e upstream.Entry) string {
	a := d.entryAccount(e)
	return a.Key()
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
		if !u.hidden() && who.is(u.rdn, u.guid, u.up, u.full.dn) && !d.blockedUser(&u) && !d.ownRefused(&u) {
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
