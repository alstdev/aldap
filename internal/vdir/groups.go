package vdir

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// ruleInChain is LDAP_MATCHING_RULE_IN_CHAIN (transitive membership in AD).
const ruleInChain = "1.2.840.113556.1.4.1941"

// identityAttrs are the upstream attributes that identify a user for
// include/exclude lists and binds.
var identityAttrs = []string{"userPrincipalName", "sAMAccountName", "mail", "uid"}

// groupClasses mark an upstream entry as a group on generic directories.
var groupClasses = map[string]bool{"group": true, "groupofnames": true, "groupofuniquenames": true, "posixgroup": true}

// member is one user in the membership snapshot.
type member struct {
	key  string // dedupe key (objectGUID or canonical DN)
	rdn  string
	dn   string // virtual DN
	ids  []string
	guid string
	up   string // upstream DN
	// acct holds the identifier, for the ALDAP blocks.
	acct dirstate.Account
}

// groupData is one virtual group with its computed members.
type groupData struct {
	g       *profile.Group
	members []member // sorted by virtual DN
	// gid is the gidNumber of a posixGroup that takes the number of its
	// group of the own directory (profile.Group.OwnGID, SPEC §25.6): read
	// with the membership, so a changed number is in the same snapshot.
	gid int
}

// membership is the cached result of evaluating every virtual group
// (SPEC §4.4): computed lazily, reused for rules.MembershipTTL so that
// member and memberOf agree within that window.
type membership struct {
	expires    time.Time
	groups     []*groupData
	byName     map[string]*groupData
	userGroups map[string][]string // user key → virtual group DNs, sorted
	// rdns counts the distinct users per lower-cased RDN value over the
	// set the virtual DNs were decided on (RDN collision suffix).
	rdns map[string]int
}

// membership returns the current snapshot, computing it when missing or
// expired. Computation is serialized; a failure is not cached.
func (d *Directory) membership(ctx context.Context) (*membership, error) {
	if d.o.Replica != nil {
		rd, err := d.replicaData()
		if err != nil {
			return nil, err
		}
		return rd.mem, nil
	}
	d.memMu.Lock()
	defer d.memMu.Unlock()
	if d.mem != nil && d.now().Before(d.mem.expires) {
		return d.mem, nil
	}
	m, err := d.computeMembership(ctx, nil)
	if err != nil {
		return nil, err
	}
	d.mem = m
	return m, nil
}

// InvalidateMembership drops the cached group membership (tests, reload).
func (d *Directory) InvalidateMembership() {
	d.memMu.Lock()
	d.mem = nil
	d.memMu.Unlock()
}

// computeMembership evaluates every group. RDN collisions are decided over
// the members of all groups together with users (the whole replica; nil
// otherwise).
func (d *Directory) computeMembership(ctx context.Context, users []upstream.Entry) (*membership, error) {
	m := &membership{expires: d.now().Add(d.rules.MembershipTTL), byName: map[string]*groupData{}, userGroups: map[string][]string{}, rdns: map[string]int{}}
	all := map[string]*member{} // key → member, across groups (for RDN collisions)
	for _, e := range users {
		mb := d.newMember(e)
		all[mb.key] = mb
	}
	sets := make([]map[string]*member, 0, len(d.rules.Groups()))
	for _, g := range d.rules.Groups() {
		set, err := d.groupMembers(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("group %s: %w", g.Name, err)
		}
		for k, mb := range set {
			all[k] = mb
		}
		sets = append(sets, set)
	}
	rdns := m.rdns
	for _, mb := range all {
		rdns[strings.ToLower(mb.rdn)]++
	}
	for i, g := range d.rules.Groups() {
		gd := &groupData{g: g}
		if g.OwnGID {
			gid, err := d.ownGroupGID(ctx, g)
			if err != nil {
				return nil, fmt.Errorf("group %s: %w", g.Name, err)
			}
			gd.gid = gid
		}
		for _, mb := range sets[i] {
			mb.dn = d.virtualUserDN(mb.rdn, mb.guid, mb.up, rdns[strings.ToLower(mb.rdn)] > 1)
			gd.members = append(gd.members, *mb)
			m.userGroups[mb.key] = append(m.userGroups[mb.key], g.DN)
		}
		sort.Slice(gd.members, func(a, b int) bool { return gd.members[a].dn < gd.members[b].dn })
		m.groups = append(m.groups, gd)
		m.byName[strings.ToLower(g.Name)] = gd
	}
	for k := range m.userGroups {
		sort.Strings(m.userGroups[k])
	}
	return m, nil
}

// ownGroupGID reads the gidNumber of the one group of the own directory a
// posixGroup takes its number from (SPEC §25.6). A group that is missing or
// has no number leaves the virtual group without gidNumber, with a warning:
// a Linux client then ignores the group instead of taking a wrong number.
func (d *Directory) ownGroupGID(ctx context.Context, g *profile.Group) (int, error) {
	if d.src == nil || len(g.ADGroups) != 1 {
		return 0, nil
	}
	r, err := d.src.Search(ctx, upstream.SearchRequest{Base: g.ADGroups[0], Scope: upstream.ScopeBase, Filter: ldapfilter.True(), Attrs: []string{"gidNumber", "objectClass"}})
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return 0, err
	}
	if err == nil && len(r.Entries) == 1 && isGroup(r.Entries[0]) {
		if n, perr := strconv.Atoi(r.Entries[0].First("gidNumber")); perr == nil && n > 0 {
			return n, nil
		}
	}
	d.log.Warn("virtual posixGroup has no gidNumber: its group of the own directory is missing or has no number", "group", g.Name, "dn", g.ADGroups[0])
	return 0, nil
}

// groupMembers evaluates one group: (bases+filter) ∪ ad_groups ∪ include −
// exclude. ad_groups and include are restricted to the profile selection
// (each user lies under a profile source and matches its mandatory
// filter); members.bases select as described at groupBaseMembers.
func (d *Directory) groupMembers(ctx context.Context, g *profile.Group) (map[string]*member, error) {
	set := map[string]*member{}
	add := func(es []upstream.Entry) {
		for _, e := range es {
			mb := d.newMember(e)
			if _, dup := set[mb.key]; !dup {
				set[mb.key] = mb
			}
		}
	}
	if d.up != nil {
		for _, base := range g.Bases {
			es, err := d.groupBaseMembers(ctx, base, g.Filter)
			if err != nil {
				return nil, err
			}
			add(es)
		}
		for _, gdn := range g.ADGroups {
			es, err := d.adGroupMembers(ctx, gdn)
			if err != nil {
				return nil, err
			}
			add(es)
		}
		for _, acct := range g.Include {
			es, err := d.findAccount(ctx, acct)
			if err != nil {
				return nil, err
			}
			add(es)
		}
	}
	if d.rules.HoneytokenInGroups || d.up == nil {
		for _, h := range d.rules.Honeytokens() {
			add([]upstream.Entry{honeytokenEntry(h)})
		}
	}
	for _, acct := range g.Exclude {
		for k, mb := range set {
			if mb.is(acct) {
				delete(set, k)
			}
		}
	}
	return set, nil
}

// groupBaseMembers lists the users under one members.bases entry. Outside
// the filtered sources a group base selects as it did before sources
// existed (f AND profile filter AND NOT exclude_filter, wherever the base
// lies), so profiles without filtered sources send the same requests. A
// user under a filtered source is selected only through that source's
// filter: a base inside a filtered source is searched with it; any other
// base drops the entries under every filtered source (dropFiltered: by the
// configured base and by the directory's spelling of it) and searches each
// filtered source that lies under it with that source's filter.
func (d *Directory) groupBaseMembers(ctx context.Context, base string, f *ldapfilter.Filter) ([]upstream.Entry, error) {
	bdn, err := ldapfilter.ParseDN(base)
	if err != nil {
		return nil, fmt.Errorf("group base %q: %w", base, err)
	}
	fds, err := d.filteredSources(ctx)
	if err != nil {
		return nil, err
	}
	var inner []int
	for _, fd := range fds {
		if fd.under(bdn) {
			ff, err := d.rules.Restrict(fd.src, f)
			if err != nil {
				return nil, err
			}
			es, err := d.searchAll(ctx, base, upstream.ScopeSub, ff)
			if err != nil {
				return nil, err
			}
			return d.dropFiltered(ctx, fd.src, es)
		}
		if fd.contains(bdn) {
			inner = append(inner, fd.src)
		}
	}
	es, err := d.searchAll(ctx, base, upstream.ScopeSub, d.rules.Outside(f))
	if err != nil || len(fds) == 0 {
		return es, err
	}
	out, err := d.dropFiltered(ctx, -1, es)
	if err != nil {
		return nil, err
	}
	srcs := d.rules.Sources()
	for _, i := range inner {
		ff, err := d.rules.Restrict(i, f)
		if err != nil {
			return nil, err
		}
		xs, err := d.searchAll(ctx, srcs[i].Base, upstream.ScopeSub, ff)
		if err != nil {
			return nil, err
		}
		if xs, err = d.dropFiltered(ctx, i, xs); err != nil {
			return nil, err
		}
		out = append(out, xs...)
	}
	return out, nil
}

// searchScoped runs the requests scoped builds for (target, scope, f) and
// returns their entries; a subtree that does not exist yields none.
func (d *Directory) searchScoped(ctx context.Context, target string, scope upstream.Scope, f *ldapfilter.Filter) ([]upstream.Entry, error) {
	reqs, err := d.scopedTarget(ctx, target, scope, f)
	if err != nil {
		return nil, err
	}
	var out []upstream.Entry
	for _, rq := range reqs {
		es, err := d.searchAll(ctx, rq.base, rq.scope, rq.filter)
		if err != nil {
			return nil, err
		}
		if es, err = d.dropFiltered(ctx, rq.src, es); err != nil {
			return nil, err
		}
		out = append(out, es...)
	}
	return out, nil
}

// memberAttrs are fetched for membership entries.
func (d *Directory) memberAttrs() []string {
	return withAttrs(append([]string{d.rules.RDNAttr, attrObjectGUID}, identityAttrs...), d.keyAttrs())
}

// searchAll runs one upstream search and returns its entries that have a
// record key, where records are kept (identified); a base that
// does not exist (noSuchObject) yields none. With a replica only its sync
// reads the membership, so a result the directory cut at its size limit
// fails the sync (errTruncated) in every mode.
func (d *Directory) searchAll(ctx context.Context, base string, scope upstream.Scope, f *ldapfilter.Filter) ([]upstream.Entry, error) {
	r, err := d.src.Search(ctx, upstream.SearchRequest{Base: base, Scope: scope, Filter: f, Attrs: d.memberAttrs()})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, nil
		}
		return nil, err
	}
	if r.Truncated && d.o.Replica != nil {
		return nil, fmt.Errorf("base %s: %w", base, errTruncated)
	}
	return d.identified(r.Entries), nil
}

// adGroupMembers lists the users of an upstream group that belong to the
// profile selection: AD answers memberOf (in chain when nested_groups)
// itself; generic directories are walked by member.
func (d *Directory) adGroupMembers(ctx context.Context, groupDN string) ([]upstream.Entry, error) {
	if d.rules.Kind == "ad" {
		term := &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: profile.AttrMemberOf, Value: groupDN}
		if d.rules.NestedGroups {
			term = &ldapfilter.Filter{Kind: ldapfilter.Extensible, Attr: profile.AttrMemberOf, MatchingRule: ruleInChain, Value: groupDN}
		}
		return d.searchScoped(ctx, "", upstream.ScopeSub, term)
	}
	var out []upstream.Entry
	seen := map[string]bool{}
	if err := d.walkGroup(ctx, groupDN, 0, seen, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// walkGroup reads the member attribute of a generic group and resolves
// each member: nested groups recurse up to nested_depth (when enabled),
// users are kept when they belong to the profile selection.
func (d *Directory) walkGroup(ctx context.Context, groupDN string, depth int, seen map[string]bool, out *[]upstream.Entry) error {
	key := canonicalDN(groupDN)
	if seen[key] {
		return nil
	}
	seen[key] = true
	r, err := d.src.Search(ctx, upstream.SearchRequest{Base: groupDN, Scope: upstream.ScopeBase, Filter: ldapfilter.True(), Attrs: []string{profile.AttrMember, "uniqueMember", "objectClass"}})
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil
		}
		return err
	}
	for _, g := range r.Entries {
		members := append(g.Get(profile.AttrMember), g.Get("uniqueMember")...)
		for _, mdn := range members {
			mkey := canonicalDN(mdn)
			if seen[mkey] {
				continue
			}
			probe, err := d.src.Search(ctx, upstream.SearchRequest{Base: mdn, Scope: upstream.ScopeBase, Filter: ldapfilter.True(), Attrs: []string{"objectClass", profile.AttrMember}})
			if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return err
			}
			if err != nil || len(probe.Entries) == 0 {
				seen[mkey] = true
				continue
			}
			if isGroup(probe.Entries[0]) {
				if d.rules.NestedGroups && depth+1 < d.rules.NestedDepth {
					if err := d.walkGroup(ctx, mdn, depth+1, seen, out); err != nil {
						return err
					}
				}
				seen[mkey] = true
				continue
			}
			seen[mkey] = true
			es, err := d.searchScoped(ctx, mdn, upstream.ScopeBase, nil)
			if err != nil {
				return err
			}
			*out = append(*out, es...)
		}
	}
	return nil
}

func isGroup(e upstream.Entry) bool {
	if len(e.Get(profile.AttrMember)) > 0 {
		return true
	}
	for _, oc := range e.Get("objectClass") {
		if groupClasses[strings.ToLower(oc)] {
			return true
		}
	}
	return false
}

// findAccount resolves an include entry (UPN, mail, sAMAccountName/uid or
// upstream DN) to the matching users of the profile selection.
func (d *Directory) findAccount(ctx context.Context, acct string) ([]upstream.Entry, error) {
	acct = strings.TrimSpace(acct)
	if acct == "" {
		return nil, nil
	}
	if strings.Contains(acct, "=") {
		if _, err := ldapfilter.ParseDN(acct); err == nil {
			return d.searchScoped(ctx, acct, upstream.ScopeBase, nil)
		}
	}
	return d.searchScoped(ctx, "", upstream.ScopeSub, d.identityFilter(acct))
}

// identityFilter matches an include/exclude entry with '@' by
// userPrincipalName on AD and by mail on generic directories (which have
// no UPN); without '@' by sAMAccountName or uid. On AD, mail is never an
// identity: it is not unique and often self-writable, so a user could add
// themselves to a group by setting mail to an included administrator's UPN.
func (d *Directory) identityFilter(acct string) *ldapfilter.Filter {
	eq := func(attr string) *ldapfilter.Filter {
		return &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: attr, Value: acct}
	}
	if strings.Contains(acct, "@") {
		if d.rules.Kind == "ad" {
			return eq("userPrincipalName")
		}
		return eq("mail")
	}
	return &ldapfilter.Filter{Kind: ldapfilter.Or, Children: []*ldapfilter.Filter{eq("sAMAccountName"), eq("uid")}}
}

// newMember describes a group member; an entry without an rdn_attr value
// gets the same opaque RDN transform gives it.
func (d *Directory) newMember(e upstream.Entry) *member {
	mb := &member{key: d.dedupeKey(e), rdn: d.virtualRDN(e), guid: e.First(attrObjectGUID), up: e.DN, acct: d.entryAccount(e)}
	for _, a := range identityAttrs {
		for _, v := range e.Get(a) {
			mb.ids = append(mb.ids, strings.ToLower(v))
		}
	}
	mb.ids = append(mb.ids, canonicalDN(e.DN))
	return mb
}

// is reports whether an exclude entry names this member.
func (mb *member) is(acct string) bool {
	acct = strings.TrimSpace(acct)
	want := strings.ToLower(acct)
	if strings.Contains(acct, "=") {
		if _, err := ldapfilter.ParseDN(acct); err == nil {
			want = canonicalDN(acct)
		}
	}
	for _, id := range mb.ids {
		if id == want {
			return true
		}
	}
	return false
}

func canonicalDN(dn string) string {
	if p, err := ldapfilter.ParseDN(dn); err == nil {
		return p.Canonical()
	}
	return strings.ToLower(dn)
}

// virtualUserDN builds cn=<rdn>,ou=users,<virtual_base>; an RDN shared by
// several users gets a +objectGUID suffix (SPEC §4.2 step 6).
func (d *Directory) virtualUserDN(rdn, guid, upstreamDN string, collision bool) string {
	if !collision {
		return d.rules.UserDN(rdn)
	}
	return d.rules.LeafDN(profile.Leaf{Name: rdn, ID: leafID(guid, upstreamDN)})
}

// leafID tells users of one name apart: the objectGUID, or the DN in the
// directory of an entry without one.
func leafID(guid, upstreamDN string) string {
	if guid == "" {
		guid = upstreamDN
	}
	return hex.EncodeToString([]byte(guid))
}

// groupEntry renders a virtual group (SPEC §4.4) with the attributes of
// its object class: groupOfNames (member), group (AD-like, member and
// sAMAccountName) or posixGroup (gidNumber, memberUid and member).
func (d *Directory) groupEntry(gd *groupData) *entry {
	g := gd.g
	e := &entry{dn: g.DN}
	e.add("objectClass", "top", g.ObjectClass)
	e.add("cn", g.Name)
	if g.Description != "" {
		e.add("description", g.Description)
	}
	// An ALDAP block removes the account from every group (SPEC §17.4).
	members := gd.members
	if d.blocksActive() || d.o.Names != nil {
		members = make([]member, 0, len(gd.members))
		for _, mb := range gd.members {
			if !d.hides(&mb.acct) {
				members = append(members, mb)
			}
		}
	}
	switch g.ObjectClass {
	case "group":
		e.add("sAMAccountName", g.Name)
		e.add("groupType", "-2147483646")
	case "posixGroup":
		switch {
		case !g.OwnGID:
			e.add("gidNumber", strconv.Itoa(g.GIDNumber))
		case gd.gid > 0:
			e.add("gidNumber", strconv.Itoa(gd.gid))
		}
		for _, mb := range members {
			e.add(profile.AttrMemberUID, mb.rdn)
		}
	}
	for _, mb := range members {
		e.add(profile.AttrMember, mb.dn)
	}
	return e
}

// groupAttrs are attributes of group entries that any client may request.
var groupAttrs = map[string]bool{"member": true, "memberuid": true, "gidnumber": true, "samaccountname": true, "grouptype": true, "cn": true, "description": true, "objectclass": true}
