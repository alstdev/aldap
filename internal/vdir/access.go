package vdir

// This file: the service fields kept with the directory copy, the access
// state of binds (SPEC §17.1, §17.2), the guard comparison of two copies
// (SPEC §17.3) and the encoding of a copy for replica.db.

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// Attributes of a kind = generic account the copy keeps for the binds of
// an auth = "local" profile: its name and its user@domain form.
const (
	attrUID  = "uid"
	attrMail = "mail"
)

// serviceAttrList lists the service attributes of an account the copy
// keeps (SPEC §17.1): its identifier, and for Active Directory the names and
// the access state, lockoutTime only with directory.respect_lockout; for kind
// = generic the names alone. A copy without the access state keeps the
// identifier only.
func (d *Directory) serviceAttrList() []string {
	if d.o.Access == nil {
		return d.keyAttrs()
	}
	if d.rules.Kind != "ad" {
		out := append([]string{attrUID, attrMail}, d.keyAttrs()...)
		if d.o.Access.Own {
			out = append(out, dirstate.AttrOwnDisabled, dirstate.AttrOwnExpires)
		}
		return out
	}
	out := append(d.keyAttrs(), dirstate.AttrSAMAccountName, dirstate.AttrUserPrincipalName,
		dirstate.AttrUserAccountControl, dirstate.AttrAccountExpires)
	if d.o.Access.RespectLockout {
		out = append(out, dirstate.AttrLockoutTime)
	}
	return out
}

// keys is how the records of the people of the upstream are kept (SPEC
// §50.2); identity.None while nothing is kept about them.
func (d *Directory) keys() identity.Scheme {
	if o := &d.o; o.Store == nil && o.Blocks == nil && o.Access == nil && o.Local == nil && o.Codes == nil && o.Inactive == nil {
		return identity.None
	}
	return identity.Of(d.rules.Kind)
}

// keyAttrs is the attribute with the identifier of an entry; none when
// nothing is kept about people.
func (d *Directory) keyAttrs() []string {
	if d.keys() == identity.None {
		return nil
	}
	return []string{d.keys().Attr()}
}

// withAttrs adds extra to attrs (case-insensitively, without duplicates).
func withAttrs(attrs, extra []string) []string {
	if len(extra) == 0 {
		return attrs
	}
	seen := make(map[string]bool, len(attrs))
	for _, a := range attrs {
		seen[strings.ToLower(a)] = true
	}
	out := append([]string(nil), attrs...)
	for _, a := range extra {
		if !seen[strings.ToLower(a)] {
			seen[strings.ToLower(a)] = true
			out = append(out, a)
		}
	}
	return out
}

// serviceFields reads the service fields of an upstream entry. kind =
// generic keeps the DN and the names (uid as the account name, mail as
// its user@domain form): its directory has no standard attributes for a
// disabled or expired account.
func (d *Directory) serviceFields(e upstream.Entry) dirstate.Account {
	a := d.entryAccount(e)
	if d.o.Access == nil {
		return a
	}
	if d.rules.Kind != "ad" {
		a.SAM, a.UPN = e.First(attrUID), e.First(attrMail)
		if d.o.Access.Own {
			a.SetOwnState(e.Get)
		}
		return a
	}
	a.SAM = e.First(dirstate.AttrSAMAccountName)
	a.UPN = e.First(dirstate.AttrUserPrincipalName)
	a.UAC = dirstate.ParseInt(e.First(dirstate.AttrUserAccountControl))
	a.Expires = dirstate.ParseInt(e.First(dirstate.AttrAccountExpires))
	if d.o.Access.RespectLockout {
		a.Lockout = dirstate.ParseInt(e.First(dirstate.AttrLockoutTime))
	}
	return a
}

// entryAccount is the account of an upstream entry by its identifier (SPEC
// §50.2): NoID without a right one. The entry was read with keyAttrs.
func (d *Directory) entryAccount(e upstream.Entry) dirstate.Account {
	a := dirstate.Account{DN: e.DN}
	a.Identify(d.keys(), e.Get)
	return a
}

// identified leaves out the entries without an identifier: such a person does
// not exist for the applications (SPEC §50.2, rule 2).
func (d *Directory) identified(es []upstream.Entry) []upstream.Entry {
	if d.keys() == identity.None {
		return es
	}
	out := make([]upstream.Entry, 0, len(es))
	for _, e := range es {
		if a := d.entryAccount(e); !a.NoID {
			out = append(out, e)
		}
	}
	return out
}

// accessReasons maps the access state to bind_fail reasons.
var accessReasons = map[string]upstream.Reason{
	dirstate.ReasonDisabled: upstream.ReasonDisabled,
	dirstate.ReasonExpired:  upstream.ReasonExpired,
	dirstate.ReasonLockout:  upstream.ReasonLockedInAD,
}

// accessActive reports whether the access state of a copy applies to
// user binds: vault mode with a directory copy. Before the first sync the
// state is unknown and blocks nobody: the directory decides.
func (d *Directory) accessActive() bool {
	if d.o.Access == nil || d.o.Replica == nil {
		return false
	}
	_, err := d.replicaData()
	return err == nil
}

// accessCheck applies the access state of the copy to a user bind (SPEC
// §17.2): an account outside the copy is unknown, a disabled one and one
// whose end has passed on ALDAP's clock are refused. Without a copy (no
// sync yet) the state is unknown and blocks nobody: the directory decides.
func (d *Directory) accessCheck(b *bindCtx) *listener.Result {
	if !d.accessActive() {
		return nil
	}
	rd, err := d.replicaData()
	if err != nil {
		return nil
	}
	if !b.resolved {
		b.reason = upstream.ReasonUnknownAccount
		return refusal()
	}
	key := b.acct.OwnKey()
	u := rd.holder(key)
	if u == nil {
		b.reason = upstream.ReasonUnknownAccount
		if r := d.lostReason(key, b.name); r != "" {
			b.reason = r
		}
		return refusal()
	}
	if u.acct.NoID {
		return b.noID() // another entry has its key too
	}
	if r := u.acct.Refusal(d.now(), d.o.Access.RespectLockout); r != "" {
		b.reason = accessReasons[r]
		return refusal()
	}
	return nil
}

// lostReason is the reason of the refusal of an account outside the copy
// that the core keeps with traces of activity (SPEC §32.3): disabled or
// past its end in the directory; "" otherwise.
func (d *Directory) lostReason(key, name string) upstream.Reason {
	if d.o.Access == nil || d.o.Access.Lost == nil {
		return ""
	}
	switch r := d.o.Access.Lost(key, name); r {
	case dirstate.ReasonDisabled, dirstate.ReasonExpired:
		return accessReasons[r]
	}
	return ""
}

// replicaAccounts lists the service fields of every user of a copy.
func replicaAccounts(data any) []dirstate.Account {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil
	}
	out := make([]dirstate.Account, len(rd.users))
	for i := range rd.users {
		out[i] = rd.users[i].acct
	}
	return out
}

// ReplicaAccounts lists the service fields of every user of a copy of the
// profile (a value SyncReplica or DecodeReplica returned).
func ReplicaAccounts(data any) []dirstate.Account { return replicaAccounts(data) }

// ReplicaAccountsNamed returns, from the indexes of a copy of the profile,
// the service fields of the users whose account name (sAMAccountName,
// uid) is name or whose userPrincipalName is upn, compared without case;
// each user once. Its cost does not grow with the size of the copy.
func ReplicaAccountsNamed(data any, name, upn string) []dirstate.Account {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil
	}
	return rd.named(&rd.people, name, upn)
}

// ReplicaNamesKeyless reports whether the name, the userPrincipalName or the
// DN is that of a user of the copy without a record key, who does not exist
// for the applications and the pages: an event tells why such a person is
// refused (SPEC §50.2, rule 2).
func ReplicaNamesKeyless(data any, name, upn string) bool {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return false
	}
	if len(rd.named(&rd.strays, name, upn)) > 0 {
		return true
	}
	dn, err := ldapfilter.ParseDN(upn)
	return err == nil && rd.strayAt[dn.Canonical()]
}

// named returns the users of one of the indexes, each once.
func (rd *replicaData) named(in *names, name, upn string) []dirstate.Account {
	var out []dirstate.Account
	seen := map[int]bool{}
	add := func(idx []int) {
		for _, i := range idx {
			if !seen[i] {
				seen[i] = true
				out = append(out, rd.users[i].acct)
			}
		}
	}
	if name != "" {
		add(in.byName[strings.ToLower(name)])
	}
	if upn != "" {
		add(in.byAlias[strings.ToLower(upn)])
	}
	return out
}

// ReplicaAccount returns the service fields of the user of a copy of the
// profile with this account key, from the index of the copy.
func ReplicaAccount(data any, key string) (dirstate.Account, bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return dirstate.Account{}, false
	}
	if u := rd.lookup(key); u != nil {
		return u.acct, true
	}
	return dirstate.Account{}, false
}

// LastAccounts returns the service fields of the users of a copy written by
// EncodeReplica, whatever configuration of the profile it was made for and
// whatever version wrote it.
func LastAccounts(b []byte) ([]dirstate.Account, error) {
	var f replicaFile
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&f); err != nil {
		return nil, fmt.Errorf("decode replica: %w", err)
	}
	out := make([]dirstate.Account, 0, len(f.Users))
	for i := range f.Users {
		out = append(out, f.Users[i].Acct)
	}
	return out, nil
}

// ReplicaAccountsWithMail returns the service fields of the users of a copy
// of the profile with this mail address, compared without case; none when
// the copy keeps no attribute mail.
func ReplicaAccountsWithMail(data any, mail string) []dirstate.Account {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil || mail == "" {
		return nil
	}
	rd.mailOnce.Do(func() {
		rd.byMail = map[string][]int{}
		for i := range rd.users {
			u := &rd.users[i]
			if u.full == nil || u.acct.NoID {
				continue
			}
			for _, a := range u.full.attrs {
				if !strings.EqualFold(a.Name, "mail") {
					continue
				}
				for _, v := range a.Values {
					k := strings.ToLower(v)
					rd.byMail[k] = append(rd.byMail[k], i)
				}
			}
		}
	})
	var out []dirstate.Account
	for _, i := range rd.byMail[strings.ToLower(mail)] {
		out = append(out, rd.users[i].acct)
	}
	return out
}

// ReplicaAccountByDN returns the service fields of the one user of a copy
// of the profile whose virtual DN is dn (compared canonically); false for
// a DN of no user, of several users, of a user without a key, or a value
// that is not a copy.
func ReplicaAccountByDN(data any, dn string) (dirstate.Account, bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return dirstate.Account{}, false
	}
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return dirstate.Account{}, false
	}
	if idx := rd.people.byDN[p.Canonical()]; len(idx) == 1 {
		return rd.users[idx[0]].acct, true
	}
	return dirstate.Account{}, false
}

// ReplicaUserAttrs returns the attributes of the user of a copy of the
// profile with this account key as the copy keeps them, for the copy of
// data of the person (SPEC §27.3). The values are copies.
func ReplicaUserAttrs(data any, key string) ([]listener.Attribute, bool) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil, false
	}
	u := rd.lookup(key)
	if u == nil || u.full == nil {
		return nil, false
	}
	out := make([]listener.Attribute, len(u.full.attrs))
	for i, a := range u.full.attrs {
		out[i] = listener.Attribute{Name: a.Name, Values: slices.Clone(a.Values)}
	}
	return out, true
}

// ReplicaUserFields returns the named attributes of the user of a copy of
// the profile with this account key, for the console (SPEC §32.10): in
// the order of names, compared without case, as the copy names them; an
// attribute the copy does not keep for the user is left out. The values
// are copies.
func ReplicaUserFields(data any, key string, names []string) []listener.Attribute {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil
	}
	u := rd.lookup(key)
	if u == nil || u.full == nil {
		return nil
	}
	var out []listener.Attribute
	for _, n := range names {
		for _, a := range u.full.attrs {
			if strings.EqualFold(a.Name, n) && len(a.Values) > 0 {
				out = append(out, listener.Attribute{Name: a.Name, Values: slices.Clone(a.Values)})
				break
			}
		}
	}
	return out
}

// GuardDiff compares a new copy of the profile with the current one
// (SPEC §17.3): both are values SyncReplica or DecodeReplica returned.
// The access state is read at now; respectLockout is
// directory.respect_lockout (dirstate.Compare).
func GuardDiff(cur, next any, now time.Time, respectLockout bool) dirstate.Diff {
	return dirstate.Compare(replicaAccounts(cur), replicaAccounts(next), now, respectLockout)
}

// ExpiryDiff compares the end dates of two copies of the directory
// (SyncReplica data) for the warning of the sync guard (SPEC §17.3).
func ExpiryDiff(cur, next any) dirstate.ExpiryDiff {
	return dirstate.CompareExpiry(replicaAccounts(cur), replicaAccounts(next))
}

// replicaFormat is the version of the encoded copy. Since 3 the accounts of a
// generic directory are known by their entryUUID; a copy written before is
// not served, the first sync makes a new one.
const replicaFormat = 3

// replicaFile is the encoded copy. gob keeps attribute values byte for
// byte (binary values such as objectGUID included).
type replicaFile struct {
	Format     int
	Users      []fileUser
	Groups     []fileGroup
	UserGroups map[string][]string
	RDNs       map[string]int
	// Repeated are the keys that two entries of the directory have.
	Repeated []string
}

type fileUser struct {
	RDN, DN  string
	Attrs    []listener.Attribute
	GUID, Up string
	Acct     dirstate.Account
}

type fileGroup struct {
	Name    string
	Members []fileMember
	// GID is the gidNumber read from the group of the own directory (SPEC
	// §25.6); 0 when the profile sets gid_number. A copy written before it
	// existed decodes with 0.
	GID int
}

type fileMember struct {
	Key, RDN, DN string
	IDs          []string
	GUID, Up     string
	Acct         dirstate.Account
}

// EncodeReplica encodes a copy of the profile for replica.db.
func (d *Directory) EncodeReplica(data any) ([]byte, error) {
	rd, ok := data.(*replicaData)
	if !ok || rd == nil {
		return nil, errNoReplica
	}
	f := replicaFile{Format: replicaFormat, Users: make([]fileUser, len(rd.users)), Repeated: slices.Sorted(maps.Keys(rd.repeated))}
	for i, u := range rd.users {
		f.Users[i] = fileUser{RDN: u.rdn, DN: u.full.dn, Attrs: u.full.attrs, GUID: u.guid, Up: u.up, Acct: u.acct}
	}
	if rd.mem != nil {
		f.UserGroups, f.RDNs = rd.mem.userGroups, rd.mem.rdns
		for _, g := range rd.mem.groups {
			fg := fileGroup{Name: g.g.Name, Members: make([]fileMember, len(g.members)), GID: g.gid}
			for i, m := range g.members {
				fg.Members[i] = fileMember{Key: m.key, RDN: m.rdn, DN: m.dn, IDs: m.ids, GUID: m.guid, Up: m.up, Acct: m.acct}
			}
			f.Groups = append(f.Groups, fg)
		}
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&f); err != nil {
		return nil, fmt.Errorf("encode replica: %w", err)
	}
	return buf.Bytes(), nil
}

// DecodeReplica decodes a copy written by EncodeReplica for the same
// profile configuration; the groups are matched to the profile by name.
func (d *Directory) DecodeReplica(b []byte) (any, int, error) {
	var f replicaFile
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&f); err != nil {
		return nil, 0, fmt.Errorf("decode replica: %w", err)
	}
	if f.Format != replicaFormat {
		return nil, 0, fmt.Errorf("decode replica: format %d, want %d", f.Format, replicaFormat)
	}
	mem := &membership{userGroups: f.UserGroups, rdns: f.RDNs, byName: map[string]*groupData{}}
	if mem.userGroups == nil {
		mem.userGroups = map[string][]string{}
	}
	if mem.rdns == nil {
		mem.rdns = map[string]int{}
	}
	groups := d.rules.Groups()
	if len(f.Groups) != len(groups) {
		return nil, 0, errors.New("decode replica: the groups of the profile changed")
	}
	for i, fg := range f.Groups {
		g := groups[i]
		if !strings.EqualFold(g.Name, fg.Name) {
			return nil, 0, fmt.Errorf("decode replica: group %q is not %q of the profile", fg.Name, g.Name)
		}
		gd := &groupData{g: g, members: make([]member, len(fg.Members)), gid: fg.GID}
		for j, m := range fg.Members {
			gd.members[j] = member{key: m.Key, rdn: m.RDN, dn: m.DN, ids: m.IDs, guid: m.GUID, up: m.Up, acct: m.Acct}
		}
		mem.groups = append(mem.groups, gd)
		mem.byName[strings.ToLower(g.Name)] = gd
	}
	rd := &replicaData{mem: mem, users: make([]replicaUser, len(f.Users)), repeated: map[string]bool{}}
	for i, u := range f.Users {
		rd.users[i] = replicaUser{rdn: u.RDN, full: &entry{dn: u.DN, attrs: u.Attrs}, guid: u.GUID, up: u.Up, acct: u.Acct}
	}
	for _, key := range f.Repeated {
		rd.repeated[key] = true
	}
	rd.index()
	return rd, rd.known(), nil
}

// ownRefused reports an account of the own directory without access now
// (disabled or past its end, SPEC §25.3): it is left out of search
// answers. The copy keeps it, so a bind is refused with the reason.
func (d *Directory) ownRefused(u *replicaUser) bool {
	if d.o.Access == nil || !d.o.Access.Own {
		return false
	}
	return u.acct.Refusal(d.now(), false) != ""
}
