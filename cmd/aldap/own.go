package main

// This file: the own directory of server.mode = standalone as the
// profiles, the panel and the user page read it (SPEC §25.7). The
// directory gives a snapshot after every change; the snapshot is the
// source of the copies of the profiles (cache.mode = replica), which are
// synced before the change returns, and of the accounts of the panel, the
// user page, the blocks and the administrator selection: those come from
// the whole directory, not from the copies of the profiles.

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/migrate"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// ownUpstream is the directory a profile of the own directory is compiled
// against: entries named by entryUUID, accounts by uid and mail.
var ownUpstream = &config.Upstream{Kind: "generic"}

// ownKeys is the key scheme of the accounts of the own directory.
func ownKeys() dirstate.KeyScheme { return dirstate.KeyScheme{Attr: dirstate.OwnIDAttr} }

// ownExpiryRecheck bounds the wait for the next end of an account, so a
// clock that jumped is caught up with.
const ownExpiryRecheck = time.Hour

// ownState is the own directory as the rest of the core reads it.
type ownState struct {
	src *vdir.Own
	// mu serializes refresh: the last one to take it reads the latest
	// state of the directory.
	mu  sync.Mutex
	idx atomic.Pointer[ownIndex]
	// reps are the copies of the profiles of the running generation.
	repMu sync.Mutex
	reps  []ownReplica
	// notes are the names an administrator has to look at.
	notes ownNotes
	// wake tells the expiry loop to look at the next end again.
	wake chan struct{}
}

// ownReplica is the copy of one profile with its sync.
type ownReplica struct {
	rep     *cache.Replica
	fn      cache.SyncFunc
	profile string
}

// ownIndex holds the accounts and the groups of one snapshot.
type ownIndex struct {
	// accts are the users, sorted by name.
	accts []dirstate.Account
	byKey map[string]int
	// byName indexes uid and mail, case folded.
	byName map[string][]int
	byDN   map[string]int
	// byID indexes the entryUUID.
	byID map[string]int
}

func newOwnState() *ownState {
	o := &ownState{src: vdir.NewOwn(), wake: make(chan struct{}, 1)}
	o.idx.Store(&ownIndex{byKey: map[string]int{}, byName: map[string][]int{}, byDN: map[string]int{}, byID: map[string]int{}})
	return o
}

// canonDN is the form DNs are compared in.
func canonDN(dn string) string {
	if p, err := ldapfilter.ParseDN(dn); err == nil {
		return strings.ToLower(p.Canonical())
	}
	return strings.ToLower(strings.TrimSpace(dn))
}

func first(attrs map[string][]string, name string) string {
	if v := attrs[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ownAccount is the account of a user entry of the snapshot.
func ownAccount(e directory.Entry) dirstate.Account {
	a := dirstate.Account{DN: e.DN, SAM: first(e.Attrs, "uid"), UPN: first(e.Attrs, "mail")}
	ownKeys().Apply(&a, func(n string) []string { return e.Attrs[n] })
	a.SetOwnState(func(n string) []string { return e.Attrs[n] })
	return a
}

// importAccount is the account of an imported user as the sign-in names
// it, so an imported hash is found by the bind of that user.
func importAccount(u directory.User) vault.Account { return vaultAccount(userAccount(&u)) }

// userAccount is the account of a user of the own directory.
func userAccount(u *directory.User) dirstate.Account {
	a := dirstate.Account{DN: u.DN, SAM: u.UID, UPN: u.Mail}
	ownKeys().Apply(&a, func(n string) []string {
		if n == dirstate.OwnIDAttr {
			return []string{u.ID}
		}
		return nil
	})
	return a
}

// importer imports files, and the server source returns, into the own
// directory; the password hashes go to the own passwords. Without both
// there is no import.
func (v *vaultState) importer(source func() *migrate.Source) api.Importer {
	if v.dir == nil || v.pw == nil {
		return nil
	}
	return &migrate.Importer{Dir: v.dir, Vault: v.pw, Account: importAccount, Events: v.ev, Logger: v.log, Now: v.now, Source: source,
		PasswordSet: func(u directory.User, by string) { v.noteSecret(importAccount(u), vault.SecretPassword, by) }}
}

func buildOwnIndex(es []directory.Entry) *ownIndex {
	x := &ownIndex{byKey: map[string]int{}, byName: map[string][]int{}, byDN: map[string]int{}, byID: map[string]int{}}
	ids := map[string]string{}
	for _, e := range es {
		if e.Attrs["uid"] != nil {
			a := ownAccount(e)
			x.accts, ids[a.Key()] = append(x.accts, a), first(e.Attrs, "entryUUID")
		}
	}
	sort.Slice(x.accts, func(i, j int) bool {
		a, b := strings.ToLower(x.accts[i].Name()), strings.ToLower(x.accts[j].Name())
		if a != b {
			return a < b
		}
		return x.accts[i].Key() < x.accts[j].Key()
	})
	for i, a := range x.accts {
		x.byKey[a.Key()] = i
		x.byID[ids[a.Key()]] = i
		x.byDN[canonDN(a.DN)] = i
		x.byName[strings.ToLower(a.SAM)] = append(x.byName[strings.ToLower(a.SAM)], i)
		if a.UPN != "" && !strings.EqualFold(a.UPN, a.SAM) {
			x.byName[strings.ToLower(a.UPN)] = append(x.byName[strings.ToLower(a.UPN)], i)
		}
	}
	return x
}

// named returns the one account a typed name denotes: uid or mail,
// DOMAIN\name taken as name. Two accounts under one name denote none.
func (x *ownIndex) named(name string) (dirstate.Account, bool) {
	if at := x.allNamed(name); len(at) == 1 {
		return x.accts[at[0]], true
	}
	return dirstate.Account{}, false
}

// allNamed are the accounts named takes name for.
func (x *ownIndex) allNamed(name string) []int {
	name = strings.TrimSpace(name)
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		return nil
	}
	return x.byName[strings.ToLower(name)]
}

// resolve finds the one account a block names: uid, mail or DN.
func (x *ownIndex) resolve(name string, dn *ldapfilter.DN) (resolvedAccount, error) {
	var at []int
	if dn != nil {
		if i, ok := x.byDN[strings.ToLower(dn.Canonical())]; ok {
			at = []int{i}
		}
	} else {
		at = x.byName[strings.ToLower(name)]
	}
	switch len(at) {
	case 0:
		return resolvedAccount{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	case 1:
		a := x.accts[at[0]]
		return resolvedAccount{key: a.Key(), account: a.Name(), dn: a.DN}, nil
	}
	return resolvedAccount{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

// byKeyOf returns the account with this key.
func (x *ownIndex) byKeyOf(key string) (dirstate.Account, bool) {
	if i, ok := x.byKey[key]; ok {
		return x.accts[i], true
	}
	return dirstate.Account{}, false
}

// ownIndex returns the index of the last snapshot (nil outside
// server.mode = standalone).
func (v *vaultState) ownIndex() *ownIndex {
	if v == nil || v.own == nil {
		return nil
	}
	return v.own.idx.Load()
}

// ownAdmins returns the selection for the role groups (highest role first):
// the users with access that are members of a group, through nested groups
// (SPEC §19.1, §25.4). The directory tells the members, by the search its
// guard of the roles uses; an account the last snapshot has not yet comes
// with the next one.
func (v *vaultState) ownAdmins(groups []dirstate.RoleGroup) []dirstate.Admin {
	x, now := v.ownIndex(), v.now()
	byKey := map[string]dirstate.Admin{}
	for _, g := range groups {
		for _, id := range v.dir.Members(g.DN, now) {
			if i, ok := x.byID[id]; ok {
				a := x.accts[i]
				if _, held := byKey[a.Key()]; !held {
					byKey[a.Key()] = dirstate.Admin{Role: g.Role, Account: a}
				}
			}
		}
	}
	out := make([]dirstate.Admin, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account.Key() < out[j].Account.Key() })
	return out
}

// refreshOwn takes a new snapshot of the directory, makes it the source of
// the profiles and syncs their copies before it returns; the
// administrator selection and the expiry loop are woken.
func (v *vaultState) refreshOwn() {
	o := v.own
	if o == nil || v.dir == nil {
		return
	}
	o.mu.Lock()
	es := v.dir.Snapshot(v.now())
	src := make([]vdir.OwnEntry, len(es))
	for i, e := range es {
		src[i] = vdir.OwnEntry{DN: e.DN, Attrs: e.Attrs, NoAccess: e.NoAccess}
	}
	o.src.Set(src)
	idx := buildOwnIndex(es)
	v.noteLogins(idx.accts)
	o.idx.Store(idx)
	o.repMu.Lock()
	reps := o.reps
	o.repMu.Unlock()
	for _, r := range reps {
		_ = r.rep.Sync(v.ctx, r.fn) //nolint:errcheck // reported by event and log
	}
	v.noteOwn()
	o.mu.Unlock()
	select {
	case o.wake <- struct{}{}:
	default:
	}
	select {
	case v.adminKick <- struct{}{}:
	default:
	}
	v.kickNT()
	v.ended.wake()
}

// registerOwnReplicas makes the copies of a started generation the ones a
// change of the directory syncs.
func (v *vaultState) registerOwnReplicas(reps []ownReplica) {
	if v == nil || v.own == nil {
		return
	}
	v.own.repMu.Lock()
	v.own.reps = reps
	v.own.repMu.Unlock()
}

// copiesNow returns the accounts of the copies of the profiles of the
// running generation; ok is false while a copy is missing.
func (o *ownState) copiesNow() (map[string]seenAccount, bool) {
	o.repMu.Lock()
	reps := append([]ownReplica(nil), o.reps...)
	o.repMu.Unlock()
	if len(reps) == 0 {
		return nil, false
	}
	out := map[string]seenAccount{}
	for _, r := range reps {
		data, _, ok := r.rep.Current()
		if !ok {
			return nil, false
		}
		addSeen(out, "", r.profile, data)
	}
	return out, true
}

// ownExpiryLoop takes a new snapshot when an account reaches its end: it
// then leaves the groups and the answers of the profiles (SPEC §25.3).
func (v *vaultState) ownExpiryLoop(ctx context.Context) {
	for {
		now := v.now()
		next := time.Time{}
		if v.dir.Loaded() {
			next = v.dir.NextExpiry(now)
		}
		wait := ownExpiryRecheck
		if !next.IsZero() {
			wait = min(max(next.Sub(now), 0), ownExpiryRecheck)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-v.own.wake:
			t.Stop()
			continue
		case <-t.C:
		}
		if !next.IsZero() && !v.now().Before(next) {
			v.refreshOwn()
		}
	}
}

// ownAdminLoop keeps the administrator selection of the own directory in
// the store: after every change of the directory and after the unlock.
func (d *daemon) ownAdminLoop(ctx context.Context, groups []dirstate.RoleGroup) {
	v := d.state.vault
	for {
		if !v.st.Locked() && v.dir.Loaded() {
			admins := v.ownAdmins(groups)
			before, err := v.selection()
			if err != nil {
				v.logger().Debug("administrator selection before the sync not read", "err", err)
			}
			if err := dirstate.SaveAdmins(v.st, admins); err != nil {
				v.logger().Warn("administrator selection not written", "err", err)
			} else {
				v.setSelection(admins)
				v.dropConsole(before, admins)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-v.adminKick:
		}
	}
}

// ownCopyAccounts lists the accounts of the whole directory, each with the
// profiles whose copies hold it.
func (d *daemon) ownCopyAccounts(x *ownIndex) []copyAccount {
	out := make([]copyAccount, 0, len(x.accts))
	dir := d.state.vault.dir
	for _, a := range x.accts {
		out = append(out, copyAccount{acct: a, profiles: d.ownProfilesOf(a.Key()), local: true, moved: dir != nil && dir.SourceOf(a.ID) != ""})
	}
	return out
}

// ownProfilesOf returns the names of the profiles whose copies hold the
// account.
func (d *daemon) ownProfilesOf(key string) []string {
	served := d.ownServed(key)
	out := make([]string, 0, len(served))
	for _, sp := range served {
		out = append(out, sp.name)
	}
	sort.Strings(out)
	return out
}

// ownServed returns the profiles whose copies hold the account, in the
// order of the configuration.
func (d *daemon) ownServed(key string) []*servedProfile {
	var out []*servedProfile
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		if data, _, ok := sp.cache.replica.Current(); ok {
			if _, held := vdir.ReplicaAccount(data, key); held {
				out = append(out, sp)
			}
		}
	}
	return out
}
