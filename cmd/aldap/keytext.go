package main

// This file: the records kept under the key a version before 0.109.0 gave
// the DN of an account (dirstate.FormerDNKey, SPEC §16.1). Once a complete
// sync of every copy of the upstream is there they move to the keys of now,
// one time. Several accounts may have had one key then: nobody gets such
// records, and an alert names the accounts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// keyText is keyRecord.Text of the keys of this version.
const keyText = 1

const (
	// keyAlertTerm is how long the alert about shared records lasts.
	keyAlertTerm = 7 * 24 * time.Hour
	// keyRetry is how soon a move is tried again whose accounts the
	// directory did not tell.
	keyRetry = time.Minute
)

// waits reports that records of the upstream have to move.
func (ku *keyUpstream) waits() bool { return ku.attr != ku.from || ku.text < keyText }

// asideKey is the key of no account: records that several accounts had in
// common go there. They leave the store with the term of an account that is
// in no copy.
func asideKey(key string) string {
	sum := sha256.Sum256([]byte("shared by several accounts\x00" + key))
	return hex.EncodeToString(sum[:])
}

// refuses reports whether the records of the bucket only keep people out:
// an account is looked for there under its former key too, so nothing of
// it has to be given to one of several accounts.
func (b *accountBucket) refuses() bool {
	return b.name == store.BucketBlocks || b.name == store.BucketInactivity
}

// respell moves the records of the accounts of an upstream whose DN had
// another key in a former version. others are the accounts of the other
// directories.
func (k *keyMover) respell(name string, accts []dirstate.Account, others *otherKeys) {
	log := k.v.logger()
	rec, err := k.record(name)
	if err != nil {
		log.Error("account records not moved to the present keys of their names", "upstream", name, "err", err)
		return
	}
	var pairs map[string]string
	var shared map[string][]string
	if rec.Attr == "" { // else a record under a DN is one left behind: nobody gets it
		known := k.known(name, accts)
		pairs, shared = respelledPairs(known, others)
		k.v.shared.notTheirs(name, known, func(a *dirstate.Account) string { return dirstate.FormerDNKey(a.DN) }, pairs, shared)
	}
	rec.Text, rec.At = keyText, k.v.now().UTC()
	p, err := k.planText(pairs, shared)
	if err != nil {
		log.Error("account records not moved to the present keys of their names", "upstream", name, "err", err)
		return
	}
	set := rec.aside(&p, shared)
	k.flushHistory(pairs)
	moved, err := k.shift(name, &rec, rec.Former, p, pairs)
	if err != nil {
		log.Error("account records not moved to the present keys of their names", "upstream", name, "err", err)
		return
	}
	if moved == 0 {
		return
	}
	k.v.ev.Emit(events.Event{Event: events.StoreKeysMigrated, Level: events.LevelMedium, Upstream: name,
		Data: map[string]any{"upstream": name, "moved": moved - set, "left": set}})
	log.Info("account records moved to the present keys of their names", "upstream", name, "moved", moved-set, "shared", set)
	k.toldAside(name, set)
}

// aside notes in rec which of the records of shared the plan takes away
// from everybody, and counts them.
func (rec *keyRecord) aside(p *movePlan, shared map[string][]string) int {
	set := map[string]bool{}
	for _, m := range p.moves {
		if a := p.account(m); shared[a] != nil && !set[a] {
			set[a] = true
			rec.Left = mergeLeft(rec.Left, []string{asideKey(a)})
			rec.Shared = append(rec.Shared, sharedRecords{At: rec.At, Accounts: shared[a]})
		}
	}
	return len(set)
}

func (k *keyMover) toldAside(name string, records int) {
	if records > 0 {
		k.v.logger().Error("records that several accounts had in common belong to nobody now: set their passwords and connect their 2FA again", "upstream", name, "records", records)
	}
}

// commonPairs takes out of pairs the former keys that a person of another
// directory has or had too, and names both by that key: nobody can tell
// whose the records are.
func commonPairs(accts []dirstate.Account, pairs map[string]string, others *otherKeys) map[string][]string {
	common := map[string][]string{}
	for i := range accts {
		a := &accts[i]
		if pairs[a.PrevKey] == "" {
			continue
		}
		if name, ok := others.of(a.PrevKey, a); ok {
			delete(pairs, a.PrevKey)
			common[a.PrevKey] = slices.Sorted(slices.Values([]string{a.Name(), name}))
		}
	}
	return common
}

// known adds to the accounts of the copies those of the copies kept in the
// store before and those a block or a record of lost access of the upstream
// names: an account that left the directory meanwhile keeps its records too.
func (k *keyMover) known(name string, accts []dirstate.Account) []dirstate.Account {
	seen := map[string]bool{}
	for i := range accts {
		seen[accts[i].EntryKey()] = true
	}
	out := slices.Clip(accts)
	add := func(upstream string, a dirstate.Account) {
		if a.DN != "" && a.GUID == "" && upstream == name && !seen[a.EntryKey()] {
			seen[a.EntryKey()] = true
			out = append(out, a)
		}
	}
	k.v.lostMu.Lock()
	for _, s := range k.v.seen {
		add(s.upstream, s.acct)
	}
	k.v.lostMu.Unlock()
	if list, err := k.v.blocks.List(); err == nil {
		for i := range list {
			add(list[i].Upstream, dirstate.Account{DN: list[i].DN, SAM: list[i].Account})
		}
	}
	if list, err := dirstate.ListLost(k.v.st); err == nil {
		for i := range list {
			add(list[i].Upstream, list[i].Account)
		}
	}
	return out
}

// respelledPairs maps the former key of every account whose DN had another
// one to the key of now. A former key that is the one of a second account,
// of this upstream or another, names neither: shared tells the accounts by
// that key.
func respelledPairs(accts []dirstate.Account, others *otherKeys) (pairs map[string]string, shared map[string][]string) {
	names := map[string][]string{}
	strangers := map[string]string{}
	pairs = map[string]string{}
	for i := range accts {
		a := &accts[i]
		former := dirstate.FormerDNKey(a.DN)
		if former == "" || a.Key() == "" {
			continue
		}
		pairs[former] = a.Key()
		names[former] = append(names[former], a.Name())
		if other, ok := others.of(former, a); ok {
			strangers[former] = other
		}
	}
	for i := range accts {
		// The key of now of another account: it had the same one before.
		if key := dirstate.AccountKey("", accts[i].DN); names[key] != nil && dirstate.FormerDNKey(accts[i].DN) == "" {
			names[key] = append(names[key], accts[i].Name())
		}
	}
	shared = map[string][]string{}
	for key, n := range names {
		if other := strangers[key]; other != "" {
			n = append(n, other)
		}
		if len(n) > 1 {
			delete(pairs, key)
			shared[key] = slices.Sorted(slices.Values(n))
		}
	}
	return pairs, shared
}

// planText lists the moves of the records under the former keys of pairs
// and, away from everybody, of those under the keys of shared.
func (k *keyMover) planText(pairs map[string]string, shared map[string][]string) (movePlan, error) {
	p := movePlan{accounts: map[[2]string]string{}, signIns: map[string]string{}}
	if len(pairs) == 0 && len(shared) == 0 {
		return p, nil
	}
	for i := range accountBuckets {
		bucket := &accountBuckets[i]
		recs, err := bucket.records(k.v.st)
		if err != nil {
			return movePlan{}, err
		}
		for _, r := range recs {
			to := pairs[r.account]
			if shared[r.account] != nil && !bucket.refuses() {
				to = asideKey(r.account)
			}
			if to == "" || to == r.account {
				continue
			}
			m := bucket.move(r, to)
			p.moves = append(p.moves, m)
			if bucket.name == store.BucketSigninHistory {
				p.signIns[r.account] = to
			}
			if bucket.counted(r) {
				p.accounts[[2]string{m.Bucket, m.From}] = r.account
			}
		}
	}
	return p, nil
}

// respelled reports whether a former version gave the DN of an account of
// the upstream another key.
func (k *keyMover) respelled(upstream string) bool {
	k.mu.Lock()
	src := k.src
	k.mu.Unlock()
	return src != nil && src.respelled != nil && src.respelled(upstream)
}

// sharedNow are the shared records of an upstream already told.
func (k *keyMover) sharedNow(upstream string) []sharedRecords {
	k.mu.Lock()
	defer k.mu.Unlock()
	if ku := k.ups[upstream]; ku != nil {
		return slices.Clone(ku.shared)
	}
	return nil
}

// withBlocked adds to the accounts of the copies the entries of the blocked
// accounts of the upstream that are in no copy, read from the directory
// itself: their blocks move with the other records. ready is false when the
// directory does not answer; the move is tried again then.
func (k *keyMover) withBlocked(name string, scheme dirstate.KeyScheme, accts []dirstate.Account, src *keySource) ([]dirstate.Account, bool) {
	if src.at == nil {
		return accts, true
	}
	list, err := k.v.blocks.List()
	if err != nil {
		return accts, true // the plan of the move tells it
	}
	known := map[string]bool{}
	for i := range accts {
		known[accts[i].PrevKey], known[accts[i].Key()], known[accts[i].EntryKey()] = true, true, true
	}
	var dns []string
	for i := range list {
		b := &list[i]
		if b.Upstream == name && b.DN != "" && len(b.Key) == keyLen && !known[b.Key] && !known[dirstate.AccountKey("", b.DN)] {
			dns = append(dns, b.DN)
		}
	}
	if len(dns) == 0 {
		return accts, true
	}
	ctx, cancel := context.WithTimeout(k.v.ctx, accountLookupTimeout)
	defer cancel()
	more, err := src.at(ctx, name, scheme, dns)
	if err != nil {
		if k.v.ctx.Err() == nil {
			k.v.logger().Warn("account records not moved to new keys yet: the entries of the blocked accounts not read", "upstream", name, "err", err)
			k.again()
		}
		return nil, false
	}
	return slices.Concat(accts, more), true
}

// again checks in a while whether a move can run.
func (k *keyMover) again() {
	go func() {
		t := time.NewTimer(keyRetry)
		defer t.Stop()
		select {
		case <-k.v.ctx.Done():
		case <-t.C:
			k.check()
		}
	}()
}

// accountsAt is keySource.at: the entries of a generation's directory.
func (d *daemon) accountsAt(ctx context.Context, name string, scheme dirstate.KeyScheme, dns []string) ([]dirstate.Account, error) {
	up := d.upstreams[name]
	if up == nil {
		return nil, fmt.Errorf("directory %s: %w", name, api.ErrNotFound)
	}
	var out []dirstate.Account
	for _, dn := range dns {
		r, err := up.Search(ctx, upstream.SearchRequest{Base: dn, Scope: upstream.ScopeBase, Filter: ldapfilter.True(),
			Attrs: append([]string{"uid", "mail"}, scheme.Attrs()...), SizeLimit: 1})
		if err != nil {
			if noEntry(err) {
				continue
			}
			return nil, err
		}
		for _, e := range r.Entries {
			a := dirstate.Account{DN: e.DN, SAM: e.First("uid"), UPN: e.First("mail")}
			scheme.Apply(&a, e.Get)
			out = append(out, a)
		}
	}
	return out, nil
}

// noEntry reports whether the directory answered that it has no entry with
// a DN for the service account: none at all, one it may not read, or one of
// another server.
func noEntry(err error) bool {
	var le *ldap.Error
	return errors.As(err, &le) && slices.Contains([]uint16{ldap.LDAPResultNoSuchObject, ldap.LDAPResultInvalidDNSyntax,
		ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultReferral}, le.ResultCode)
}

// read is keySource.read.
func (g *genKeys) read(up string) bool {
	return !slices.ContainsFunc(g.reps, func(sp *servedProfile) bool { return sp.cfg.Upstream == up && !sp.cache.disk.wasRead() })
}

// planAside adds to p the moves that take the records under the keys of
// common away from everybody.
func (k *keyMover) planAside(p *movePlan, common map[string][]string) error {
	q, err := k.planText(nil, common)
	p.moves = append(p.moves, q.moves...)
	maps.Copy(p.accounts, q.accounts)
	maps.Copy(p.signIns, q.signIns)
	return err
}

// respelled is keySource.respelled.
func (g *genKeys) respelled(up string) bool {
	for _, sp := range g.reps {
		if sp.cfg.Upstream != up {
			continue
		}
		if snap := sp.cache.replica.Snapshot(); snap != nil && vdir.ReplicaRespelled(snap.Data) {
			return true
		}
	}
	if g.adminUp != up {
		return false
	}
	admins, err := g.v.fullSelection()
	return err == nil && respelledAdmins(admins)
}

// respelledAccount reports whether a former version gave the DN of the
// account another record key.
func respelledAccount(a *dirstate.Account) bool {
	return a.GUID == "" && dirstate.FormerDNKey(a.DN) != ""
}

// ownedKey is an account of a directory by a record key.
type ownedKey struct {
	upstream string
	acct     dirstate.Account
}

// otherKeys are the accounts of the generic directories other than one, by
// the record keys they have and had.
type otherKeys struct {
	up    string
	st    *sharedState
	byKey map[string][]ownedKey
	// unread are the keys the accounts of a directory had in its last copy,
	// while the present one is not read.
	unread map[string][]lastOwner
}

// lastOwner is the account that had a key in the last copy of a directory;
// entry is its Account.EntryKey.
type lastOwner struct{ upstream, entry string }

// of names a person of another directory than a who has or had the key.
func (o *otherKeys) of(key string, a *dirstate.Account) (name string, ok bool) {
	for i := range o.byKey[key] {
		if b := &o.byKey[key][i]; o.st.stranger(o.up, a, b.upstream, &b.acct) {
			return b.acct.Name(), true
		}
	}
	return "", false
}

// waits names a directory whose copy has to be read before the records of
// accts move: its last copy had an account with one of their former keys,
// and only the present one tells whether that is another person.
func (o *otherKeys) waits(accts []dirstate.Account) (upstream string, ok bool) {
	if len(o.unread) == 0 {
		return "", false
	}
	for i := range accts {
		a := &accts[i]
		for _, key := range []string{a.PrevKey, dirstate.FormerDNKey(a.DN)} {
			for _, b := range o.unread[key] {
				if !o.st.same[[2]string{o.up, b.upstream}] || a.EntryKey() != b.entry {
					return b.upstream, true
				}
			}
		}
	}
	return "", false
}

// others is keySource.others.
func (g *genKeys) others(up string) *otherKeys {
	out := &otherKeys{up: up, st: g.st, byKey: map[string][]ownedKey{}, unread: map[string][]lastOwner{}}
	add := func(owner string, a *dirstate.Account) {
		if owner == up || a.GUID != "" {
			return
		}
		for _, key := range []string{a.OwnKey(), a.PrevKey, dirstate.FormerDNKey(a.DN)} {
			if key != "" {
				out.byKey[key] = append(out.byKey[key], ownedKey{upstream: owner, acct: *a})
			}
		}
	}
	for _, sp := range g.reps {
		snap := sp.cache.replica.Snapshot()
		if snap == nil {
			if sp.cfg.Upstream != up {
				g.v.keys.lastKeys(sp.cfg.Upstream, out.unread)
			}
			continue
		}
		accts := vdir.ReplicaAccounts(snap.Data)
		for i := range accts {
			add(sp.cfg.Upstream, &accts[i])
		}
	}
	if admins, err := g.v.fullSelection(); err == nil {
		for i := range admins {
			add(g.adminUp, &admins[i].Account)
		}
	}
	return out
}

// lastKeys adds to keys the accounts of the last copy of an upstream whose
// records move, by the keys they had there.
func (k *keyMover) lastKeys(upstream string, keys map[string][]lastOwner) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for entry, key := range k.last[upstream] {
		keys[key] = append(keys[key], lastOwner{upstream: upstream, entry: entry})
	}
}

// recordAlerts tells which accounts had records in common that belong to
// nobody now.
func (d *daemon) recordAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || v.keys == nil {
		return nil
	}
	return append(v.keys.alerts(), v.shared.alerts()...)
}

func (k *keyMover) alerts() []api.Alert {
	locked := k.v.inactive.LockedKeys()
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.v.now()
	var out []api.Alert
	for _, name := range sortedKeys(k.ups) {
		ku := k.ups[name]
		for _, s := range ku.shared {
			if now.Before(s.At.Add(keyAlertTerm)) {
				out = append(out, api.Alert{Since: s.At, Object: strings.Join(s.Accounts, ", "), Reason: api.RecordsShared, Accounts: len(s.Accounts)})
			}
		}
		if n := lockedOf(ku.left, locked); n > 0 && now.Before(ku.at.Add(keyAlertTerm)) {
			out = append(out, api.Alert{Since: ku.at, Object: name, Reason: api.RecordsLocksLeft, Accounts: n})
		}
		if a, ok := blocksGone(ku.gone); ok {
			out = append(out, a)
		}
	}
	return out
}

// lockedOf counts the keys of left with a lock for inactivity.
func lockedOf(left []string, locked map[string]bool) int {
	n := 0
	for _, key := range left {
		if locked[key] {
			n++
		}
	}
	return n
}

// goneNames is how many accounts the alert about blocks without an entry
// names.
const goneNames = 20

// blocksGone is the alert about the blocks without an entry in the
// directory.
func blocksGone(gone map[string]goneBlock) (api.Alert, bool) {
	if len(gone) == 0 {
		return api.Alert{}, false
	}
	a := api.Alert{Reason: api.RecordsBlockGone, Accounts: len(gone)}
	names := make([]string, 0, len(gone))
	for _, g := range gone {
		names = append(names, g.account)
		if a.Since.IsZero() || g.at.Before(a.Since) {
			a.Since = g.at
		}
	}
	slices.Sort(names)
	if len(names) > goneNames {
		names = append(names[:goneNames], "…")
	}
	a.Object = strings.Join(names, ", ")
	return a, true
}
