package main

// This file: the key scheme of the records of the accounts of kind =
// "generic" upstreams, with [store] in the modes vault and proxy (SPEC §3
// id_attribute, §16.1). When
// id_attribute is set, changed or removed, every record of an account
// (accountBuckets) moves to the keys of the new scheme after the first
// complete sync of every copy of the upstream, in one transaction with the
// scheme itself. Until then the accounts of that upstream cannot use their
// records: local binds, the user page and the sign-in of its
// administrators answer unavailable. An ALDAP block and a lock for
// inactivity hold all the time: they are looked for under both keys.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/inactivity"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// errKeysMoving answers what needs the records of an account whose
// records are moving to new keys.
var errKeysMoving = fmt.Errorf("%w: account records are moving to new keys; try again shortly", api.ErrUnavailable)

// keySettingPrefix names the record of the scheme of an upstream in the
// settings bucket.
const keySettingPrefix = "keys/"

// keyRecord is the stored scheme of an upstream.
type keyRecord struct {
	// Attr is the attribute the records are keyed by; "" = the DN.
	Attr string    `json:"attr"`
	At   time.Time `json:"at"`
	// Left are the keys of records that no account matched when they last
	// moved: they stayed under their former keys. Former are the
	// attributes of the schemes those keys are of (KeyScheme.Former).
	Left   []string `json:"left,omitempty"`
	Former string   `json:"former,omitempty"`
	// Text is the form of the DN in the keys made of one: keyText, or 0 for
	// the one before 0.109.0 (dirstate.FormerDNKey).
	Text int `json:"text,omitempty"`
	// Shared are the accounts whose records nobody has any more: several
	// had one key in the former form, so nobody could tell whose they are.
	Shared []sharedRecords `json:"shared,omitempty"`
}

// sharedRecords are records that several accounts had in common.
type sharedRecords struct {
	At       time.Time `json:"at"`
	Accounts []string  `json:"accounts"`
}

// keyAttrPrefix names the record that says in its key, which is readable
// while the store is locked, by what the records of an upstream are keyed:
// keyattr/<upstream>/<attribute>[,<attributes of the schemes before>]. The
// name of an attribute is no secret. Without it a locked store would not
// tell under which key a block or a lock for inactivity is kept.
const keyAttrPrefix = "keyattr/"

// keyAttr is the key of that record.
func keyAttr(upstream string, rec keyRecord) string {
	return keyAttrPrefix + upstream + "/" + strings.TrimSuffix(rec.Attr+","+rec.Former, ",")
}

// parseKeyAttr reads a key of keyAttr.
func parseKeyAttr(key string) (upstream string, rec keyRecord, ok bool) {
	rest, ok := strings.CutPrefix(key, keyAttrPrefix)
	i := strings.LastIndexByte(rest, '/')
	if !ok || i < 0 {
		return "", keyRecord{}, false
	}
	rec.Attr, rec.Former, _ = strings.Cut(rest[i+1:], ",")
	return rest[:i], rec, true
}

// noteKeyAttr writes that record of an upstream in place of its former
// one.
func noteKeyAttr(tx *store.Tx, upstream string, rec keyRecord) error {
	keys, err := tx.Keys(store.BucketSettings)
	if err != nil {
		return err
	}
	want := keyAttr(upstream, rec)
	for _, k := range keys {
		if name, _, ok := parseKeyAttr(k); ok && name == upstream && k != want {
			if err := tx.Delete(store.BucketSettings, k); err != nil {
				return err
			}
		}
	}
	return tx.Put(store.BucketSettings, want, []byte("{}"))
}

// formerAttrs adds the attribute the records were keyed by to the list of
// the schemes before; the DN needs no attribute.
func formerAttrs(former, from string) string {
	if from == "" || slices.Contains(strings.Split(former, ","), from) {
		return former
	}
	return strings.TrimPrefix(former+","+from, ",")
}

// keyLen is the length of a DN or id_attribute record key (hex SHA-256).
const keyLen = 64

// accountBucket is a bucket whose records belong to accounts.
type accountBucket struct {
	name string
	// split cuts a record key at the account key: what stands before it,
	// the account key ("" for a record of no account) and what follows.
	// Nil: the whole key.
	split func(key string) (before, account, after string)
	// owner reads the account key out of the value: the record keeps its
	// own key. Nil: the record key names the account.
	owner func(value []byte) (string, error)
	// edit changes the value of the record key on the way to the account
	// key to; nil, or a nil result: the value names no account key.
	edit func(key, to string) func([]byte) ([]byte, error)
	// quiet reports a record that the numbers of a move (moved, left) do
	// not count: it gives and refuses nothing and ends by its own term.
	// Nil: counted.
	quiet func(before string) bool
}

// counted reports whether the numbers of a move count the record.
func (b *accountBucket) counted(r accountRecord) bool { return b.quiet == nil || !b.quiet(r.before) }

// accountBuckets are the buckets with the records of accounts, each moved
// by keyMover. A new bucket belongs here or, with the reason, on the list
// of TestAccountBuckets_Complete.
var accountBuckets = []accountBucket{
	{name: store.BucketPasswords},
	// A console 2FA and its link not yet moved to one 2FA per account
	// carry adminKeyPrefix.
	{name: store.BucketTOTP, split: splitAdminKey},
	{name: store.BucketLinks, split: splitAdminKey, edit: editLink},
	{name: store.BucketConsoleLinks, edit: editLink},
	{name: store.BucketTOTPLinks, edit: editLink},
	{name: store.BucketConsolePasswords},
	{name: store.BucketAppPasswords},
	{name: store.BucketBlocks},
	{name: store.BucketInactivity, split: splitInactivity, quiet: func(before string) bool { return !inactivity.IsLock(before) }},
	{name: store.BucketBrowsers},
	{name: store.BucketSystems},
	{name: store.BucketNoticeAcks},
	{name: store.BucketActivity},
	{name: store.BucketAccessLost},
	{name: store.BucketLogins, quiet: always},
	{name: store.BucketPlannedDeletion, quiet: always},
	{name: store.BucketPrivacyLog, split: splitLogKey, quiet: always},
	{name: store.BucketDataRequests, owner: privacy.RecordAccount, edit: editPrivacy, quiet: always},
	{name: store.BucketDataCopies, owner: privacy.RecordAccount, edit: editPrivacy, quiet: always},
	{name: store.BucketConsoleConfig, split: splitDraftKey, edit: cfgstore.MovedDraft, quiet: always},
	{name: store.BucketSigninHistory, owner: signin.RecordAccount, edit: editSignin, quiet: always},
}

func always(string) bool { return true }

func splitAdminKey(key string) (before, account, after string) {
	if rest, ok := strings.CutPrefix(key, adminKeyPrefix); ok {
		return adminKeyPrefix, rest, ""
	}
	return "", key, ""
}

func splitInactivity(key string) (before, account, after string) {
	before, account = inactivity.SplitKey(key)
	return before, account, ""
}

func splitLogKey(key string) (before, account, after string) {
	account, after = privacy.SplitLogKey(key)
	return "", account, after
}

// movedLogs are the accounts whose entries of the log of actions with
// personal data moved, from the former key to the new one.
func movedLogs(done []store.Move) map[string]string {
	out := map[string]string{}
	for i := range done {
		if m := &done[i]; m.Bucket == store.BucketPrivacyLog {
			from, _ := privacy.SplitLogKey(m.From)
			to, _ := privacy.SplitLogKey(m.To)
			out[from] = to
		}
	}
	return out
}

func splitDraftKey(key string) (before, account, after string) {
	before, account = cfgstore.SplitKey(key)
	return before, account, ""
}

func editLink(key, _ string) func([]byte) ([]byte, error) { return vault.MovedLink(key) }

func editPrivacy(_, to string) func([]byte) ([]byte, error) { return privacy.MovedRecord(to) }

func editSignin(_, to string) func([]byte) ([]byte, error) { return signin.MovedRecord(to) }

// accountRecord is a record with the account it belongs to.
type accountRecord struct {
	key, before, account, after string
}

// records lists the records of the bucket with their accounts.
func (b *accountBucket) records(st *store.Store) ([]accountRecord, error) {
	if b.owner != nil {
		var out []accountRecord
		err := st.ForEach(b.name, func(key string, value []byte) error {
			account, err := b.owner(value)
			out = append(out, accountRecord{key: key, account: account})
			return err
		})
		return out, err
	}
	keys, err := st.Keys(b.name)
	if err != nil {
		return nil, err
	}
	out := make([]accountRecord, 0, len(keys))
	for _, key := range keys {
		r := accountRecord{key: key, account: key}
		if b.split != nil {
			r.before, r.account, r.after = b.split(key)
		}
		out = append(out, r)
	}
	return out, nil
}

// move is the move of the record r to the account key to.
func (b *accountBucket) move(r accountRecord, to string) store.Move {
	m := store.Move{Bucket: b.name, From: r.key, To: r.before + to + r.after}
	if b.owner != nil {
		m.To = r.key
	}
	if b.edit != nil {
		m.Edit = b.edit(r.key, to)
	}
	return m
}

// keySource is what the running generation knows about the accounts of an
// upstream: the accounts of every copy and of the administrator
// selection, and whether each was read with scheme.
type keySource struct {
	accounts func(upstream string, scheme dirstate.KeyScheme) (accts []dirstate.Account, ready bool)
	// everyone lists the keys a record of another account may have: the
	// keys of every account of every copy and of the selection, and the
	// former keys of the accounts of the other upstreams. A record under
	// one of them is not left behind by a move of upstream.
	everyone func(upstream string) map[string]bool
	// resync asks for new syncs of the copies of an upstream.
	resync func(upstream string)
	// others lists the accounts of the other generic upstreams by their keys,
	// of now and before.
	others func(upstream string) *otherKeys
	// respelled tells whether a former version gave the DN of an account of
	// the upstream another key; read, whether the copies of the upstream kept
	// in the store were read.
	respelled, read func(upstream string) bool
	// at reads the accounts at the DNs from the directory itself; a DN
	// without an entry has none.
	at func(ctx context.Context, upstream string, scheme dirstate.KeyScheme, dns []string) ([]dirstate.Account, error)
	// find looks for single accounts in what accounts lists, without going
	// through all of them, by their present key and by their entry; ready is
	// false until each was read from the directory with the attribute of
	// scheme.
	find func(upstream string, scheme dirstate.KeyScheme) (find keyFinder, ready bool)
}

// keyUpstream is the state of one generic upstream.
type keyUpstream struct {
	attr  string // configured id_attribute
	from  string // stored scheme
	known bool   // from was read from the store
	left  []string
	// former is keyRecord.Former. guessed: from and former were read from
	// a record key of the locked store (keyAttr).
	former  string
	guessed bool
	// held is set when the typo guard kept the records where they are.
	held *keyHeld
	// text, shared and at are keyRecord.Text, keyRecord.Shared and
	// keyRecord.At.
	text   int
	shared []sharedRecords
	at     time.Time
	// gone are the blocks without an entry in the directory, asked when the
	// directory was last asked for the entry of such a block, by key.
	gone  map[string]goneBlock
	asked map[string]time.Time
}

// keyHeld describes a move the guard did not do: too many accounts have
// no value of the attribute or several.
type keyHeld struct {
	NoID, Total int
}

// take reads the stored record of the upstream.
func (ku *keyUpstream) take(rec keyRecord) {
	ku.from, ku.left, ku.former, ku.text, ku.shared, ku.at = rec.Attr, rec.Left, rec.Former, rec.Text, rec.Shared, rec.At
}

// keyMover keeps the schemes of the generic upstreams and moves records.
// A nil keyMover (a store opened outside the daemon) keys by DN.
type keyMover struct {
	v *vaultState

	mu  sync.Mutex
	ups map[string]*keyUpstream
	src *keySource
	// last are the keys the accounts of an upstream had in the copies kept
	// in the store before their records began to move, by EntryKey.
	last map[string]map[string]string
	// moveMu runs one check at a time.
	moveMu sync.Mutex

	notes   entryNotes
	waiting atomic.Bool // later has a check to come
}

func newKeyMover(v *vaultState) *keyMover {
	return &keyMover{v: v, ups: map[string]*keyUpstream{}, last: map[string]map[string]string{}}
}

// configure takes the generic upstreams of a started configuration; the
// stored scheme of an upstream still configured is kept. The own directory
// of server.mode = standalone keys its accounts by entryUUID (ownKeys).
func (k *keyMover) configure(cfg *config.Config, src *keySource) {
	if k == nil {
		return
	}
	k.recall(cfg)
	k.mu.Lock()
	ups := map[string]*keyUpstream{}
	if cfg.Server.Mode != "standalone" {
		for name, u := range cfg.Upstreams {
			if u == nil || u.Kind != "generic" {
				continue
			}
			ku := &keyUpstream{attr: u.IDAttribute, gone: map[string]goneBlock{}, asked: map[string]time.Time{}}
			if old := k.ups[name]; old != nil {
				*ku = *old
				ku.attr, ku.held = u.IDAttribute, nil
			}
			ups[name] = ku
		}
	}
	k.ups, k.src = ups, src
	k.mu.Unlock()
	k.load()
}

// recall takes the last keys of the accounts whose records cfg moves from
// the copies of the running generation, before anybody is looked for by the
// new scheme.
func (k *keyMover) recall(cfg *config.Config) {
	k.v.repMu.Lock()
	disks := slices.Clone(k.v.replicas)
	k.v.repMu.Unlock()
	for _, p := range disks {
		if u := cfg.Upstreams[p.upstream]; u != nil && u.Kind == "generic" && u.IDAttribute != k.scheme(p.upstream).Attr {
			p.recall()
		}
	}
}

// load reads the stored schemes once the store is unlocked, asks for new
// syncs of the upstreams whose records must move, and moves those ready.
func (k *keyMover) load() {
	if k == nil {
		return
	}
	k.guess()
	k.readNotes()
	if k.v.st.Locked() {
		return
	}
	k.v.shared.load()
	var resync []string
	noted := map[string]keyRecord{}
	k.mu.Lock()
	for name, ku := range k.ups {
		if ku.known {
			if ku.waits() {
				resync = append(resync, name)
			}
			continue
		}
		rec, err := k.record(name)
		if err != nil {
			k.v.logger().Error("key scheme of the records not read: the accounts of the directory wait", "upstream", name, "err", err)
			continue
		}
		ku.take(rec)
		ku.known = true
		if !rec.At.IsZero() || rec.Attr != "" {
			noted[name] = rec
		}
		if ku.waits() {
			resync = append(resync, name)
		}
	}
	src := k.src
	k.mu.Unlock()
	k.note(noted)
	k.leftBlocks()
	if src != nil && src.resync != nil {
		for _, name := range resync {
			src.resync(name)
		}
	}
	k.kick()
}

// guess reads by what the locked store keys the records of the upstreams:
// from the keys of its settings alone (keyAttr). An upstream without a
// stored scheme keys them by the DN. A store of an earlier version may
// have a scheme and not this record: then nothing is known.
func (k *keyMover) guess() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !slices.ContainsFunc(slices.Collect(maps.Values(k.ups)), func(ku *keyUpstream) bool { return !ku.known }) {
		return
	}
	keys, err := k.v.st.Keys(store.BucketSettings)
	if err != nil {
		k.v.logger().Error("the scheme of the record keys not read: blocks and locks known by their keys alone hold for everybody", "err", err)
		return
	}
	noted := map[string]keyRecord{}
	for _, key := range keys {
		if name, rec, ok := parseKeyAttr(key); ok {
			noted[name] = rec
		}
	}
	for name, ku := range k.ups {
		if ku.known {
			continue
		}
		rec, ok := noted[name]
		ku.guessed = ok || !slices.Contains(keys, keySettingPrefix+name)
		ku.from, ku.former = rec.Attr, rec.Former
	}
}

// note writes keyAttr of the schemes read from the store: one of an
// earlier version has none.
func (k *keyMover) note(recs map[string]keyRecord) {
	for _, name := range sortedKeys(recs) {
		if _, err := k.v.st.Get(store.BucketSettings, keyAttr(name, recs[name])); err == nil {
			continue
		}
		if err := k.v.st.DataUpdate(func(tx *store.Tx) error { return noteKeyAttr(tx, name, recs[name]) }); err != nil {
			k.v.logger().Warn("the scheme of the record keys not noted", "upstream", name, "err", err)
		}
	}
}

// leftBlocks tells the blocks and the lock for inactivity which records
// stayed under former keys: they hold there.
func (k *keyMover) leftBlocks() {
	k.mu.Lock()
	var left []string
	for _, ku := range k.ups {
		left = append(left, ku.left...)
	}
	k.mu.Unlock()
	k.v.blocks.SetLeft(left)
	k.v.inactive.SetLeft(left)
}

// record reads the stored scheme of an upstream; none is the DN.
func (k *keyMover) record(name string) (keyRecord, error) {
	raw, err := k.v.st.Get(store.BucketSettings, keySettingPrefix+name)
	if errors.Is(err, store.ErrNotFound) {
		return keyRecord{}, nil
	}
	if err != nil {
		return keyRecord{}, err
	}
	var rec keyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return keyRecord{}, store.ErrCorrupted
	}
	return rec, nil
}

// scheme is the key scheme of an upstream now. Until the stored scheme is
// read it is taken as moving: the accounts wait, and a block or a lock is
// looked for under both keys. When the locked store does not even tell the
// name of its scheme, one known by its key alone holds for everybody (fail
// closed).
func (k *keyMover) scheme(upstream string) dirstate.KeyScheme {
	if k == nil {
		return dirstate.KeyScheme{}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	ku := k.ups[upstream]
	if ku == nil {
		return dirstate.KeyScheme{}
	}
	s := dirstate.KeyScheme{Attr: ku.attr, Moving: !ku.known || ku.attr != ku.from, Unknown: !ku.known && !ku.guessed, Former: ku.former,
		OldText: !ku.known || ku.text < keyText, Entries: true}
	if s.Moving {
		s.From = ku.from
	}
	return s
}

// moving reports whether the accounts of an upstream wait for their
// records: until the records moved to the keys of the scheme, and, when a
// former version gave the DN of one of them another key, until those moved.
func (k *keyMover) moving(upstream string) bool {
	s := k.scheme(upstream)
	return s.Moving || s.Respelling() && k.respelled(upstream)
}

// kick checks in the background whether a move can run.
func (k *keyMover) kick() {
	if k == nil {
		return
	}
	go k.check()
}

// check moves the records of every upstream whose copies are ready.
func (k *keyMover) check() {
	k.moveMu.Lock()
	defer k.moveMu.Unlock()
	names, texts, src := k.due()
	if src == nil || k.v.st.Locked() {
		return
	}
	for _, name := range names {
		scheme := k.scheme(name)
		accts, ready := src.accounts(name, scheme)
		if !ready || !src.read(name) {
			continue
		}
		if accts, ready = k.withBlocked(name, scheme, accts, src); !ready {
			continue
		}
		if others := src.others(name); !k.waitsFor(name, accts, others) {
			k.move(name, scheme, accts, src.everyone(name), others)
		}
	}
	for _, name := range texts {
		if accts, ready := src.accounts(name, k.scheme(name)); ready && src.read(name) {
			if others := src.others(name); !k.waitsFor(name, accts, others) {
				k.respell(name, accts, others)
			}
		}
	}
	k.apart(src)
	k.settled(src)
}

// waitsFor reports whether the records of an upstream wait for the copy of
// another one (otherKeys.waits); its sync checks again.
func (k *keyMover) waitsFor(name string, accts []dirstate.Account, others *otherKeys) bool {
	up, ok := others.waits(accts)
	if ok {
		k.v.logger().Warn("account records not moved yet: another directory had an account with the same record key, and its copy is not read", "upstream", name, "other", up)
	}
	return ok
}

// due lists the upstreams whose records have to move to the keys of another
// scheme and those whose records have to move to the present form of the DN.
func (k *keyMover) due() (names, texts []string, src *keySource) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, name := range sortedKeys(k.ups) {
		switch ku := k.ups[name]; {
		case ku.known && ku.attr != ku.from:
			names = append(names, name)
		case ku.known && ku.text < keyText:
			texts = append(texts, name)
		}
	}
	return names, texts, k.src
}

// settled keeps the records of the upstreams that do not move: what stayed
// under a former key, and the blocks and locks of renamed entries.
func (k *keyMover) settled(src *keySource) {
	k.mu.Lock()
	var left, names []string
	gone := 0
	for _, name := range sortedKeys(k.ups) {
		if ku := k.ups[name]; ku.known && !ku.waits() {
			names = append(names, name)
			gone += len(ku.gone)
			if len(ku.left) > 0 {
				left = append(left, name)
			}
		}
	}
	k.mu.Unlock()
	for _, name := range left {
		if accts, ready := src.accounts(name, k.scheme(name)); ready {
			k.adopt(name, accts)
		}
	}
	h, ok := k.held()
	if !ok || len(names) == 0 || len(h.blocks)+len(h.locks)+len(k.notes.all())+gone == 0 {
		return
	}
	for _, name := range names {
		k.follow(name, k.scheme(name), h, src)
	}
	if h, ok = k.held(); ok {
		k.dropNotes(h)
	}
}

// adopt gives the locks for inactivity that stayed under former keys the
// new ones of their accounts, now that a copy has them: until then nobody
// could lift such a lock. The other records left behind stay unused: with
// the DN as the former key, the account may be another person's.
func (k *keyMover) adopt(name string, accts []dirstate.Account) {
	locked := k.v.inactive.LockedKeys()
	pairs := map[string]string{}
	for i := range accts {
		to := accts[i].Key()
		if to == "" {
			continue
		}
		for _, from := range append([]string{dirstate.AccountKey("", accts[i].DN), dirstate.FormerDNKey(accts[i].DN)}, accts[i].LeftKeys...) {
			if locked[from] && from != to {
				pairs[from] = to
			}
		}
	}
	n, err := k.v.inactive.Adopt(pairs)
	switch {
	case err != nil:
		k.v.logger().Warn("locks for inactivity left under former keys not moved", "upstream", name, "err", err)
	case n > 0:
		k.v.logger().Info("locks for inactivity left under former keys moved to the keys of their accounts", "upstream", name, "locks", n)
	}
}

// move moves the records of the accounts of one upstream to the keys of
// scheme, unless the typo guard holds it (SPEC §16.1). Records that a person
// of another directory had in common go to nobody.
func (k *keyMover) move(name string, scheme dirstate.KeyScheme, accts []dirstate.Account, everyone map[string]bool, others *otherKeys) {
	log := k.v.logger()
	noID := 0
	for i := range accts {
		if accts[i].NoID {
			noID++
		}
	}
	if g := k.v.guardCfg.Load(); g != nil && keyGuardHolds(*g, noID, len(accts)) {
		k.mu.Lock()
		if ku := k.ups[name]; ku != nil {
			ku.held = &keyHeld{NoID: noID, Total: len(accts)}
		}
		k.mu.Unlock()
		log.Warn("account records not moved to new keys: too many accounts have no value of id_attribute or several",
			"upstream", name, "attribute", scheme.Attr, "without", noID, "accounts", len(accts))
		return
	}
	pairs, shared := keyPairs(accts)
	common := commonPairs(accts, pairs, others)
	k.v.shared.notTheirs(name, accts, func(a *dirstate.Account) string { return a.PrevKey }, pairs, common)
	k.flushHistory(pairs)
	p, err := k.plan(name, pairs, k.closedPairs(name, accts, pairs, everyone), everyone)
	if err == nil {
		err = k.planAside(&p, common)
	}
	if err != nil {
		log.Error("account records not moved to new keys", "upstream", name, "err", err)
		return
	}
	rec := keyRecord{Attr: scheme.Attr, At: k.v.now().UTC(), Left: p.left, Text: keyText}
	rec.Shared = k.sharedNow(name)
	for _, key := range p.left {
		if n := shared[key]; len(n) > 0 {
			rec.Shared = append(rec.Shared, sharedRecords{At: rec.At, Accounts: slices.Sorted(slices.Values(n))})
		}
	}
	aside := rec.aside(&p, common)
	if len(rec.Left) > 0 {
		rec.Former = formerAttrs(scheme.Former, scheme.From)
	}
	moved, err := k.shift(name, &rec, formerAttrs(scheme.Former, scheme.From), p, pairs)
	if err != nil {
		log.Error("account records not moved to new keys", "upstream", name, "err", err)
		return
	}
	k.v.ev.Emit(events.Event{Event: events.StoreKeysMigrated, Level: events.LevelMedium, Upstream: name,
		Data: map[string]any{"upstream": name, "moved": moved - aside, "left": len(rec.Left)}})
	log.Info("account records moved to new keys", "upstream", name, "moved", moved-aside, "left", len(rec.Left))
	k.toldAside(name, aside)
}

// flushHistory sends the sign-ins on their way to the store there with the
// new keys of pairs.
func (k *keyMover) flushHistory(pairs map[string]string) {
	h := k.v.history
	if h == nil {
		return
	}
	h.h.Move(pairs)
	if err := h.h.Flush(); err != nil {
		k.v.logger().Warn("sign-in history: records not written before the move", "err", err)
	}
}

// shift does the moves of p and writes rec, the scheme they lead to, in one
// transaction; then what the process keeps of the records is read again. A
// record whose new key is taken stays, and rec names its key with former,
// the attributes of the schemes before. pairs are the new keys of the
// accounts by their former ones. It returns how many accounts moved.
func (k *keyMover) shift(name string, rec *keyRecord, former string, p movePlan, pairs map[string]string) (int, error) {
	log := k.v.logger()
	raw, err := json.Marshal(rec)
	if err != nil {
		return 0, err
	}
	var done, taken []store.Move
	err = k.v.alone(func() error {
		var err error
		done, taken, err = k.v.st.MoveKeysThen(p.moves, []store.Record{{Bucket: store.BucketSettings, Key: keySettingPrefix + name, Value: raw}},
			func(tx *store.Tx, done []store.Move) error {
				if err := noteKeyAttr(tx, name, *rec); err != nil {
					return err
				}
				if err := moveOwners(tx, pairs); err != nil {
					return err
				}
				if err := signin.Moved(tx, rec.At, p.signIns); err != nil {
					return err
				}
				return k.v.plog.Moved(tx, movedLogs(done))
			})
		return err
	})
	if err != nil {
		return 0, err
	}
	if len(taken) > 0 {
		rec.Left, rec.Former = mergeLeft(rec.Left, p.taken(taken)), former
		if err := k.noteLeft(name, *rec); err != nil {
			log.Warn("records left under their former keys not noted", "upstream", name, "err", err)
		}
	}
	moved := map[string]bool{}
	for _, m := range done {
		if a := p.account(m); a != "" {
			moved[a] = true
		}
	}
	// The blocks and the locks are read under their new keys before the
	// move ends: an account is refused by either key until then.
	if err := k.v.blocks.Load(); err != nil {
		log.Error("Insigno blocks unreadable after the move: their accounts stay blocked", "err", err)
	}
	k.v.loadInactive()
	k.v.loadLogins()
	k.v.seenMoved(pairs)
	k.v.shared.reload()
	k.mu.Lock()
	if ku := k.ups[name]; ku != nil {
		ku.take(*rec)
		ku.held = nil
	}
	delete(k.last, name)
	k.mu.Unlock()
	k.leftBlocks()
	return len(moved), nil
}

// noteLeft writes the record of a scheme again, with what a taken key
// stopped.
func (k *keyMover) noteLeft(name string, rec keyRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return k.v.st.DataUpdate(func(tx *store.Tx) error {
		if err := tx.Put(store.BucketSettings, keySettingPrefix+name, raw); err != nil {
			return err
		}
		return noteKeyAttr(tx, name, rec)
	})
}

// alone runs fn while no pass over the records of the accounts reads them
// to write them back: those of the lock for inactivity and of the personal
// data section.
func (v *vaultState) alone(fn func() error) error {
	return v.inactive.Alone(func() error { return v.priv.Alone(fn) })
}

// seenMoved gives the accounts the last pass over the copies saw their new
// keys: an account with a new key has not left the copies (SPEC §32.3).
func (v *vaultState) seenMoved(pairs map[string]string) {
	v.lostMu.Lock()
	defer v.lostMu.Unlock()
	for from, to := range pairs {
		if s, ok := v.seen[from]; ok && from != to {
			delete(v.seen, from)
			v.seen[to] = s
		}
	}
}

// keyGuardHolds is the typo guard of a move: more than guard_percent of
// at least guard_min_users accounts without a key.
func keyGuardHolds(g dirstate.Guard, noID, total int) bool {
	if total == 0 || total < g.MinUsers {
		return false
	}
	return int64(noID)*100 > int64(g.Percent)*int64(total)
}

// keyPairs maps the former key of every account to its new one. A former
// key two accounts share names neither: its records stay, and shared tells
// the accounts by that key.
func keyPairs(accts []dirstate.Account) (pairs map[string]string, shared map[string][]string) {
	pairs = map[string]string{}
	names := map[string][]string{}
	for i := range accts {
		a := &accts[i]
		to := a.Key()
		if a.PrevKey == "" || to == "" {
			continue
		}
		if cur, ok := pairs[a.PrevKey]; !ok || cur != to {
			names[a.PrevKey] = append(names[a.PrevKey], a.Name())
		}
		pairs[a.PrevKey] = to
	}
	shared = map[string][]string{}
	for k, n := range names {
		if len(n) > 1 {
			delete(pairs, k)
			shared[k] = n
		}
	}
	return pairs, shared
}

// closedPairs maps the former keys of the blocks and the locks for
// inactivity to the new ones where pairs cannot tell them: what is noted
// for an entry goes with it, whoever has its former DN now; of an account
// whose entry does not tell the former key any more, the last copy and the
// DN of the block do. Nothing else moves by it: the DN may have been given
// to another account, which must not get a password.
func (k *keyMover) closedPairs(name string, accts []dirstate.Account, pairs map[string]string, everyone map[string]bool) map[string]string {
	blocks := map[string][]string{} // key of the DN → keys of blocks
	if list, err := k.v.blocks.List(); err == nil {
		for i := range list {
			if b := &list[i]; b.DN != "" && (b.Upstream == "" || b.Upstream == name) {
				dn := dirstate.AccountKey("", b.DN)
				blocks[dn] = append(blocks[dn], b.Key)
			}
		}
	}
	closed := map[string]string{}
	for i := range accts {
		a := &accts[i]
		if !a.FormerUnknown || a.Key() == "" {
			continue
		}
		k.settle(name, a)
		for _, from := range append(blocks[a.EntryKey()], a.LastKey) {
			if _, ok := pairs[from]; from != "" && !ok && !everyone[from] {
				closed[from] = a.Key()
			}
		}
	}
	for i := range accts {
		if a := &accts[i]; a.Entry != "" && a.Key() != "" {
			for _, from := range k.notes.entry(a.Entry) {
				if !everyone[from] {
					closed[from] = a.Key()
				}
			}
		}
	}
	return closed
}

// movePlan is what a move does.
type movePlan struct {
	moves []store.Move
	// accounts are the former account keys of the counted moves, by
	// record.
	accounts map[[2]string]string
	// signIns are the accounts with moved sign-ins, from the former key to
	// the new one: those records keep their own keys, so the moves do not
	// tell them.
	signIns map[string]string
	// left are the account keys whose records stay.
	left []string
}

// account is the former account key of a counted move; "" for another one.
func (p *movePlan) account(m store.Move) string { return p.accounts[[2]string{m.Bucket, m.From}] }

// taken are the former account keys of the moves a taken key stopped.
func (p *movePlan) taken(moves []store.Move) []string {
	var out []string
	for _, m := range moves {
		if a := p.account(m); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// mergeLeft unites two lists of keys.
func mergeLeft(left, more []string) []string {
	out := slices.Concat(left, more)
	slices.Sort(out)
	return slices.Compact(out)
}

// plan lists the moves of the records whose account key is a former key of
// pairs, of a block or a lock first one of closed (closedPairs), and the
// keys of the records of upstream no known account matches:
// keys of the form of a DN or an id_attribute key (the objectGUID keys of
// Active Directory are shorter) and blocks of no other upstream.
func (k *keyMover) plan(upstream string, pairs, closed map[string]string, everyone map[string]bool) (movePlan, error) {
	p := movePlan{accounts: map[[2]string]string{}, signIns: map[string]string{}}
	left := map[string]bool{}
	targets := map[string]bool{}
	for _, to := range pairs {
		targets[to] = true
	}
	other := k.otherBlocks(upstream)
	for i := range accountBuckets {
		bucket := &accountBuckets[i]
		recs, err := bucket.records(k.v.st)
		if err != nil {
			return movePlan{}, err
		}
		for _, r := range recs {
			to, ok := pairs[r.account]
			if c := closed[r.account]; c != "" && bucket.refuses() {
				to, ok = c, true
			}
			switch {
			case ok && to != r.account:
				m := bucket.move(r, to)
				p.moves = append(p.moves, m)
				if bucket.name == store.BucketSigninHistory {
					p.signIns[r.account] = to
				}
				if bucket.counted(r) {
					p.accounts[[2]string{m.Bucket, m.From}] = r.account
				}
			case ok || len(r.account) != keyLen || everyone[r.account] || targets[r.account]:
			case bucket.name == store.BucketBlocks && other[r.account], !bucket.counted(r):
			default:
				left[r.account] = true
			}
		}
	}
	// The list of a held pass of deletion names its accounts by key.
	p.moves = append(p.moves, privacy.MovedHeld(pairs))
	p.left = slices.Sorted(maps.Keys(left))
	return p, nil
}

// otherBlocks lists the keys of the blocks of the other upstreams.
func (k *keyMover) otherBlocks(upstream string) map[string]bool {
	other := map[string]bool{}
	if list, err := k.v.blocks.List(); err == nil {
		for i := range list {
			if up := list[i].Upstream; up != "" && up != upstream {
				other[list[i].Key] = true
			}
		}
	}
	return other
}

// keyStatus is the state of the record keys of a generic upstream.
type keyStatus struct {
	Upstream, Attr string
	Moving         bool
	Held           *keyHeld
	// Left counts the records left under their former keys that are
	// still there.
	Left int
}

// status lists the generic upstreams of the running configuration.
func (k *keyMover) status() []keyStatus {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	names := make([]string, 0, len(k.ups))
	for name := range k.ups {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]keyStatus, 0, len(names))
	lefts := make([][]string, 0, len(names))
	for _, name := range names {
		ku := k.ups[name]
		var held *keyHeld
		if ku.held != nil {
			h := *ku.held
			held = &h
		}
		out = append(out, keyStatus{Upstream: name, Attr: ku.attr, Moving: ku.known && ku.attr != ku.from, Held: held})
		lefts = append(lefts, ku.left)
	}
	k.mu.Unlock()
	if !k.v.st.Locked() {
		for i := range out {
			if len(lefts[i]) > 0 {
				out[i].Left = k.stillThere(lefts[i])
			}
		}
	}
	return out
}

// keyNotes are the notes of the Overview about the record keys of the
// generic directories (SPEC §16.1).
func (d *daemon) keyNotes() []webapi.KeyNote {
	v := d.state.vault
	if v == nil {
		return nil
	}
	var out []webapi.KeyNote
	for _, s := range v.keys.status() {
		switch {
		case s.Held != nil:
			out = append(out, webapi.KeyNote{Upstream: s.Upstream, State: webapi.KeyHeld, Attribute: s.Attr, Count: s.Held.NoID, Total: s.Held.Total})
		case s.Moving:
			out = append(out, webapi.KeyNote{Upstream: s.Upstream, State: webapi.KeyMoving, Attribute: s.Attr})
		case s.Attr != "":
			if n := d.noKeyAccounts(s.Upstream); n > 0 {
				out = append(out, webapi.KeyNote{Upstream: s.Upstream, State: webapi.KeyNoKey, Attribute: s.Attr, Count: n})
			}
		}
		if s.Left > 0 {
			out = append(out, webapi.KeyNote{Upstream: s.Upstream, State: webapi.KeyLeft, Count: s.Left})
		}
	}
	return out
}

// noKeyAccounts counts the accounts of the copies of an upstream without
// one value of id_attribute.
func (d *daemon) noKeyAccounts(up string) int {
	seen := map[string]bool{}
	for _, sp := range d.profiles {
		if sp.cfg.Upstream != up || sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		for _, a := range vdir.ReplicaAccounts(data) {
			if a.NoID && !a.Shared {
				seen[a.EntryKey()] = true
			}
		}
	}
	return len(seen)
}

// stillThere counts the keys of left that still have a record.
func (k *keyMover) stillThere(left []string) int {
	want := map[string]bool{}
	for _, b := range left {
		want[b] = true
	}
	found := map[string]bool{}
	for i := range accountBuckets {
		bucket := &accountBuckets[i]
		if bucket.owner != nil {
			continue // reads the values; the records keep their own keys
		}
		recs, err := bucket.records(k.v.st)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if want[r.account] && bucket.counted(r) {
				found[r.account] = true
			}
		}
	}
	return len(found)
}

// genKeys is what a generation knows about the accounts of its generic
// upstreams: the copies of its profiles kept in the store and the
// administrator selection.
type genKeys struct {
	v       *vaultState
	adminUp string // upstream of the role groups; "" without them
	st      *sharedState
	reps    []*servedProfile
}

// keySource returns the sources of the accounts of the generation.
func (d *daemon) keySource() *keySource {
	g := &genKeys{v: d.state.vault, st: sharedStateOf(d.cfg, d.profiles)}
	if len(d.cfg.Web.Admin.Groups()) > 0 {
		g.adminUp = d.cfg.Web.Admin.UpstreamName(d.cfg)
	}
	for _, sp := range d.profiles {
		if sp.cache != nil && sp.cache.disk != nil && sp.cache.replica != nil {
			g.reps = append(g.reps, sp)
		}
	}
	return &keySource{accounts: g.accounts, everyone: g.everyone, resync: g.resync, others: g.others, respelled: g.respelled, read: g.read, at: d.accountsAt, find: g.find}
}

// find is keySource.find. A copy read while the records moved to the keys of
// scheme tells those keys and the entries as well.
func (g *genKeys) find(up string, scheme dirstate.KeyScheme) (keyFinder, bool) {
	tells := func(ks dirstate.KeyScheme) bool { return ks.Attr == scheme.Attr && ks.Entries }
	var copies []any
	for _, sp := range g.reps {
		if sp.cfg.Upstream != up {
			continue
		}
		snap := sp.cache.replica.Snapshot()
		if snap == nil {
			return keyFinder{}, false
		}
		if ks, synced := vdir.ReplicaKeyScheme(snap.Data); !synced || !tells(ks) {
			return keyFinder{}, false
		}
		copies = append(copies, snap.Data)
	}
	var admins []dirstate.Admin
	if g.adminUp == up {
		list, ks, ok := g.v.selectionKeys()
		if !ok || !tells(ks) {
			return keyFinder{}, false
		}
		admins = list
	}
	in := func(copied func(data any) (dirstate.Account, bool), is func(a *dirstate.Account) bool) (dirstate.Account, bool) {
		for _, data := range copies {
			if a, ok := copied(data); ok {
				return a, true
			}
		}
		for i := range admins {
			if is(&admins[i].Account) {
				return admins[i].Account, true
			}
		}
		return dirstate.Account{}, false
	}
	return keyFinder{
		key: func(key string) (dirstate.Account, bool) {
			return in(func(data any) (dirstate.Account, bool) { return vdir.ReplicaHolder(data, key) },
				func(a *dirstate.Account) bool { return a.OwnKey() == key })
		},
		entry: func(entry string) (dirstate.Account, bool) {
			return in(func(data any) (dirstate.Account, bool) { return vdir.ReplicaAccountOfEntry(data, entry) },
				func(a *dirstate.Account) bool { return a.Entry == entry })
		},
	}, true
}

// accounts unites the accounts of the copies of up and of the selection;
// ready is false until each was read from the directory with scheme.
func (g *genKeys) accounts(up string, scheme dirstate.KeyScheme) ([]dirstate.Account, bool) {
	seen := map[string]bool{}
	var out []dirstate.Account
	add := func(a dirstate.Account) {
		if k := a.EntryKey(); !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	for _, sp := range g.reps {
		if sp.cfg.Upstream != up {
			continue
		}
		snap := sp.cache.replica.Snapshot()
		if snap == nil {
			return nil, false
		}
		if ks, synced := vdir.ReplicaKeyScheme(snap.Data); !synced || ks != scheme {
			return nil, false
		}
		for _, a := range vdir.ReplicaAccounts(snap.Data) {
			add(a)
		}
	}
	if g.adminUp == up {
		admins, ks, ok := g.v.selectionKeys()
		if !ok || ks != scheme {
			return nil, false
		}
		for i := range admins {
			add(admins[i].Account)
		}
	}
	return out, true
}

// everyone lists the keys of the accounts of every copy and of the
// selection, with the former keys of the accounts of other upstreams.
func (g *genKeys) everyone(up string) map[string]bool {
	keys := map[string]bool{}
	add := func(owner string, a *dirstate.Account) {
		if k := a.OwnKey(); k != "" {
			keys[k] = true
		}
		if owner != up && a.PrevKey != "" {
			keys[a.PrevKey] = true
		}
	}
	for _, sp := range g.reps {
		if snap := sp.cache.replica.Snapshot(); snap != nil {
			accts := vdir.ReplicaAccounts(snap.Data)
			for i := range accts {
				add(sp.cfg.Upstream, &accts[i])
			}
		}
	}
	if admins, err := g.v.fullSelection(); err == nil {
		for i := range admins {
			add(g.adminUp, &admins[i].Account)
		}
	}
	return keys
}

// resync asks for new syncs of the copies of up and of the selection.
func (g *genKeys) resync(up string) {
	for _, sp := range g.reps {
		if sp.cfg.Upstream == up {
			sp.cache.replica.Trigger()
		}
	}
	if g.adminUp == up {
		select {
		case g.v.adminKick <- struct{}{}:
		default:
		}
	}
	g.v.kickNT()
}
