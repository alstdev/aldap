package main

// This file: records that leave their key because another person has it now
// (SPEC §16.1). Nobody gets the password, the 2FA or any other record of the
// former owner; what keeps the owner out goes on doing so and does not keep
// out the person who has the key.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// asidePlan is what putAside does with the records under a key.
type asidePlan struct {
	movePlan
	// to is the key of no account they go to.
	to string
	// counted says that one of them gave something or kept somebody out,
	// held that a block or a lock is among them.
	counted, held bool
	// notes are the notes of the entry to write and to remove (keynotes.go).
	add, drop []string
}

// apart puts aside the records whose key another person has now, once the
// copies of all directories are read.
func (k *keyMover) apart(src *keySource) {
	for _, c := range k.v.shared.due() {
		if err := k.putAside(c, src); err != nil {
			k.v.logger().Error("the records of a key that another person has now are not put aside: the person is refused until they are", "upstream", c.keeper.upstream, "err", err)
			k.again()
		}
	}
}

// putAside moves the records of c.owner away from the key that c.keeper
// has now: nobody finds them, and they leave the store with the term of an
// account that is in no copy. The blocks and the locks for inactivity follow
// their person.
func (k *keyMover) putAside(c awayCase, src *keySource) error {
	if h := k.v.history; h != nil {
		if err := h.h.Flush(); err != nil {
			return err
		}
	}
	p, err := k.planApart(c)
	if err != nil {
		return err
	}
	up, now := c.keeper.upstream, k.v.now().UTC()
	rec, err := k.record(up)
	if err != nil {
		return err
	}
	if p.counted {
		rec.Left = mergeLeft(rec.Left, []string{p.to})
		rec.Shared = append(slices.DeleteFunc(rec.Shared, func(s sharedRecords) bool { return !now.Before(s.At.Add(keyAlertTerm)) }),
			sharedRecords{At: now, Accounts: c.owner.people(c.keeper.upstream, c.keeper.acct.Name())})
	}
	owner := ownerOf(&c.keeper)
	owner.Dir = c.dir
	raw, err := json.Marshal(&owner)
	if err != nil {
		return err
	}
	err = k.v.alone(func() error {
		_, _, err := k.v.st.MoveKeysThen(p.moves, []store.Record{{Bucket: store.BucketSettings, Key: ownerPrefix + c.key, Value: raw}},
			func(tx *store.Tx, done []store.Move) error {
				if err := p.write(tx, up, rec); err != nil {
					return err
				}
				if err := signin.Moved(tx, now, p.signIns); err != nil {
					return err
				}
				return k.v.plog.Moved(tx, movedLogs(done))
			})
		return err
	})
	if err != nil {
		return err
	}
	k.toldApart(c, &p, rec, src)
	return nil
}

// write notes with tx, next to the moves of the plan, what they left.
func (p *asidePlan) write(tx *store.Tx, up string, rec keyRecord) error {
	for _, name := range p.drop {
		if err := tx.Delete(store.BucketSettings, name); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	for _, name := range p.add {
		if err := tx.Put(store.BucketSettings, name, []byte("{}")); err != nil {
			return err
		}
	}
	if !p.counted {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Put(store.BucketSettings, keySettingPrefix+up, raw)
}

// tells reports whether the owner is known to be somebody else than the
// person who has the key now, not only taken for one: not when the owner is
// not known, has the same DN in another directory, or was of a directory of
// this name that the note does not tell from the present one.
func (c *awayCase) tells() bool {
	unsure := c.owner.Dir == 0 && c.owner.Upstream == c.keeper.upstream && (c.owner.Entry == "" || c.keeper.acct.Entry == "")
	return c.owner.known() && c.owner.DN != c.keeper.acct.EntryKey() && !unsure
}

// planApart plans the moves of putAside. A block or a lock stays, and holds
// for the person who has the key now, when nobody can tell whose it is
// (tells), or the block names the person or nobody.
func (k *keyMover) planApart(c awayCase) (asidePlan, error) {
	p := asidePlan{movePlan: movePlan{accounts: map[[2]string]string{}, signIns: map[string]string{}},
		to: asideKey(c.key + "\x00" + k.v.now().UTC().Format(time.RFC3339Nano))}
	mine := c.keeper.acct.EntryKey()
	tells := c.tells()
	marks := []string{c.owner.Entry, c.owner.DN}
	blocked, err := k.blockedDN(c.key) // whom the block under the key names
	if err != nil {
		return p, err
	}
	if blocked != "" {
		marks = append(marks, blocked)
	}
	stays := func(b *accountBucket) bool {
		return !tells || b.name == store.BucketBlocks && (blocked == "" || blocked == mine)
	}
	for i := range accountBuckets {
		bucket := &accountBuckets[i]
		recs, err := bucket.records(k.v.st)
		if err != nil {
			return p, err
		}
		for _, r := range recs {
			holds := bucket.refuses() && bucket.counted(r)
			if r.account != c.key || holds && stays(bucket) {
				continue
			}
			p.moves = append(p.moves, bucket.move(r, p.to))
			if bucket.name == store.BucketSigninHistory {
				p.signIns[c.key] = p.to
			}
			p.counted, p.held = p.counted || bucket.counted(r), p.held || holds
		}
	}
	p.moves = append(p.moves, privacy.MovedHeld(map[string]string{c.key: p.to}))
	if tells {
		p.moveNotes(c, marks)
	}
	return p, nil
}

// moveNotes plans the notes of the entry for the marks of the former owner.
func (p *asidePlan) moveNotes(c awayCase, marks []string) {
	slices.Sort(marks)
	for _, mark := range slices.Compact(marks) {
		if mark == "" || mark == c.keeper.acct.EntryKey() || mark == c.keeper.acct.Entry {
			continue
		}
		p.drop = append(p.drop, noteKey(c.key, mark))
		if p.held {
			p.add = append(p.add, noteKey(p.to, mark))
		}
	}
}

// blockedDN is the key of the DN of the block under a record key; "" when
// there is no block or it names no DN.
func (k *keyMover) blockedDN(key string) (string, error) {
	blocks, err := k.v.blocks.List()
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(blocks, func(b dirstate.Block) bool { return b.Key == key })
	if i < 0 || blocks[i].DN == "" {
		return "", nil
	}
	return dirstate.AccountKey("", blocks[i].DN), nil
}

// toldApart reads again what the process keeps of the records that putAside
// moved and tells it.
func (k *keyMover) toldApart(c awayCase, p *asidePlan, rec keyRecord, src *keySource) {
	log := k.v.logger()
	if err := k.v.blocks.Load(); err != nil {
		log.Error("Insigno blocks unreadable after the records were put aside: their accounts stay blocked", "err", err)
	}
	k.v.loadInactive()
	k.v.loadLogins()
	k.v.twofa.ForgetCodes(c.key)
	if f := k.v.endWeb.Load(); f != nil {
		(*f)(c.key)
	}
	k.mu.Lock()
	if ku := k.ups[c.keeper.upstream]; ku != nil && p.counted {
		ku.left, ku.shared = rec.Left, rec.Shared
	}
	k.mu.Unlock()
	k.leftBlocks()
	k.readNotes()
	if p.held {
		k.followOwner(&c, p.to, src)
	}
	k.v.shared.reload()
	if !p.counted {
		return
	}
	k.v.ended.wake()
	k.v.ev.Emit(events.Event{Event: events.StoreKeysMigrated, Level: events.LevelMedium, Upstream: c.keeper.upstream,
		Data: map[string]any{"upstream": c.keeper.upstream, "moved": 0, "left": 1}})
	log.Warn("a record key went to a person of another directory: the records under it belong to nobody now",
		"upstreams", strings.Join([]string{c.owner.Upstream, c.keeper.upstream}, ", "))
}

// followOwner gives the block and the locks that stand under the key from
// the present key of their person, if a copy has the person.
func (k *keyMover) followOwner(c *awayCase, from string, src *keySource) {
	if c.from == "" {
		return // the same
	}
	o := &c.owner
	accts, ready := src.accounts(c.from, k.scheme(c.from))
	if !ready {
		return // what is noted for the entry finds them
	}
	for i := range accts {
		a := &accts[i]
		same := a.EntryKey() == o.DN
		if o.Entry != "" && a.Entry != "" {
			same = a.Entry == o.Entry
		}
		to := a.Key()
		if !same || to == "" {
			continue
		}
		err := k.v.blocks.Follow(from, a)
		if err == nil {
			_, err = k.v.inactive.Follow(map[string]string{from: to})
		}
		if err != nil {
			k.v.logger().Warn("the block or lock of a person who has another record key now is not moved to it; it holds", "upstream", c.from, "err", err)
		}
		return
	}
}
