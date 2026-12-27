package signin

// This file: the chain of the events in the store (SPEC §43.6, §47.6,
// internal/chain); the sign-in history is a part of them.
// A record gets its link in the transaction that writes it, outside the
// path of a sign-in. A joined record still counts, so it gets its link when
// its hour is over; until then the store keeps its key on a list, and a
// check names it unfinished. The names of the person and the key of the
// account have a hash of their own, so an anonymised record keeps its link.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/store"
)

// log is the history as its chain sees it.
var log = chain.Log{
	Records: store.BucketSigninHistory, Chain: store.BucketSigninChain, Read: readLinked, Marked: marked,
	// Nothing stands in the place of the names, or those of others stay.
	Forgets: func(as string) bool { return as == "" || strings.HasPrefix(as, othersLeft) },
}

// othersLeft begins the hash of the names of others that stay in an event
// when those of a person are taken out.
const othersLeft = "others:"

// beginBatch is how many records written before the chain get their link
// in one transaction.
const beginBatch = 5000

// readLinked reads a stored record for its chain: all of it but the marks,
// whatever fields a former or later version knows.
func readLinked(raw []byte) (chain.Record, error) {
	s, err := decodeStored("", raw)
	if err != nil {
		return chain.Record{}, err
	}
	var all, data map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return chain.Record{}, fmt.Errorf("sign-in history: %w", err)
	}
	if v, ok := all["data"]; ok {
		if err := json.Unmarshal(v, &data); err != nil {
			return chain.Record{}, fmt.Errorf("sign-in history: %w", err)
		}
	}
	signIn := ResultOf(s.Event) != ""
	names := takeNames(all, data, signIn)
	for _, k := range []string{"account", "account_hash", "account_key", "data", "n", "z", "zn", "hn", "zl"} {
		delete(all, k)
	}
	out := chain.Record{Mark: s.Mark, At: s.Time, Kind: s.Event, Account: s.AccountKey, Fields: struct {
		Record map[string]json.RawMessage `json:"record"`
		Data   map[string]json.RawMessage `json:"data,omitempty"`
	}{all, data}}
	if len(names) > 0 || s.AccountKey != "" || len(s.NameHash) > 0 {
		out.Names = func(account string) any {
			return struct {
				Names map[string]json.RawMessage `json:"names,omitempty"`
				Key   string                     `json:"key,omitempty"`
			}{names, account}
		}
	}
	if len(names) > 0 || s.AccountKey != "" {
		// Not a record the names were taken out of.
		out.Left = "named"
	}
	if !signIn && len(names) > 0 && len(s.LeftSalt) > 0 {
		sum, err := chain.Body(s.LeftSalt, names)
		if err != nil {
			return chain.Record{}, err
		}
		out.Left = othersLeft + hex.EncodeToString(sum)
	}
	return out, nil
}

// takeNames takes what may name a person out of the data of a stored record
// and returns it with the names of the record.
func takeNames(all, data map[string]json.RawMessage, signIn bool) map[string]json.RawMessage {
	names := map[string]json.RawMessage{}
	for _, k := range []string{"account", "account_hash"} {
		if v, ok := all[k]; ok {
			names[k] = v
		}
	}
	for k, v := range data {
		if signIn && !keptData[k] && k != DataCount && k != DataLast || !signIn && events.MayName(k) {
			names["data."+k] = v
			delete(data, k)
		}
	}
	return names
}

func marked(raw []byte, m chain.Mark) ([]byte, error) {
	s, err := decodeStored("", raw)
	if err != nil {
		return nil, err
	}
	s.Mark = m
	return json.Marshal(s)
}

// batch is what one flush writes.
type batch struct {
	records map[string][]byte
	// open are the keys of the joined records that still count.
	open map[string]bool
	// lost is how many records the chain does not name yet.
	lost uint64
}

// due reports a held record that no longer counts; the caller has writing.
func (h *History) due(open map[string]bool) bool {
	for k := range h.held {
		if !open[k] {
			return true
		}
	}
	return false
}

// write writes b with the links in one transaction; the caller has
// writing.
func (h *History) write(b *batch) error {
	begun := h.begun
	held := maps.Clone(h.held)
	err := h.st.DataUpdate(func(tx *store.Tx) error {
		if !h.begun {
			// The joined records of a process that ended get their links.
			list, err := log.Held(tx)
			if err != nil {
				return err
			}
			for _, k := range list {
				held[k] = true
			}
			if begun, err = log.Begin(tx, h.o.Now(), beginBatch); err != nil {
				return err
			}
		}
		w, err := log.Open(tx)
		if err != nil {
			return err
		}
		if err := w.Lost(h.o.Now(), b.lost); err != nil {
			return err
		}
		for _, k := range slices.Sorted(maps.Keys(held)) {
			if b.open[k] {
				continue
			}
			if err := log.Settle(tx, w, k, b.records[k]); err != nil {
				return err
			}
			delete(held, k)
			delete(b.records, k)
		}
		for _, k := range slices.Sorted(maps.Keys(b.records)) {
			if !b.open[k] {
				if err := log.Put(tx, w, k, b.records[k]); err != nil {
					return err
				}
				continue
			}
			if err := log.Hold(tx, k, b.records[k]); err != nil {
				return err
			}
			held[k] = true
		}
		return w.Close()
	})
	if err == nil {
		h.held, h.begun = held, begun
	}
	return err
}

// Settle gives every record its link, those of the current hour too: the
// core stops, and nothing counts on in them.
func (h *History) Settle() error {
	h.mu.Lock()
	clear(h.joined)
	h.mu.Unlock()
	return h.Flush()
}

// pruneChain deletes the links of the records older than before.
func (h *History) pruneChain(before time.Time) error {
	for {
		var more bool
		err := h.st.DataUpdate(func(tx *store.Tx) (err error) {
			more, err = log.Cut(tx, before, pruneBatch)
			return err
		})
		if err != nil || !more {
			return err
		}
	}
}

// forget takes the names out of the records keys; the caller has writing.
func (h *History) forget(q *Query, keys []string) error {
	return h.st.DataUpdate(func(tx *store.Tx) error {
		w, err := log.Open(tx)
		if err != nil {
			return err
		}
		_, err = log.Forget(tx, w, h.o.Now(), keys, func(raw []byte) ([]byte, error) {
			s, err := decodeStored("", raw)
			if err != nil {
				return nil, err
			}
			q.forgetPerson(&s.Record)
			s.AccountKey = s.Key
			if s.LeftSalt, err = chain.Salt(); err != nil {
				return nil, err
			}
			return json.Marshal(s)
		})
		if err != nil || !w.Started() {
			return err
		}
		return w.Close()
	})
}

// Moved notes in the chain that the records of the accounts of pairs moved
// from the former account key to the new one, in the transaction tx that
// moved them (SPEC §16.1).
func Moved(tx *store.Tx, now time.Time, pairs map[string]string) error {
	if len(pairs) == 0 {
		return nil
	}
	w, err := log.Open(tx)
	if err != nil || !w.Started() {
		return err
	}
	if err := log.Moved(w, now, pairs); err != nil {
		return err
	}
	return w.Close()
}

// ChainEnd is the end of the chain for a seal, with the number of the
// first link; false while there is nothing to seal.
func (h *History) ChainEnd() (first uint64, head chain.Head, ok bool, err error) {
	err = h.st.DataView(func(tx *store.Tx) error {
		first, head, ok, err = log.End(tx)
		return err
	})
	return first, head, ok, err
}

// Check compares every record of the history with its link (SPEC §43.6).
func (h *History) Check(o chain.CheckOptions) (chain.State, error) {
	var out chain.State
	err := h.st.DataView(func(tx *store.Tx) (err error) {
		out, err = log.Check(tx, o)
		return err
	})
	return out, err
}
