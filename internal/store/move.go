package store

import (
	"crypto/cipher"
	"errors"

	bolt "go.etcd.io/bbolt"
)

// Move puts the record of Bucket under the key To in place of the one
// under From. Edit, when set, changes the value on the way.
type Move struct {
	Bucket, From, To string
	Edit             func([]byte) ([]byte, error)
}

// Record is one record to put.
type Record struct {
	Bucket, Key string
	Value       []byte
}

// MoveKeys applies moves and puts records in one transaction of vault.db
// (SPEC §16.1: the records of the accounts move to new keys together with
// the key scheme). The value bound to a key (AAD) is opened under the old
// key and sealed under the new one. A move whose record is gone is
// skipped; a move whose new key is taken leaves its record where it is.
// It returns the moves done and those left for a taken key.
func (s *Store) MoveKeys(moves []Move, puts []Record) (done, left []Move, err error) {
	return s.MoveKeysThen(moves, puts, nil)
}

// MoveKeysThen is MoveKeys with then as the last step of the transaction:
// it gets the moves done, and its error takes everything back.
func (s *Store) MoveKeysThen(moves []Move, puts []Record, then func(tx *Tx, done []Move) error) (done, left []Move, err error) {
	aead, err := s.key()
	if err != nil {
		return nil, nil, err
	}
	if err := checkMoves(moves, puts); err != nil {
		return nil, nil, err
	}
	err = s.update(func(tx *bolt.Tx) error {
		done, left = nil, nil
		for _, m := range moves {
			state, err := moveOne(tx, aead, m)
			if err != nil {
				return err
			}
			switch state {
			case moveDone:
				done = append(done, m)
			case moveTaken:
				left = append(left, m)
			}
		}
		for _, r := range puts {
			b, err := tx.CreateBucketIfNotExists([]byte(r.Bucket))
			if err != nil {
				return err
			}
			out, err := seal(aead, r.Bucket, r.Key, r.Value)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(r.Key), out); err != nil {
				return err
			}
		}
		if then != nil {
			return then(&Tx{tx: tx, aead: aead, buckets: dataBuckets}, done)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return done, left, nil
}

// checkMoves refuses the copies of the directory and empty keys.
func checkMoves(moves []Move, puts []Record) error {
	for _, m := range moves {
		if m.Bucket == BucketReplica || m.From == "" || m.To == "" {
			return errors.New("move: bad bucket or empty key")
		}
	}
	for _, r := range puts {
		if r.Bucket == BucketReplica || r.Key == "" {
			return errors.New("put: bad bucket or empty key")
		}
	}
	return nil
}

// What moveOne did.
const (
	moveSkipped = iota // no record under From
	moveDone
	moveTaken // To holds a record: nothing moved
)

// moveOne moves one record inside tx.
func moveOne(tx *bolt.Tx, aead cipher.AEAD, m Move) (int, error) {
	b, err := tx.CreateBucketIfNotExists([]byte(m.Bucket))
	if err != nil {
		return 0, err
	}
	sealed := b.Get([]byte(m.From))
	if sealed == nil || m.From == m.To && m.Edit == nil {
		return moveSkipped, nil
	}
	if m.From != m.To && b.Get([]byte(m.To)) != nil {
		return moveTaken, nil
	}
	pt, err := unseal(aead, m.Bucket, m.From, sealed)
	if err != nil {
		return 0, err
	}
	if m.Edit != nil {
		if pt, err = m.Edit(pt); err != nil {
			return 0, err
		}
	}
	out, err := seal(aead, m.Bucket, m.To, pt)
	if err != nil {
		return 0, err
	}
	if err := b.Put([]byte(m.To), out); err != nil {
		return 0, err
	}
	if m.From == m.To {
		return moveDone, nil
	}
	return moveDone, b.Delete([]byte(m.From))
}
