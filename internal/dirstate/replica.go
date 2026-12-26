package dirstate

// This file: the directory copy of a profile on disk (SPEC §17.1), one
// record per profile in replica.db.

import (
	"bytes"
	"encoding/gob"
	"errors"
	"fmt"
	"time"

	"aldap/internal/store"
)

// ReplicaStore is the part of the encrypted store the copies use.
type ReplicaStore interface {
	Locked() bool
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
}

// replicaRecordFormat is the version of ReplicaRecord.
const replicaRecordFormat = 1

// ReplicaRecord is the copy of one profile on disk. Fingerprint names the
// profile configuration the copy was made for: a copy of another
// configuration is never loaded (it could hold attributes the profile no
// longer returns). Data is the encoded copy (vdir.EncodeReplica).
type ReplicaRecord struct {
	Format      int
	Fingerprint string
	At          time.Time
	Entries     int
	Data        []byte
}

// ErrNoCopy reports that there is no usable copy of the profile on disk.
var ErrNoCopy = errors.New("no copy of the profile on disk")

// SaveReplica writes the copy of a profile.
func SaveReplica(st ReplicaStore, profile string, r ReplicaRecord) error {
	r.Format = replicaRecordFormat
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&r); err != nil {
		return fmt.Errorf("encode copy of %s: %w", profile, err)
	}
	if err := st.Put(store.BucketReplica, profile, buf.Bytes()); err != nil {
		return fmt.Errorf("write copy of %s: %w", profile, err)
	}
	return nil
}

// LoadReplica reads the copy of a profile made for fingerprint. A missing
// copy or one of another configuration is ErrNoCopy; a damaged record is
// store.ErrCorrupted; a locked store is store.ErrLocked.
func LoadReplica(st ReplicaStore, profile, fingerprint string) (ReplicaRecord, error) {
	r, err := LastReplica(st, profile)
	if err != nil {
		return ReplicaRecord{}, err
	}
	if r.Fingerprint == "" || r.Fingerprint != fingerprint {
		return ReplicaRecord{}, fmt.Errorf("copy of %s was made for another configuration: %w", profile, ErrNoCopy)
	}
	return r, nil
}

// LastReplica is LoadReplica for the last copy of the profile, whatever
// configuration it was made for: it still tells the keys its accounts had
// (SPEC §16.1).
func LastReplica(st ReplicaStore, profile string) (ReplicaRecord, error) {
	b, err := st.Get(store.BucketReplica, profile)
	if errors.Is(err, store.ErrNotFound) {
		return ReplicaRecord{}, ErrNoCopy
	}
	if err != nil {
		return ReplicaRecord{}, err
	}
	var r ReplicaRecord
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&r); err != nil {
		return ReplicaRecord{}, fmt.Errorf("copy of %s: %w", profile, store.ErrCorrupted)
	}
	if r.Format != replicaRecordFormat {
		return ReplicaRecord{}, fmt.Errorf("copy of %s has another format: %w", profile, ErrNoCopy)
	}
	return r, nil
}
