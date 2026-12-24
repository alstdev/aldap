package privacy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"aldap/internal/store"
)

// This file: the records of the section when the records of the accounts
// move to new account keys (SPEC §16.1).

// fieldKey names the account key in the value of a request and of a copy
// of data.
const fieldKey = "key"

// Alone runs fn while no request and no deletion of the section runs.
func (s *Service) Alone(fn func() error) error {
	if s == nil {
		return fn()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn()
}

// SplitLogKey cuts the record key of the log after the account key.
func SplitLogKey(key string) (account, after string) {
	i := strings.IndexByte(key, 0)
	if i <= 0 {
		return "", key
	}
	return key[:i], key[i:]
}

// RecordAccount is the account key in the value of a request or of a copy
// of data; "" for an anonymised one.
func RecordAccount(raw []byte) (string, error) {
	var r struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", fmt.Errorf("privacy: record of an account: %w", store.ErrCorrupted)
	}
	return r.Key, nil
}

// MovedRecord returns the edit of a request or of a copy of data that goes
// to the account key to; the other fields stay as they are.
func MovedRecord(to string) func([]byte) ([]byte, error) {
	return func(raw []byte) ([]byte, error) {
		var r map[string]json.RawMessage
		if err := json.Unmarshal(raw, &r); err != nil || r == nil {
			return nil, fmt.Errorf("privacy: record of an account: %w", store.ErrCorrupted)
		}
		key, err := json.Marshal(to)
		if err != nil {
			return nil, err
		}
		r[fieldKey] = key
		return json.Marshal(r)
	}
}

// MovedHeld is the change of the list of a held pass of deletion when its
// accounts get the keys of pairs (former key → new): the list, its token
// and the confirmation an administrator is about to give stay valid.
func MovedHeld(pairs map[string]string) store.Move {
	return store.Move{Bucket: store.BucketPlannedDeletion, From: keyHeld, To: keyHeld, Edit: func(raw []byte) ([]byte, error) {
		var h heldRecord
		if err := json.Unmarshal(raw, &h); err != nil {
			return nil, fmt.Errorf("privacy: held deletion: %w", store.ErrCorrupted)
		}
		for i, k := range h.Keys {
			if to, ok := pairs[k]; ok {
				h.Keys[i] = to
			}
		}
		slices.Sort(h.Keys)
		return json.Marshal(h)
	}}
}
