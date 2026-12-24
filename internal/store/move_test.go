package store

import (
	"bytes"
	"errors"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// TestMoveKeys_Cases: records move to new keys with their values, a taken
// key leaves the record where it is, and the puts land in the same
// transaction (SPEC §16.1).
func TestMoveKeys_Cases(t *testing.T) {
	s, dir, h1, h2 := newStore(t)
	for _, r := range []Record{{BucketPasswords, "old-a", []byte("pw-a")}, {BucketTOTP, "admin:old-a", []byte("totp-a")},
		{BucketPasswords, "old-b", []byte("pw-b")}, {BucketPasswords, "new-b", []byte("pw-other")}} {
		if err := s.Put(r.Bucket, r.Key, r.Value); err != nil {
			t.Fatal(err)
		}
	}
	upper := func(v []byte) ([]byte, error) { return bytes.ToUpper(v), nil }
	moves := []Move{
		{Bucket: BucketPasswords, From: "old-a", To: "new-a"},
		{Bucket: BucketTOTP, From: "admin:old-a", To: "admin:new-a", Edit: upper},
		{Bucket: BucketPasswords, From: "old-b", To: "new-b"},
		{Bucket: BucketLinks, From: "old-a", To: "new-a"},
	}
	done, left, err := s.MoveKeys(moves, []Record{{BucketSettings, "keys/ldap", []byte(`{"attr":"entryUUID"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 2 || len(left) != 1 || left[0].From != "old-b" {
		t.Fatalf("done %v, left %v", done, left)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if err := s.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		bucket, key, want string
	}{{BucketPasswords, "new-a", "pw-a"}, {BucketTOTP, "admin:new-a", "TOTP-A"}, {BucketPasswords, "old-b", "pw-b"},
		{BucketPasswords, "new-b", "pw-other"}, {BucketSettings, "keys/ldap", `{"attr":"entryUUID"}`}} {
		got, err := s.Get(c.bucket, c.key)
		if err != nil || string(got) != c.want {
			t.Errorf("%s/%s = %q %v, want %q", c.bucket, c.key, got, err, c.want)
		}
	}
	if _, err := s.Get(BucketPasswords, "old-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the old key is still there: %v", err)
	}
}

// TestMoveKeys_FailsWhole: a failing edit leaves every record and put
// where it was.
func TestMoveKeys_FailsWhole(t *testing.T) {
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketPasswords, "old-a", []byte("pw-a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(BucketLinks, "old-a", []byte("link-a")); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	_, _, err := s.MoveKeys([]Move{{Bucket: BucketPasswords, From: "old-a", To: "new-a"},
		{Bucket: BucketLinks, From: "old-a", To: "new-a", Edit: func([]byte) ([]byte, error) { return nil, boom }}},
		[]Record{{BucketSettings, "keys/ldap", []byte("x")}})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if v, err := s.Get(BucketPasswords, "old-a"); err != nil || string(v) != "pw-a" {
		t.Fatalf("the first move was kept: %q %v", v, err)
	}
	if _, err := s.Get(BucketSettings, "keys/ldap"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the put was kept: %v", err)
	}
	if _, _, err := s.MoveKeys([]Move{{Bucket: BucketReplica, From: "a", To: "b"}}, nil); err == nil {
		t.Fatal("a move in replica.db was accepted")
	}
}

// TestMoveKeys_Refusals: a locked store, empty keys, records of replica.db
// and a record that does not open under its own key move nothing; a move
// onto the same key is neither done nor left.
func TestMoveKeys_Refusals(t *testing.T) {
	s, dir, _, _ := newStore(t)
	if err := s.Put(BucketPasswords, "a", []byte("pw-a")); err != nil {
		t.Fatal(err)
	}
	// The value sealed for "a" copied under "b": its AAD names "a".
	if err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(BucketPasswords))
		return b.Put([]byte("b"), bytes.Clone(b.Get([]byte("a"))))
	}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		moves []Move
		puts  []Record
	}{
		{"empty from", []Move{{Bucket: BucketPasswords, From: "", To: "x"}}, nil},
		{"empty to", []Move{{Bucket: BucketPasswords, From: "a", To: ""}}, nil},
		{"put to replica", nil, []Record{{BucketReplica, "k", []byte("v")}}},
		{"put without key", nil, []Record{{BucketSettings, "", []byte("v")}}},
		{"record of another key", []Move{{Bucket: BucketPasswords, From: "a", To: "c"}, {Bucket: BucketPasswords, From: "b", To: "d"}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if done, left, err := s.MoveKeys(c.moves, c.puts); err == nil || done != nil || left != nil {
				t.Fatalf("accepted: done %v, left %v, err %v", done, left, err)
			}
			if v, err := s.Get(BucketPasswords, "a"); err != nil || string(v) != "pw-a" {
				t.Fatalf("record a = %q %v", v, err)
			}
			if _, err := s.Get(BucketPasswords, "c"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("record c: %v", err)
			}
		})
	}
	done, left, err := s.MoveKeys([]Move{{Bucket: BucketPasswords, From: "a", To: "a"}}, nil)
	if err != nil || len(done) != 0 || len(left) != 0 {
		t.Fatalf("same key: done %v, left %v, err %v", done, left, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	locked := mustOpen(t, dir)
	if _, _, err := locked.MoveKeys([]Move{{Bucket: BucketPasswords, From: "a", To: "c"}}, nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked store: %v", err)
	}
}

// TestMoveKeysThen: the last step of a move writes in its transaction and
// sees the moves done; its error leaves every record where it was.
func TestMoveKeysThen(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketPrivacyLog, "old", []byte("v")); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("fail")
	moves := []Move{{Bucket: BucketPrivacyLog, From: "old", To: "new"}, {Bucket: BucketPrivacyLog, From: "gone", To: "x"}}
	for _, end := range []error{fail, nil} {
		_, _, err := s.MoveKeysThen(moves, nil, func(tx *Tx, done []Move) error {
			if len(done) != 1 || done[0].To != "new" {
				t.Errorf("done = %+v", done)
			}
			if err := tx.Put(BucketPrivacyChain, "1", []byte("note")); err != nil {
				return err
			}
			return end
		})
		if !errors.Is(err, end) {
			t.Fatalf("move = %v, want %v", err, end)
		}
		_, noNote := s.Get(BucketPrivacyChain, "1")
		_, noMove := s.Get(BucketPrivacyLog, "new")
		if moved := end == nil; (noNote == nil) != moved || (noMove == nil) != moved {
			t.Fatalf("after %v: note %v, record %v", end, noNote, noMove)
		}
	}
}
