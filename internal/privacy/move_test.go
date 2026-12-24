package privacy

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"aldap/internal/store"
)

func TestSplitLogKey_Cases(t *testing.T) {
	for _, tt := range []struct{ key, account, after string }{
		{"k1\x00rest\x00more", "k1", "\x00rest\x00more"},
		{"\x00rest", "", "\x00rest"},
		{"plain", "", "plain"},
	} {
		if account, after := SplitLogKey(tt.key); account != tt.account || after != tt.after {
			t.Errorf("%q: %q, %q", tt.key, account, after)
		}
	}
}

// TestMovedRecord: a request and a copy of data go to the new key; every
// other field stays, also one this version does not know.
func TestMovedRecord(t *testing.T) {
	const raw = `{"id":"r1","key":"k1","kind":"copy","later":{"a":[1,2]}}`
	if got, err := RecordAccount([]byte(raw)); err != nil || got != "k1" {
		t.Fatalf("account %q, %v", got, err)
	}
	out, err := MovedRecord("k2")([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), &want); err != nil {
		t.Fatal(err)
	}
	want["key"] = "k2"
	if !reflect.DeepEqual(got, want) {
		t.Errorf("record %v, want %v", got, want)
	}
	for _, broken := range []string{"{", "null"} {
		if _, err := MovedRecord("k2")([]byte(broken)); !errors.Is(err, store.ErrCorrupted) {
			t.Errorf("%s: %v", broken, err)
		}
	}
	if _, err := RecordAccount([]byte("{")); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("account of a broken record: %v", err)
	}
}

// TestMovedHeld: the accounts of a held pass follow their keys, in order,
// and the token an administrator confirms stays.
func TestMovedHeld(t *testing.T) {
	m := MovedHeld(map[string]string{"b": "z", "x": "y"})
	if m.Bucket != store.BucketPlannedDeletion || m.From != keyHeld || m.To != keyHeld {
		t.Fatalf("move %+v", m)
	}
	raw, err := json.Marshal(heldRecord{Token: "t", Keys: []string{"a", "b", "c"}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := m.Edit(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got heldRecord
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Keys, []string{"a", "c", "z"}) || got.Token != "t" {
		t.Errorf("held %+v", got)
	}
	if _, err := m.Edit([]byte("{")); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("a broken record: %v", err)
	}
}

func TestService_Alone(t *testing.T) {
	want := errors.New("work")
	s := &Service{}
	for _, sv := range []*Service{s, nil} {
		err := sv.Alone(func() error {
			if sv != nil && sv.mu.TryLock() {
				t.Error("a request can run meanwhile")
			}
			return want
		})
		if !errors.Is(err, want) {
			t.Errorf("error %v", err)
		}
	}
}
