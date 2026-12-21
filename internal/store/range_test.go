package store

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestForEachRange_Cases: the walk keeps the bounds in both directions,
// ends on ErrStop without an error and refuses a locked store.
func TestForEachRange_Cases(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	recs := map[string][]byte{}
	for i := 1; i <= 9; i++ {
		recs[fmt.Sprintf("k%d", i)] = []byte{byte('0' + i)}
	}
	if err := s.PutMany(BucketSigninHistory, recs); err != nil {
		t.Fatal(err)
	}
	walk := func(from, to string, reverse bool, stopAt int) []string {
		t.Helper()
		var got []string
		err := s.ForEachRange(BucketSigninHistory, from, to, reverse, func(k string, v []byte) error {
			if string(v) != k[1:] {
				t.Fatalf("value of %s = %q", k, v)
			}
			got = append(got, k)
			if len(got) == stopAt {
				return ErrStop
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ForEachRange(%q, %q, %v): %v", from, to, reverse, err)
		}
		return got
	}
	for _, tt := range []struct {
		name     string
		from, to string
		reverse  bool
		stop     int
		want     []string
	}{
		{"all", "", "", false, 0, []string{"k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9"}},
		{"bounds", "k3", "k6", false, 0, []string{"k3", "k4", "k5"}},
		{"bound between keys", "k30", "k60", false, 0, []string{"k4", "k5", "k6"}},
		{"reverse all", "", "", true, 0, []string{"k9", "k8", "k7", "k6", "k5", "k4", "k3", "k2", "k1"}},
		{"reverse bounds", "k3", "k6", true, 0, []string{"k5", "k4", "k3"}},
		{"reverse past the end", "k7", "z", true, 0, []string{"k9", "k8", "k7"}},
		{"reverse bound between keys", "", "k45", true, 0, []string{"k4", "k3", "k2", "k1"}},
		{"stop", "", "", true, 2, []string{"k9", "k8"}},
		{"empty", "k5", "k5", false, 0, nil},
		{"before all", "", "a", true, 0, nil},
	} {
		if got := walk(tt.from, tt.to, tt.reverse, tt.stop); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
	boom := errors.New("boom")
	if err := s.ForEachRange(BucketSigninHistory, "", "", false, func(string, []byte) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("an error of fn: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.ForEachRange(BucketSigninHistory, "", "", false, func(string, []byte) error { return nil }); !errors.Is(err, ErrLocked) {
		t.Errorf("a closed store: %v", err)
	}
	if _, err := s.DeleteBefore(BucketSigninHistory, "k5", 0); !errors.Is(err, ErrLocked) {
		t.Errorf("DeleteBefore on a closed store: %v", err)
	}
}

// TestDeleteBefore_Cases: the records before the key go, in batches of
// limit, and the later ones stay.
func TestDeleteBefore_Cases(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	recs := map[string][]byte{}
	for i := 1; i <= 9; i++ {
		recs[fmt.Sprintf("k%d", i)] = []byte("v")
	}
	if err := s.PutMany(BucketSigninHistory, recs); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteBefore(BucketSigninHistory, "k5", 3); err != nil || n != 3 {
		t.Fatalf("first batch: %d, %v", n, err)
	}
	if n, err := s.DeleteBefore(BucketSigninHistory, "k5", 3); err != nil || n != 1 {
		t.Fatalf("second batch: %d, %v", n, err)
	}
	if n, err := s.DeleteBefore(BucketSigninHistory, "k5", 0); err != nil || n != 0 {
		t.Fatalf("nothing left before: %d, %v", n, err)
	}
	keys, err := s.Keys(BucketSigninHistory)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"k5", "k6", "k7", "k8", "k9"}; !slices.Equal(keys, want) {
		t.Fatalf("kept %v, want %v", keys, want)
	}
	if n, err := s.DeleteBefore(BucketSigninHistory, "z", 0); err != nil || n != 5 {
		t.Fatalf("all: %d, %v", n, err)
	}
}
