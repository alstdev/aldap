package dirstate

import (
	"testing"
	"time"
)

// expiryAccounts returns n accounts named u0…u(n-1) whose end dates are
// given by ends (index → end; missing: never).
func expiryAccounts(n int, ends map[int]time.Time) []Account {
	out := make([]Account, n)
	for i := range out {
		name := "u" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		out[i] = uuidAcct(name, "CN="+name+",OU=People,DC=example,DC=org")
		if t, ok := ends[i]; ok {
			out[i].Expires = ToFileTime(t)
		}
	}
	return out
}

// TestCompareExpiry_Cases: end dates set or moved earlier count; dates
// moved later, removed, unchanged and accounts new in the snapshot do not
// (SPEC §17.3, scenario 152).
func TestCompareExpiry_Cases(t *testing.T) {
	d1 := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	d2 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name          string
		before, after map[int]time.Time
		n, nAfter     int
		changed       int
		earliest      time.Time
	}{
		{name: "set", before: nil, after: map[int]time.Time{0: d2, 1: d1}, n: 10, nAfter: 10, changed: 2, earliest: d1},
		{name: "earlier", before: map[int]time.Time{0: d2}, after: map[int]time.Time{0: d1}, n: 10, nAfter: 10, changed: 1, earliest: d1},
		{name: "later", before: map[int]time.Time{0: d1}, after: map[int]time.Time{0: d2}, n: 10, nAfter: 10},
		{name: "unchanged", before: map[int]time.Time{0: d1}, after: map[int]time.Time{0: d1}, n: 10, nAfter: 10},
		{name: "removed", before: map[int]time.Time{0: d1}, after: nil, n: 10, nAfter: 10},
		{name: "new account", before: nil, after: map[int]time.Time{10: d1}, n: 10, nAfter: 11},
		{name: "account gone", before: nil, after: map[int]time.Time{9: d1}, n: 10, nAfter: 9},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := CompareExpiry(expiryAccounts(tt.n, tt.before), expiryAccounts(tt.nAfter, tt.after))
			if d.Before != tt.n || d.Changed != tt.changed || !d.Earliest.Equal(tt.earliest) {
				t.Fatalf("diff %+v, want before %d changed %d earliest %v", d, tt.n, tt.changed, tt.earliest)
			}
		})
	}
}

// TestGuardWarns_Threshold: the warning uses the threshold of the hold:
// more than Percent of the accounts, with at least MinUsers accounts.
func TestGuardWarns_Threshold(t *testing.T) {
	g := Guard{Percent: 20, MinUsers: 20}
	tests := []struct {
		name            string
		before, changed int
		want            bool
	}{
		{"over", 100, 21, true},
		{"at the limit", 100, 20, false},
		{"under", 100, 5, false},
		{"too few accounts", 19, 19, false},
		{"min users", 20, 5, true},
		{"empty copy", 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := g.Warns(ExpiryDiff{Before: tt.before, Changed: tt.changed}); got != tt.want {
				t.Fatalf("Warns(%d of %d) = %v, want %v", tt.changed, tt.before, got, tt.want)
			}
		})
	}
}
