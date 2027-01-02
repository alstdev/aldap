package dirstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// TestAccount_Refusal covers SPEC §17.2: disabled, expired on ALDAP's
// clock, a directory lockout ignored unless respect_lockout.
func TestAccount_Refusal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		a       Account
		respect bool
		want    string
	}{
		{"enabled", Account{UAC: 0x200}, false, ""},
		{"disabled", Account{UAC: 0x202}, false, ReasonDisabled},
		{"expires_later", Account{UAC: 0x200, Expires: ToFileTime(t0.Add(time.Hour))}, false, ""},
		{"expired_at_now", Account{UAC: 0x200, Expires: ToFileTime(t0)}, false, ReasonExpired},
		{"expired", Account{UAC: 0x200, Expires: ToFileTime(t0.Add(-time.Second))}, false, ReasonExpired},
		{"never_zero", Account{UAC: 0x200, Expires: 0}, false, ""},
		{"never_max", Account{UAC: 0x200, Expires: math.MaxInt64}, false, ""},
		{"lockout_ignored", Account{UAC: 0x200, Lockout: ToFileTime(t0)}, false, ""},
		{"lockout_respected", Account{UAC: 0x200, Lockout: ToFileTime(t0)}, true, ReasonLockout},
		{"disabled_before_expired", Account{UAC: 0x2, Expires: ToFileTime(t0.Add(-time.Hour))}, false, ReasonDisabled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.a.Refusal(t0, tt.respect); got != tt.want {
				t.Errorf("Refusal = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFileTime(t *testing.T) {
	t.Parallel()
	// 2026-12-09T12:00:00Z as AD writes it.
	ft := ToFileTime(t0)
	if got, ok := FileTime(ft); !ok || !got.Equal(t0) {
		t.Fatalf("FileTime(%d) = %v %v", ft, got, ok)
	}
	if got, ok := FileTime(116444736000000000); !ok || got.Unix() != 0 {
		t.Fatalf("Unix epoch = %v %v", got, ok)
	}
	for _, v := range []int64{0, -1, math.MaxInt64} {
		if _, ok := FileTime(v); ok {
			t.Errorf("FileTime(%d) is a time, want never", v)
		}
	}
	for in, want := range map[string]int64{"512": 512, "66050\n": 66050, "x": 0, "": 0, "9223372036854775807": math.MaxInt64} {
		if got := ParseInt(in); got != want {
			t.Errorf("ParseInt(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestAccount_NameAndJSON(t *testing.T) {
	t.Parallel()
	a := Account{GUID: "\x00\xff\x10binary\xfe", DN: "CN=J Doe,OU=People,DC=example,DC=org", SAM: "jdoe", UPN: "jdoe@example.org", UAC: 512, Expires: 7, Lockout: 9}
	if a.Name() != "jdoe" || (&Account{UPN: "u@example.org"}).Name() != "u@example.org" || (&Account{DN: "uid=x"}).Name() != "uid=x" {
		t.Fatal("Name")
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"guid":"00ff1062696e617279fe"`) {
		t.Fatalf("guid not hex: %s", b)
	}
	var back Account
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, a) {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	if err := json.Unmarshal([]byte(`{"guid":"zz","dn":"x"}`), &back); err == nil {
		t.Fatal("bad hex accepted")
	}
	if a.Key() != "00ff1062696e617279fe" {
		t.Fatal("Key")
	}
}

func accounts(n int, prefix string) []Account {
	out := make([]Account, n)
	for i := range out {
		out[i] = Account{GUID: fmt.Sprintf("guid-%s%03d", prefix, i), DN: fmt.Sprintf("CN=%s%03d,DC=example,DC=org", prefix, i), SAM: fmt.Sprintf("%s%03d", prefix, i), UAC: 0x200}
	}
	return out
}

// TestGuard covers TESTING 67 and 69 at the decision: 25% lost is held,
// 15% applied; a copy below guard_min_users is never held; exactly
// guard_percent is applied ("more than").
func TestGuard(t *testing.T) {
	t.Parallel()
	g := Guard{Percent: 20, MinUsers: 20}
	before := accounts(40, "u")
	tests := []struct {
		name     string
		before   []Account
		after    func() []Account
		lost     int
		percent  float64
		held     bool
		guard    Guard
		removed  int
		disabled int
	}{
		{"lost_25", before, func() []Account { return before[10:] }, 10, 25, true, g, 10, 0},
		{"lost_15", before, func() []Account { return before[6:] }, 6, 15, false, g, 6, 0},
		{"lost_exactly_20", before, func() []Account { return before[8:] }, 8, 20, false, g, 8, 0},
		{"disabled_25", before, func() []Account {
			a := append([]Account(nil), before...)
			for i := range 10 {
				a[i].UAC |= uacAccountDisable
			}
			return a
		}, 10, 25, true, g, 0, 10},
		{"small_copy", accounts(19, "s"), func() []Account { return nil }, 19, 100, false, g, 19, 0},
		{"min_zero", accounts(4, "z"), func() []Account { return accounts(4, "z")[2:] }, 2, 50, true, Guard{Percent: 20}, 2, 0},
		{"percent_100_never", before, func() []Account { return nil }, 40, 100, false, Guard{Percent: 100, MinUsers: 1}, 40, 0},
		{"added_only", before, func() []Account { return append(append([]Account(nil), before...), accounts(30, "n")...) }, 0, 0, false, g, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := Compare(tt.before, tt.after(), time.Now(), false)
			if d.Lost != tt.lost || d.Percent != tt.percent || d.Before != len(tt.before) {
				t.Fatalf("diff = before %d lost %d percent %v, want lost %d percent %v", d.Before, d.Lost, d.Percent, tt.lost, tt.percent)
			}
			var rm, dis int
			for _, c := range d.Changes {
				switch c.Change {
				case ChangeRemoved:
					rm++
				case ChangeDisabled:
					dis++
				}
			}
			if rm != tt.removed || dis != tt.disabled {
				t.Errorf("changes removed %d disabled %d, want %d/%d", rm, dis, tt.removed, tt.disabled)
			}
			if got := tt.guard.Holds(d); got != tt.held {
				t.Errorf("Holds = %v, want %v", got, tt.held)
			}
		})
	}
	// A first sync has no current copy: nothing is lost, nothing held.
	if d := Compare(nil, before, time.Now(), false); d.Lost != 0 || g.Holds(d) {
		t.Fatalf("first sync = %+v", d)
	}
	// An account disabled already before is not lost again.
	dis := accounts(1, "d")
	dis[0].UAC |= uacAccountDisable
	if d := Compare(dis, dis, time.Now(), false); d.Lost != 0 {
		t.Fatalf("already disabled counted: %+v", d)
	}
	// Nor when it is gone now, whatever refused it (SPEC §17.3): a first sync
	// after an update drops people without access, and nobody is shut out.
	now := time.Now()
	old := accounts(40, "o")
	for i := range 30 {
		switch i % 3 {
		case 0:
			old[i].UAC |= uacAccountDisable
		case 1:
			old[i].Expires = 1
		default:
			old[i].Lockout = 1
		}
	}
	if d := Compare(old, old[30:], now, true); d.Lost != 0 || d.Before != 40 || g.Holds(d) {
		t.Errorf("accounts without access that are gone: %+v", d)
	}
	// A lockout of the directory refuses only where the settings say so.
	if d := Compare(old, old[30:], now, false); d.Lost != 10 {
		t.Errorf("locked out in the directory, without respect_lockout: %d lost", d.Lost)
	}
}

// TestReplicaRecord covers SPEC §17.1: the copy is written sealed, read
// back for the same configuration only.
func TestReplicaRecord(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if _, err := LoadReplica(f.st, "app", "fp1"); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("missing copy = %v", err)
	}
	rec := ReplicaRecord{Fingerprint: "fp1", At: t0, Entries: 3, Data: []byte{0, 1, 2, 0xff}}
	if err := SaveReplica(f.st, "app", rec); err != nil {
		t.Fatal(err)
	}
	got, err := LoadReplica(f.st, "app", "fp1")
	if err != nil || got.Entries != 3 || !got.At.Equal(t0) || string(got.Data) != string(rec.Data) || got.Format != replicaRecordFormat {
		t.Fatalf("LoadReplica = %+v, %v", got, err)
	}
	if _, err := LoadReplica(f.st, "app", "fp2"); !errors.Is(err, ErrNoCopy) {
		t.Fatalf("another configuration = %v, want ErrNoCopy", err)
	}
	if err := f.st.Put(store.BucketReplica, "bad", []byte("not gob")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReplica(f.st, "bad", "fp1"); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("damaged record = %v", err)
	}
	f.open(t, false)
	if _, err := LoadReplica(f.st, "app", "fp1"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("locked store = %v", err)
	}
	if err := SaveReplica(f.st, "app", rec); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("save while locked = %v", err)
	}
}
