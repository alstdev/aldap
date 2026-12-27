package signin

import (
	"bytes"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

func refused(reason, name, ip string, at time.Time) events.Record {
	r := rec(events.BindBlocked, name, "mail", ip, at)
	r.Reason = reason
	r.Data = map[string]any{"reason": reason}
	return r
}

func (f *fixture) all(t *testing.T) []events.Record {
	t.Helper()
	got, err := f.h.Find(Query{Limit: 100000})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestStage38f_RefusalsJoined: the refusals of the limits of one name, from
// one address, into one application and for one reason are one record an
// hour with their count; a wrong password is a record each time.
func TestStage38f_RefusalsJoined(t *testing.T) {
	f := newFixture(t)
	const times = 5
	kinds := 0
	for _, reason := range []string{ratelimit.ReasonIPLocked, ratelimit.ReasonAccountLocked, ratelimit.ReasonNegativeCache, ratelimit.ReasonLockdown, ratelimit.ReasonRateLimited} {
		kinds++
		for i := range times {
			f.h.Note(refused(reason, "alice", "192.0.2.10", t0.Add(time.Duration(i)*time.Minute)))
		}
	}
	other := []func(*events.Record){
		func(r *events.Record) { r.Account = "bob" },
		func(r *events.Record) { r.ClientIP = "192.0.2.11" },
		func(r *events.Record) { r.Profile = "crm" },
		func(r *events.Record) { r.Data["scope"] = ratelimit.ScopeApp },
		func(r *events.Record) { r.Data["bind_kind"] = "client" },
	}
	for _, change := range other {
		for range times {
			r := refused(ratelimit.ReasonAccountLocked, "alice", "192.0.2.10", t0)
			change(&r)
			f.h.Note(r)
		}
	}
	// Each of these stays apart.
	apart := 0
	for range times {
		f.h.Note(rec(events.BindFail, "alice", "mail", "192.0.2.10", t0))
		f.h.Note(rec(events.WebLoginFail, "alice", "", "192.0.2.10", t0))
		f.h.Note(rec(events.WebBlocked, "alice", "", "192.0.2.10", t0))
		f.h.Note(rec(events.Lock, "alice", "mail", "192.0.2.10", t0))
		f.h.Note(refused("account_inactive", "alice", "192.0.2.10", t0))
		apart += 5
	}
	if err := f.h.Flush(); err != nil {
		t.Fatal(err)
	}
	joined := 0
	for _, r := range f.all(t) {
		if n, ok := r.Data[DataCount]; ok {
			joined++
			if fmt.Sprint(n) != fmt.Sprint(times) || r.Data[DataLast] == nil || r.Data[DataOthers] != nil || r.Account == "" {
				t.Errorf("joined: %+v", r.Data)
			}
			continue
		}
		apart--
	}
	if joined != kinds+len(other) || apart != 0 {
		t.Errorf("%d joined records, %d of the others missing", joined, apart)
	}
	// The next hour begins a record of its own, and the records are found
	// by the person like any other.
	f.h.Note(refused(ratelimit.ReasonIPLocked, "alice", "192.0.2.10", t0.Add(time.Hour)))
	got, err := f.h.Find(Query{Accounts: []string{"ALICE"}, Result: ResultBlocked, Since: t0.Add(30 * time.Minute)})
	if err != nil || len(got) != 1 || fmt.Sprint(got[0].Data[DataCount]) != "1" {
		t.Errorf("the next hour: %+v, %v", got, err)
	}
}

// TestStage38f_RefusedNames: the refusals of too many names are one record
// without a name, which nobody finds as the sign-in of a person.
func TestStage38f_RefusedNames(t *testing.T) {
	f := newFixture(t)
	const names = maxNames + 250
	for i := range names * 2 {
		r := refused(ratelimit.ReasonIPLocked, fmt.Sprint("name", i%names), "192.0.2.10", t0)
		r.Key, r.AccountHash = fmt.Sprint("key", i%names), fmt.Sprint("hash", i%names)
		f.h.Note(r)
	}
	recs := f.all(t)
	if len(recs) != maxNames+1 {
		t.Fatalf("%d records", len(recs))
	}
	others := 0
	for _, r := range recs {
		if r.Data[DataOthers] != true {
			if r.Account == "" || r.Key == "" || r.Data[DataCount] != 2 {
				t.Errorf("a name of its own: %+v", r)
			}
			continue
		}
		others++
		if r.Account != "" || r.Key != "" || r.AccountHash != "" || r.Data[DataCount] != 2*(names-maxNames) || r.ClientIP != "192.0.2.10" || r.Reason != ratelimit.ReasonIPLocked {
			t.Errorf("the other names: %+v", r)
		}
	}
	if others != 1 {
		t.Errorf("%d records of the other names", others)
	}
	if err := f.h.Flush(); err != nil {
		t.Fatal(err)
	}
	last := fmt.Sprint(names - 1)
	if got, err := f.h.Find(Query{Accounts: []string{"name" + last}, Keys: []string{"key" + last}, Hashes: []string{"hash" + last}}); err != nil || len(got) != 0 {
		t.Errorf("found by a name it does not have: %+v, %v", got, err)
	}
	// Another reason, application or address has names of its own.
	f.h.Note(refused(ratelimit.ReasonRateLimited, "name"+last, "192.0.2.10", t0))
	f.h.Note(refused(ratelimit.ReasonIPLocked, "name"+last, "192.0.2.11", t0))
	if got := f.all(t); len(got) != maxNames+3 {
		t.Errorf("%d records", len(got))
	}
}

// TestStage38f_RefusalsBounded: an hour keeps so many wrong passwords of one
// address and of all, and so many refusals of one and of all; the rest is one
// record with their count, and neither a success nor a lock is among it.
func TestStage38f_RefusalsBounded(t *testing.T) {
	f := newFixture(t)
	var logs bytes.Buffer
	f.h = New(f.st, Options{Now: func() time.Time { return f.now }, Days: func() int { return 90 }, MaxPending: 1 << 20, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	fail := func(ip string, n int, at time.Time) {
		for i := range n {
			f.h.Note(rec(events.BindFail, fmt.Sprint("name", i), "mail", ip, at))
		}
	}
	// count is how many records with a name there are, and how many
	// attempts the record of the others counts.
	count := func(result string) (named, others int) {
		got, err := f.h.Find(Query{Result: result, Limit: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		for i := range got {
			if got[i].Data[DataOthers] == nil {
				named++
				continue
			}
			if got[i].Account != "" || got[i].ClientIP != "" {
				t.Errorf("the record of the others: %+v", got[i])
			}
			n, err := strconv.Atoi(fmt.Sprint(got[i].Data[DataCount]))
			if err != nil {
				t.Fatal(err)
			}
			others += n
		}
		return named, others
	}
	fail("192.0.2.10", maxWrongFrom+50, t0)
	if n, more := count(ResultFail); n != maxWrongFrom || more != 50 {
		t.Errorf("of one address: %d kept, %d counted", n, more)
	}
	for i := range 10 {
		fail(fmt.Sprint("198.51.100.", i), maxWrongFrom, t0)
	}
	if n, more := count(ResultFail); n != maxWrong || more != 50+11*maxWrongFrom-maxWrong {
		t.Errorf("of all addresses: %d kept, %d counted", n, more)
	}
	for a := range 7 {
		for i := range maxRefusedFrom + 10 {
			r := rec(events.WebBlocked, fmt.Sprint("name", i), "", fmt.Sprint("203.0.113.", a), t0)
			f.h.Note(r)
		}
	}
	if n, more := count(ResultBlocked); n != maxRefused || more != 7*(maxRefusedFrom+10)-maxRefused {
		t.Errorf("refusals before the password: %d kept, %d counted", n, more)
	}
	for i := range maxLocks + 10 {
		f.h.Note(rec([]string{events.Lock, events.Unlock}[i%2], fmt.Sprint("name", i), "mail", "192.0.2.10", t0))
		if i < 10 {
			f.h.Note(rec(events.BindOK, fmt.Sprint("name", i), "mail", "192.0.2.10", t0))
		}
	}
	locks, over := count(ResultLock)
	unlocks, over2 := count(ResultUnlock)
	if ok, _ := count(ResultOK); locks+unlocks != maxLocks || over+over2 != 10 || ok != 10 {
		t.Errorf("%d locks, %d more and %d sign-ins", locks+unlocks, over+over2, ok)
	}
	if n := strings.Count(logs.String(), "more of one kind in an hour"); n != 3 {
		t.Errorf("told %d times:\n%.500s", n, logs.String())
	}
	// The next hour begins anew.
	fail("192.0.2.10", 5, t0.Add(time.Hour))
	if n, _ := count(ResultFail); n != maxWrong+5 {
		t.Errorf("the next hour: %d", n-maxWrong)
	}
	if err := f.h.Flush(); err != nil {
		t.Fatal(err)
	}
	if st := f.check(t, chain.CheckOptions{}); st.Bad != nil || st.Lost != 0 || f.h.Dropped() != 0 {
		t.Errorf("the check: %+v", st)
	}
}

// TestStage38f_NameClipped: a name takes at most half a KiB of a record,
// whatever its letters become in JSON.
func TestStage38f_NameClipped(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{strings.Repeat("\x01", 1000), strings.Repeat("щ", 500), strings.Repeat("\xff", 1000), strings.Repeat(`"`, 1000)} {
		f.h.Note(rec(events.BindFail, name, "mail", "192.0.2.10", t0))
	}
	long := "cn=" + strings.Repeat("a", 200) + ",ou=users,dc=example,dc=org"
	f.h.Note(rec(events.BindFail, long, "mail", "192.0.2.10", t0))
	recs := f.all(t)
	if len(recs) != 5 {
		t.Fatalf("%d records", len(recs))
	}
	whole := 0
	for _, r := range recs {
		raw, err := encode(&r)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) > maxName+500 {
			t.Errorf("a record of %d bytes", len(raw))
		}
		if r.Account == long {
			whole++
		} else if !strings.HasSuffix(r.Account, "…") {
			t.Errorf("not said to be cut: %.40q", r.Account)
		}
	}
	if whole != 1 {
		t.Error("an ordinary name is cut")
	}
}
