package inactivity

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

const (
	day     = 24 * time.Hour
	limit   = 30 * day
	warning = 14 * day
)

type fixture struct {
	dir          string
	half1, half2 []byte
	st           *store.Store
	now          time.Time
	tr           *Tracker
	// horizon is the horizon of the states: ByWarning unless a test
	// sets its own.
	horizon time.Duration
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: filepath.Join(t.TempDir(), "store"), now: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC), horizon: ByWarning}
	f.half1, f.half2 = make([]byte, 32), make([]byte, 32)
	for i := range f.half1 {
		f.half1[i], f.half2[i] = byte(i), byte(100+i)
	}
	if err := store.Init(f.dir, f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	f.open(t, true)
	return f
}

// open opens the store again (unlocked or not) with a new tracker that
// keeps the limits of the old one.
func (f *fixture) open(t *testing.T, unlock bool) {
	t.Helper()
	var limits Limits
	if f.tr != nil {
		limits = f.tr.limits
	}
	if f.st != nil {
		_ = f.st.Close()
	}
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if unlock {
		if err := st.Unlock(f.half1, f.half2); err != nil {
			t.Fatal(err)
		}
	}
	f.st = st
	f.tr = New(st, func() time.Time { return f.now })
	f.tr.limits = limits
}

func (f *fixture) note(t *testing.T, l Limits) {
	t.Helper()
	if err := f.tr.Note(l); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) sweep(t *testing.T, accounts ...Account) []string {
	t.Helper()
	got, err := f.tr.Sweep(accounts)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		return nil
	}
	out := make([]string, 0, len(got))
	for _, l := range got {
		s := l.Key
		if l.Profile != "" {
			s += "@" + l.Profile
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (f *fixture) records(t *testing.T, prefix string) []string {
	t.Helper()
	keys, err := f.st.Keys(store.BucketInactivity)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range keys {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

func accountRule() Limits { return Limits{Account: Rule{After: limit, Warning: warning}} }

func appRule(profiles ...string) Limits {
	l := Limits{Apps: map[string]Rule{}}
	for _, p := range profiles {
		l.Apps[p] = Rule{After: limit, Warning: warning}
	}
	return l
}

// TestTracker_TurnedOn: accounts present when the limit is turned on
// count from their last action, never locked earlier than the warning
// period after the change; without an action they count from the change
// (SPEC §34.2, TESTING.md 288, 291).
func TestTracker_TurnedOn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	f.note(t, accountRule())
	accounts := func() []Account {
		return []Account{
			{Key: "aa", Profiles: []string{"mail"}, Last: t0.Add(-100 * day)},
			{Key: "bb", Profiles: []string{"mail"}, Last: t0.Add(-20 * day)},
			{Key: "cc", Profiles: []string{"mail"}},
		}
	}
	if got := f.sweep(t, accounts()...); got != nil {
		t.Fatalf("locked at the change: %v", got)
	}
	f.now = t0.Add(warning - time.Minute)
	if got := f.sweep(t, accounts()...); got != nil {
		t.Fatalf("locked within the warning period: %v", got)
	}
	f.now = t0.Add(warning)
	if got := f.sweep(t, accounts()...); !slices.Equal(got, []string{"aa", "bb"}) {
		t.Fatalf("after the warning period: %v, want aa and bb", got)
	}
	f.now = t0.Add(limit - time.Minute)
	if got := f.sweep(t, accounts()...); got != nil {
		t.Fatalf("cc locked before the limit from the change: %v", got)
	}
	f.now = t0.Add(limit)
	if got := f.sweep(t, accounts()...); !slices.Equal(got, []string{"cc"}) {
		t.Fatalf("at the limit from the change: %v, want cc", got)
	}
	for _, k := range []string{"aa", "bb", "cc"} {
		if r := f.tr.Refusal(k, "mail"); r != ReasonAccount {
			t.Errorf("%s: refusal %q", k, r)
		}
		if l, ok := f.tr.AccountLocked(k); !ok || l.AfterD() != limit {
			t.Errorf("%s: lock %+v %v", k, l, ok)
		}
	}
	if got := f.sweep(t, accounts()...); got != nil {
		t.Fatalf("locked twice: %v", got)
	}
}

// TestTracker_BindIsActivity: a bind in any application is an action of
// the account; for an application only a bind in it counts (SPEC §34.1,
// TESTING.md 289, 290).
func TestTracker_BindIsActivity(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := accountRule()
	l.Apps = appRule("chat").Apps
	f.note(t, l)
	acc := Account{Key: "aa", Profiles: []string{"chat", "mail"}}
	f.sweep(t, acc)
	f.now = t0.Add(20 * day)
	if err := f.tr.Bound("aa", "mail"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(limit)
	if got := f.sweep(t, acc); !slices.Equal(got, []string{"aa@chat"}) {
		t.Fatalf("got %v, want only the access to chat", got)
	}
	if r := f.tr.Refusal("aa", "chat"); r != ReasonApp {
		t.Errorf("chat: %q", r)
	}
	if r := f.tr.Refusal("aa", "mail"); r != "" {
		t.Errorf("mail: %q", r)
	}
	f.now = t0.Add(50*day - time.Minute)
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("account locked before the limit from its last bind: %v", got)
	}
	f.now = t0.Add(50 * day)
	if got := f.sweep(t, acc); !slices.Equal(got, []string{"aa"}) {
		t.Fatalf("got %v, want the account", got)
	}
	if r := f.tr.Refusal("aa", "mail"); r != ReasonAccount {
		t.Errorf("mail after the account lock: %q", r)
	}
}

// TestTracker_MarkIsActivity: the mark of activity keeps the account (not
// an application) unlocked (SPEC §34.1, §32.3).
func TestTracker_MarkIsActivity(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := accountRule()
	l.Apps = appRule("chat").Apps
	f.note(t, l)
	f.sweep(t, Account{Key: "aa", Profiles: []string{"chat"}})
	f.now = t0.Add(limit)
	got := f.sweep(t, Account{Key: "aa", Profiles: []string{"chat"}, Last: t0.Add(25 * day)})
	if !slices.Equal(got, []string{"aa@chat"}) {
		t.Fatalf("got %v, want only the access to chat", got)
	}
}

// TestTracker_NewAccount: an account that gets access after the first
// pass counts from then, whatever its earlier actions (SPEC §34.2).
func TestTracker_NewAccount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	f.note(t, accountRule())
	f.sweep(t, Account{Key: "aa", Last: t0})
	t1 := t0.Add(40 * day)
	f.now = t1
	newcomer := Account{Key: "dd", Last: t0.Add(-200 * day)}
	if got := f.sweep(t, Account{Key: "aa", Last: t1}, newcomer); got != nil {
		t.Fatalf("got %v at its access", got)
	}
	f.now = t1.Add(limit - time.Minute)
	if got := f.sweep(t, Account{Key: "aa", Last: f.now}, newcomer); got != nil {
		t.Fatalf("got %v before the limit from its access", got)
	}
	f.now = t1.Add(limit)
	if got := f.sweep(t, Account{Key: "aa", Last: f.now}, newcomer); !slices.Equal(got, []string{"dd"}) {
		t.Fatalf("got %v, want dd", got)
	}
}

// TestTracker_LeftAndBack: an account that left the selection and came
// back counts from its return (SPEC §34.2).
func TestTracker_LeftAndBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	f.note(t, appRule("chat"))
	f.sweep(t, Account{Key: "aa", Profiles: []string{"chat"}}, Account{Key: "bb", Profiles: []string{"chat"}})
	f.now = t0.Add(day)
	f.sweep(t, Account{Key: "bb", Profiles: []string{"chat"}})
	if got := f.records(t, prefixStartApp); !slices.Equal(got, []string{"sp/chat/bb"}) {
		t.Fatalf("starts %v", got)
	}
	back := t0.Add(20 * day)
	f.now = back
	both := []Account{{Key: "aa", Profiles: []string{"chat"}}, {Key: "bb", Profiles: []string{"chat"}}}
	f.sweep(t, both...)
	f.now = t0.Add(limit)
	if got := f.sweep(t, both...); !slices.Equal(got, []string{"bb@chat"}) {
		t.Fatalf("got %v, want bb only", got)
	}
	f.now = back.Add(limit)
	if got := f.sweep(t, both...); !slices.Equal(got, []string{"aa@chat"}) {
		t.Fatalf("got %v, want aa at the limit from its return", got)
	}
}

// TestTracker_Exempt: the service account and the emergency administrator
// are never counted (SPEC §34.2).
func TestTracker_Exempt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.note(t, Limits{Account: Rule{After: limit, Warning: warning}, Apps: appRule("chat").Apps})
	acc := Account{Key: "ee", Profiles: []string{"chat"}, Exempt: true}
	f.sweep(t, acc)
	f.now = f.now.Add(10 * limit)
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("exempt account locked: %v", got)
	}
	if got := f.records(t, ""); slices.ContainsFunc(got, func(k string) bool { return strings.HasSuffix(k, "/ee") }) {
		t.Fatalf("records of an exempt account: %v", got)
	}
}

// TestTracker_Shortened: a limit shortened is in force from the change,
// so nobody is locked earlier than the warning period after it; a longer
// one keeps the time of the earlier change; without a warning the lock
// may come at the change (SPEC §34.2, TESTING.md 291).
func TestTracker_Shortened(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	f.note(t, Limits{Account: Rule{After: 90 * day, Warning: warning}})
	acc := Account{Key: "aa", Last: t0}
	f.sweep(t, acc)
	t1 := t0.Add(60 * day)
	f.now = t1
	f.note(t, accountRule())
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("locked at the change: %v", got)
	}
	f.now = t1.Add(warning - time.Minute)
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("locked within the warning period: %v", got)
	}
	f.now = t1.Add(warning)
	if got := f.sweep(t, acc); !slices.Equal(got, []string{"aa"}) {
		t.Fatalf("got %v, want aa", got)
	}

	g := newFixture(t)
	g.note(t, accountRule())
	g.sweep(t, acc)
	g.now = t0.Add(day)
	g.note(t, Limits{Account: Rule{After: 40 * day, Warning: warning}})
	g.now = t0.Add(40 * day)
	if got := g.sweep(t, acc); !slices.Equal(got, []string{"aa"}) {
		t.Fatalf("longer limit: got %v, want aa at the limit from its action", got)
	}

	h := newFixture(t)
	h.note(t, Limits{Account: Rule{After: limit}})
	if got := h.sweep(t, Account{Key: "aa", Last: t0.Add(-limit)}); !slices.Equal(got, []string{"aa"}) {
		t.Fatalf("without a warning: got %v, want aa", got)
	}
}

// TestTracker_Restore gives access back: the counting starts again from
// then (SPEC §34.4).
func TestTracker_Restore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := accountRule()
	l.Apps = appRule("chat").Apps
	f.note(t, l)
	acc := Account{Key: "aa", Profiles: []string{"chat"}}
	f.sweep(t, acc)
	f.now = t0.Add(limit)
	if got := f.sweep(t, acc); !slices.Equal(got, []string{"aa", "aa@chat"}) {
		t.Fatalf("got %v", got)
	}
	if _, err := f.tr.Restore("bb", ""); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("restore of an account not locked: %v", err)
	}
	lock, err := f.tr.Restore("aa", "")
	if err != nil || lock.At != t0.Add(limit) || lock.AfterD() != limit {
		t.Fatalf("restore: %+v %v", lock, err)
	}
	if r := f.tr.Refusal("aa", "chat"); r != ReasonApp {
		t.Fatalf("chat after the account came back: %q", r)
	}
	if _, err := f.tr.Restore("aa", "chat"); err != nil {
		t.Fatal(err)
	}
	if r := f.tr.Refusal("aa", "chat"); r != "" {
		t.Fatalf("after restore: %q", r)
	}
	if _, err := f.tr.Restore("aa", "chat"); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("second restore: %v", err)
	}
	f.now = t0.Add(2*limit - time.Minute)
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("locked again before the limit from the restore: %v", got)
	}
	f.now = t0.Add(2 * limit)
	if got := f.sweep(t, acc); !slices.Equal(got, []string{"aa", "aa@chat"}) {
		t.Fatalf("got %v", got)
	}
}

// TestTracker_RuleOff: a rule turned off leaves the locks and drops the
// records only it needed (decision «Locks for inactivity after the rule
// is turned off»).
func TestTracker_RuleOff(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	l := accountRule()
	l.Apps = appRule("chat").Apps
	f.note(t, l)
	acc := Account{Key: "aa", Profiles: []string{"chat"}}
	f.sweep(t, acc)
	f.now = t0.Add(day)
	if err := f.tr.Bound("aa", "chat"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(day + limit)
	f.sweep(t, acc)
	f.note(t, Limits{Apps: appRule("chat").Apps})
	if got := f.records(t, prefixStartAccount); got != nil {
		t.Fatalf("starts of the account rule kept: %v", got)
	}
	if got := f.records(t, prefixBind); got == nil {
		t.Fatal("binds dropped while the application rule needs them")
	}
	f.note(t, Limits{})
	for _, p := range []string{prefixBind, prefixStartApp, prefixStartAccount, keyLimitAccount, prefixLimitApp} {
		if got := f.records(t, p); got != nil {
			t.Errorf("%s kept: %v", p, got)
		}
	}
	if r := f.tr.Refusal("aa", "chat"); r != ReasonAccount {
		t.Fatalf("lock gone with the rule: %q", r)
	}
	if got := f.sweep(t, acc); got != nil {
		t.Fatalf("locked without a rule: %v", got)
	}
}

// TestTracker_Bound writes a bind only while a rule needs it, at most once
// an hour.
func TestTracker_Bound(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if err := f.tr.Bound("aa", "chat"); err != nil {
		t.Fatal(err)
	}
	if got := f.records(t, prefixBind); got != nil {
		t.Fatalf("bind written without a rule: %v", got)
	}
	f.note(t, appRule("chat"))
	if err := f.tr.Bound("aa", "mail"); err != nil {
		t.Fatal(err)
	}
	if got := f.records(t, prefixBind); got != nil {
		t.Fatalf("bind of an application without a rule: %v", got)
	}
	read := func() time.Time {
		r, err := f.tr.read()
		if err != nil {
			t.Fatal(err)
		}
		return r.binds["b/chat/aa"]
	}
	t0 := f.now
	for _, d := range []time.Duration{0, time.Minute, time.Hour - time.Second} {
		f.now = t0.Add(d)
		if err := f.tr.Bound("aa", "chat"); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(); !got.Equal(t0) {
		t.Fatalf("bind %s, want %s", got, t0)
	}
	f.now = t0.Add(time.Hour)
	if err := f.tr.Bound("aa", "chat"); err != nil {
		t.Fatal(err)
	}
	if got := read(); !got.Equal(f.now) {
		t.Fatalf("bind %s, want %s", got, f.now)
	}
	f.note(t, accountRule())
	if err := f.tr.Bound("aa", "mail"); err != nil {
		t.Fatal(err)
	}
	if got := f.records(t, "b/mail/"); got == nil {
		t.Fatal("bind not written under the account rule")
	}
}

// TestTracker_Load: the locks come back after a restart; while the store
// is locked the keys alone still lock.
func TestTracker_Load(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	t0 := f.now
	f.note(t, Limits{Account: Rule{After: limit}, Apps: map[string]Rule{"a/b": {After: limit}}})
	if err := f.tr.Bound("bb", "a/b"); err != nil {
		t.Fatal(err)
	}
	f.now = t0.Add(limit)
	got := f.sweep(t, Account{Key: "aa", Profiles: []string{"a/b"}, Last: t0}, Account{Key: "bb", Profiles: []string{"a/b"}, Last: f.now})
	if !slices.Equal(got, []string{"aa", "aa@a/b", "bb@a/b"}) {
		t.Fatalf("got %v", got)
	}
	for _, unlock := range []bool{true, false} {
		f.open(t, unlock)
		if r := f.tr.Refusal("aa", "x"); r != "" {
			t.Fatalf("before Load: %q", r)
		}
		err := f.tr.Load()
		if err != nil {
			t.Fatalf("unlocked=%v: %v", unlock, err)
		}
		if r := f.tr.Refusal("aa", "x"); r != ReasonAccount {
			t.Errorf("unlocked=%v: aa %q", unlock, r)
		}
		if r := f.tr.Refusal("bb", "a/b"); r != ReasonApp {
			t.Errorf("unlocked=%v: bb %q", unlock, r)
		}
		if r := f.tr.Refusal("bb", "x"); r != "" {
			t.Errorf("unlocked=%v: bb elsewhere %q", unlock, r)
		}
	}
	if r := (*Tracker)(nil).Refusal("aa", "x"); r != "" {
		t.Errorf("nil tracker: %q", r)
	}
}

// TestTracker_Forget deletes every record of an account (SPEC §27.5).
func TestTracker_Forget(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	l := accountRule()
	l.Apps = appRule("chat").Apps
	f.note(t, l)
	accs := []Account{{Key: "aa", Profiles: []string{"chat"}}, {Key: "bb", Profiles: []string{"chat"}}}
	f.sweep(t, accs...)
	if err := f.tr.Bound("aa", "chat"); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(limit)
	f.sweep(t, accs...)
	if err := f.tr.Forget("aa"); err != nil {
		t.Fatal(err)
	}
	for _, k := range f.records(t, "") {
		if strings.HasSuffix(k, "/aa") {
			t.Errorf("kept %s", k)
		}
	}
	if r := f.tr.Refusal("aa", "chat"); r != "" {
		t.Errorf("aa: %q", r)
	}
	if r := f.tr.Refusal("bb", "chat"); r != ReasonAccount {
		t.Errorf("bb: %q", r)
	}
}

// TestSplitKey_Cases: the account key is the end of every record of an
// account, whatever the name of the application holds.
func TestSplitKey_Cases(t *testing.T) {
	for _, tt := range []struct {
		key, before, account string
		lock                 bool
	}{
		{lockKey("k1", ""), prefixLockAccount, "k1", true},
		{lockKey("k1", "a/b"), prefixLockApp + "a/b/", "k1", true},
		{prefixBind + "app/k1", prefixBind + "app/", "k1", false},
		{prefixStartAccount + "k1", prefixStartAccount, "k1", false},
		{prefixStartApp + "app/k1", prefixStartApp + "app/", "k1", false},
		{"other", "other", "", false},
	} {
		before, account := SplitKey(tt.key)
		if before != tt.before || account != tt.account || IsLock(before) != tt.lock || IsLock(tt.key) != tt.lock {
			t.Errorf("%q: %q, %q, lock %v", tt.key, before, account, IsLock(tt.key))
		}
	}
}

// TestTracker_Active: a bind needs its account while a limit is in force
// there or somebody is locked, whole or there.
func TestTracker_Active(t *testing.T) {
	f := newFixture(t)
	check := func(when string, app, other bool) {
		t.Helper()
		if f.tr.Active("app") != app || f.tr.Active("other") != other {
			t.Errorf("%s: app %v, other %v", when, f.tr.Active("app"), f.tr.Active("other"))
		}
	}
	check("without limits", false, false)
	f.note(t, appRule("app"))
	check("a limit of one application", true, false)
	f.note(t, Limits{})
	put := func(key string) {
		t.Helper()
		if err := f.st.Put(store.BucketInactivity, key, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
		if err := f.tr.Load(); err != nil {
			t.Fatal(err)
		}
	}
	put(lockKey("k1", "app"))
	check("a lock in one application", true, false)
	put(lockKey("k2", ""))
	check("a lock of an account", true, true)
	var none *Tracker
	if none.Active("app") {
		t.Error("no tracker, yet active")
	}
}

// TestTracker_Alone: nothing else changes the records meanwhile, and the
// error of the work is returned.
func TestTracker_Alone(t *testing.T) {
	f := newFixture(t)
	want := errors.New("work")
	for _, tr := range []*Tracker{f.tr, nil} {
		err := tr.Alone(func() error {
			if tr != nil && tr.op.TryLock() {
				t.Error("the records can be changed meanwhile")
			}
			return want
		})
		if !errors.Is(err, want) {
			t.Errorf("error %v", err)
		}
	}
}
