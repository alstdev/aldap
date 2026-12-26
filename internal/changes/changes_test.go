package changes

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// newLog opens a new store and a log over it; the clock is *at.
func newLog(t *testing.T, at *time.Time) (*Log, *store.Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := make([]byte, store.HalfBytes), make([]byte, store.HalfBytes)
	for _, h := range [][]byte{h1, h2} {
		if _, err := rand.Read(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	return New(st, func() time.Time { return *at }), st, dir
}

func fields(list []Record) []string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		out = append(out, r.Field)
	}
	return out
}

var t0 = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

// TestLog_Add: a record has the value before and after, who made the
// change, when and from where; a secret has no value, whatever the caller
// gave, and the file of the store shows none of it (SPEC §42.3).
func TestLog_Add(t *testing.T) {
	at := t0
	l, st, dir := newLog(t, &at)
	const was, is, hidden = `"VALUE-was-7Q"`, `"VALUE-is-7Q"`, `"VALUE-secret-7Q"`
	if err := l.Add("a.admin", "192.0.2.10", []Change{
		{Field: "web.portal.org_name", From: was, To: is, Origin: OriginConsole},
		{Field: "upstream.ad.bind_password", From: hidden, To: hidden, Secret: true, Origin: OriginFile},
	}); err != nil {
		t.Fatal(err)
	}
	list, more, err := l.List(Query{})
	if err != nil || more || len(list) != 2 {
		t.Fatalf("%+v %v %v", list, more, err)
	}
	// The records of one action keep their order; the newest goes first.
	secret, name := list[0], list[1]
	if name.Field != "web.portal.org_name" || name.From != was || name.To != is || name.Origin != OriginConsole || name.By != "a.admin" ||
		name.IP != "192.0.2.10" || !name.Time.Equal(t0) || name.Secret || name.ID == "" {
		t.Errorf("the setting: %+v", name)
	}
	if secret.Field != "upstream.ad.bind_password" || !secret.Secret || secret.From != "" || secret.To != "" || secret.Origin != OriginFile {
		t.Errorf("the secret: %+v", secret)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) == 0 {
		t.Fatalf("%v %v", files, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, open := range []string{"VALUE-was-7Q", "VALUE-is-7Q", "VALUE-secret-7Q", "a.admin", "192.0.2.10", "org_name", "bind_password"} {
			if bytes.Contains(raw, []byte(open)) {
				t.Errorf("%s holds %q in the open", f.Name(), open)
			}
		}
	}
	if err := l.Add("a.admin", "", []Change{{Field: "x"}}); err == nil {
		t.Error("a closed store took a record")
	}
	if err := l.Add("a.admin", "", []Change{{To: "1"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a record without a field: %v", err)
	}
	if err := l.Add("a.admin", "", nil); err != nil {
		t.Errorf("no changes: %v", err)
	}
}

// TestLog_List: the newest first, by key and page by page.
func TestLog_List(t *testing.T) {
	at := t0
	l, _, _ := newLog(t, &at)
	for _, f := range []string{"a", "cache.ttl", "cache.ttl_max", "cache", "profile.mail.title", "a"} {
		at = at.Add(time.Second)
		if err := l.Add("x", "", []Change{{Field: f, To: "1"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		q    Query
		want []string
		more bool
	}{
		{"all", Query{}, []string{"a", "profile.mail.title", "cache", "cache.ttl_max", "cache.ttl", "a"}, false},
		{"a key", Query{Field: "cache.ttl"}, []string{"cache.ttl"}, false},
		{"the keys under a key", Query{Field: "cache"}, []string{"cache", "cache.ttl_max", "cache.ttl"}, false},
		{"unknown", Query{Field: "b"}, nil, false},
		{"a page", Query{Limit: 2}, []string{"a", "profile.mail.title"}, true},
		{"exactly the last", Query{Field: "a", Limit: 2}, []string{"a", "a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, more, err := l.List(tc.q)
			if err != nil || more != tc.more || !slices.Equal(fields(got), tc.want) && len(got)+len(tc.want) > 0 {
				t.Errorf("%v %v %v, want %v %v", fields(got), more, err, tc.want, tc.more)
			}
		})
	}
	// Page after page, every record comes once.
	var all []string
	q := Query{Limit: 4}
	for {
		got, more, err := l.List(q)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, fields(got)...)
		if !more {
			break
		}
		q.Before = got[len(got)-1].ID
	}
	if want := []string{"a", "profile.mail.title", "cache", "cache.ttl_max", "cache.ttl", "a"}; !slices.Equal(all, want) {
		t.Errorf("the pages: %v, want %v", all, want)
	}
	for _, before := range []string{"zz", "../x", string(bytes.Repeat([]byte("a"), 65))} {
		if _, _, err := l.List(Query{Before: before}); !errors.Is(err, ErrInvalid) {
			t.Errorf("before %q: %v", before, err)
		}
	}
}

// TestLog_Prune: the records past the term go, and all of them with 0.
func TestLog_Prune(t *testing.T) {
	at := t0
	l, _, _ := newLog(t, &at)
	for _, days := range []int{0, 60, 89} {
		at = t0.AddDate(0, 0, days)
		if err := l.Add("x", "", []Change{{Field: "a", To: "1"}}); err != nil {
			t.Fatal(err)
		}
	}
	now := t0.AddDate(0, 0, 91)
	for _, tc := range []struct{ days, gone, left int }{{90, 1, 2}, {90, 0, 2}, {0, 2, 0}, {0, 0, 0}} {
		n, err := l.Prune(now, tc.days)
		if err != nil || n != tc.gone {
			t.Errorf("%d days: %d %v, want %d", tc.days, n, err, tc.gone)
		}
		if list, _, err := l.List(Query{}); err != nil || len(list) != tc.left {
			t.Errorf("%d days: %d left %v, want %d", tc.days, len(list), err, tc.left)
		}
	}
}

// TestLog_Chain is TESTING.md 482 and 483 for the log of values: a record
// changed, deleted or added behind the program is found; the end of the
// term and a term of 0 days keep the chain.
func TestLog_Chain(t *testing.T) {
	at := t0
	l, st, _ := newLog(t, &at)
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	if err := l.Add("anna.admin", "192.0.2.10", []Change{{Field: "a", From: "1", To: "2"}, {Field: "b", Secret: true, To: "never kept"}}); err != nil {
		t.Fatal(err)
	}
	at = t0.AddDate(0, 0, 60)
	if err := l.Add("anna.admin", "", []Change{{Field: "c", To: "3"}}); err != nil {
		t.Fatal(err)
	}
	check := func(what, want string, o chain.CheckOptions) chain.State {
		t.Helper()
		got, err := l.Check(o)
		if err != nil {
			t.Fatal(err)
		}
		reason := ""
		if got.Bad != nil {
			reason = got.Bad.Reason
		}
		if reason != want {
			t.Errorf("%s: %+v, want %q", what, got.Bad, want)
		}
		return got
	}
	first, head, ok, err := l.ChainEnd()
	if err != nil || !ok || first != 1 || head.N != 4 { // the note of the start and three records
		t.Fatalf("the end %d-%d, %v, %v", first, head.N, ok, err)
	}
	seal := chain.Point{Day: at.Format(time.RFC3339), At: at, Head: head}
	o := chain.CheckOptions{Points: []chain.Point{seal}, Kept: 1, Lawful: at.AddDate(0, 0, -90)}
	if got := check("as written", "", o); got.Records != 3 {
		t.Errorf("%+v", got)
	}
	// with changes the first record that has the text from, or deletes it.
	with := func(from, to string) (undo func()) {
		t.Helper()
		var key string
		var was []byte
		if err := st.DataUpdate(func(tx *store.Tx) error {
			keys, err := tx.Keys(store.BucketChangeValues)
			if err != nil {
				return err
			}
			for _, k := range keys {
				raw, err := tx.Get(store.BucketChangeValues, k)
				if err != nil {
					return err
				}
				if !bytes.Contains(raw, []byte(from)) {
					continue
				}
				key, was = k, bytes.Clone(raw)
				if to == "" {
					return tx.Delete(store.BucketChangeValues, k)
				}
				return tx.Put(store.BucketChangeValues, k, bytes.Replace(raw, []byte(from), []byte(to), 1))
			}
			return errors.New("no such record")
		}); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := st.DataUpdate(func(tx *store.Tx) error { return tx.Put(store.BucketChangeValues, key, was) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct{ from, to, want string }{
		{`"to":"2"`, `"to":"9"`, chain.Changed}, {"anna.admin", "eve.admin", chain.Changed}, {"192.0.2.10", "192.0.2.66", chain.Changed},
		{`"s":true`, `"s":false`, chain.Changed}, {`"f":"b"`, "", chain.Missing},
	} {
		undo := with(c.from, c.to)
		check(c.from+" → "+c.to, c.want, o)
		undo()
	}
	check("as it was", "", o)

	at = t0.AddDate(0, 0, 91)
	if n, err := l.Prune(at, 90); err != nil || n != 2 {
		t.Fatalf("%d deleted, %v", n, err)
	}
	o.Lawful = at.AddDate(0, 0, -90)
	if got := check("after the term", "", o); got.Records != 1 {
		t.Errorf("%+v", got)
	}
	check("deleted while the term is a year", chain.Early, chain.CheckOptions{Points: o.Points, Kept: 1, Lawful: at.AddDate(-1, 0, 0)})
	if n, err := l.Prune(at, 0); err != nil || n != 1 {
		t.Fatalf("%d deleted, %v", n, err)
	}
	check("a log that keeps nothing", "", chain.CheckOptions{Points: o.Points, Kept: 1, Lawful: at})
	if err := l.Add("anna.admin", "", []Change{{Field: "d", To: "4"}}); err != nil {
		t.Fatal(err)
	}
	if got := check("kept again", "", chain.CheckOptions{Points: o.Points, Kept: 1, Lawful: at}); got.Records != 1 {
		t.Errorf("%+v", got)
	}
}
