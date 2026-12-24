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
