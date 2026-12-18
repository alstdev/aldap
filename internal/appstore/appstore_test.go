package appstore

import (
	"bytes"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/profile"
	"aldap/internal/store"
)

// memStore is a store in memory with the semantics of internal/store.
type memStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMem() *memStore { return &memStore{data: map[string][]byte{}} }

func (m *memStore) Get(bucket, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[bucket+"\x00"+key]
	if !ok {
		return nil, store.ErrNotFound
	}
	return slices.Clone(v), nil
}

func (m *memStore) Put(bucket, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[bucket+"\x00"+key] = slices.Clone(value)
	return nil
}

func (m *memStore) Delete(bucket, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[bucket+"\x00"+key]; !ok {
		return store.ErrNotFound
	}
	delete(m.data, bucket+"\x00"+key)
	return nil
}

func (m *memStore) ForEach(bucket string, fn func(key string, value []byte) error) error {
	m.mu.Lock()
	keys := slices.Sorted(maps.Keys(m.data))
	m.mu.Unlock()
	for _, k := range keys {
		b, key, _ := strings.Cut(k, "\x00")
		if b != bucket {
			continue
		}
		v, err := m.Get(bucket, key)
		if err != nil {
			continue
		}
		if err := fn(key, v); err != nil {
			return err
		}
	}
	return nil
}

// cheap is the lowest cost the validator accepts, for fast tests.
var cheap = profile.Argon2Params{Time: 1, Memory: 8 * 1024, Threads: 1, KeyLen: 32, SaltLen: 16}

func newService(t *testing.T) (*Service, *memStore) {
	t.Helper()
	m := newMem()
	return New(m, Options{Now: func() time.Time { return time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) }, Hash: HashArgon2(cheap)}), m
}

func helpdesk() App {
	return App{Name: "helpdesk", Title: "Help desk", Listen: "127.0.0.1:6640", Base: "OU=Staff,DC=example,DC=org",
		Group: "CN=helpdesk-users,OU=Groups,DC=example,DC=org", Attrs: []string{"uid", "mail", "displayName"},
		BindDN: "cn=helpdesk-reader,ou=services,dc=example,dc=org"}
}

func TestGeneratePassword(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`^[A-Za-z0-9]{36}$`)
	seen := map[string]bool{}
	for range 200 {
		pw, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(pw) || seen[pw] {
			t.Fatalf("password %q", pw)
		}
		seen[pw] = true
	}
}

// TestService_Password: the password is given once, kept as a hash only,
// and a reissued one replaces it at once.
func TestService_Password(t *testing.T) {
	t.Parallel()
	s, m := newService(t)
	pw, err := s.Create(helpdesk(), "j.smith")
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) < 32 {
		t.Fatalf("password of %d characters", len(pw))
	}
	for k, v := range m.data {
		if strings.Contains(string(v), pw) {
			t.Fatalf("the password is kept in %q", k)
		}
	}
	verify := func(pw string) bool {
		t.Helper()
		h, _, err := s.PasswordHash("helpdesk")
		if err != nil {
			t.Fatal(err)
		}
		ph, err := profile.ParsePasswordHash(h)
		if err != nil {
			t.Fatal(err)
		}
		return ph.Verify([]byte(pw))
	}
	if !verify(pw) {
		t.Fatal("the hash does not take the password")
	}
	pw2, err := s.Reissue("helpdesk", "j.smith")
	if err != nil {
		t.Fatal(err)
	}
	if pw2 == pw || verify(pw) || !verify(pw2) {
		t.Fatal("the reissued password does not replace the old one")
	}
	if _, err := s.Reissue("nothing", "j.smith"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reissue of an unknown application: %v", err)
	}
	if _, err := s.Create(helpdesk(), "j.smith"); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if err := s.Delete("helpdesk"); err != nil {
		t.Fatal(err)
	}
	if len(m.data) != 0 {
		t.Fatalf("records after delete: %v", slices.Collect(maps.Keys(m.data)))
	}
	if _, _, err := s.PasswordHash("helpdesk"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hash after delete: %v", err)
	}
}

// TestService_Records: the applications and the edits survive a new
// service over the same store; an empty edit returns to the file.
func TestService_Records(t *testing.T) {
	t.Parallel()
	s, m := newService(t)
	if _, err := s.Create(helpdesk(), "j.smith"); err != nil {
		t.Fatal(err)
	}
	a := helpdesk()
	a.Title = "Service desk"
	if _, err := s.Update(a, "o.koval"); err != nil {
		t.Fatal(err)
	}
	title, on := "Wiki of the team", true
	if err := s.SetEdit("wiki", Edit{Title: &title, SecondFactor: &on}, "o.koval"); err != nil {
		t.Fatal(err)
	}
	s2 := New(m, Options{})
	apps, err := s2.Apps()
	if err != nil || len(apps) != 1 || apps[0].Title != "Service desk" || apps[0].CreatedBy != "j.smith" || apps[0].ChangedBy != "o.koval" {
		t.Fatalf("apps %+v %v", apps, err)
	}
	edits, err := s2.Edits()
	if err != nil || *edits["wiki"].Title != title || !*edits["wiki"].SecondFactor || edits["wiki"].ChangedBy != "o.koval" {
		t.Fatalf("edits %+v %v", edits, err)
	}
	if err := s2.SetEdit("wiki", Edit{}, "o.koval"); err != nil {
		t.Fatal(err)
	}
	if edits, _ := New(m, Options{}).Edits(); len(edits) != 0 {
		t.Fatalf("edits after the return to the file: %+v", edits)
	}
	if _, err := s2.Update(App{Name: "nothing", Title: "x", Listen: "x", Base: "dc=x", BindDN: "cn=x", Attrs: []string{"uid"}}, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of an unknown application: %v", err)
	}
	if err := s2.CloseNotice("fp-1", "j.smith"); err != nil {
		t.Fatal(err)
	}
	if fp, err := s2.NoticeClosed(); err != nil || fp != "fp-1" {
		t.Fatalf("notice %q %v", fp, err)
	}
}

func TestApp_Validate(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", MaxTitle+1)
	for name, change := range map[string]func(*App){
		"upper case name":        func(a *App) { a.Name = "Helpdesk" },
		"name with underscore":   func(a *App) { a.Name = "help_desk" },
		"name ending in hyphen":  func(a *App) { a.Name = "help-" },
		"name with digit first":  func(a *App) { a.Name = "1desk" },
		"long name":              func(a *App) { a.Name = strings.Repeat("a", 33) },
		"empty title":            func(a *App) { a.Title = " " },
		"long title":             func(a *App) { a.Title = long },
		"title on two lines":     func(a *App) { a.Title = "Help\ndesk" },
		"no listen":              func(a *App) { a.Listen = "" },
		"no base":                func(a *App) { a.Base = "" },
		"base not a DN":          func(a *App) { a.Base = "staff" },
		"group not a DN":         func(a *App) { a.Group = "helpdesk-users" },
		"no technical login":     func(a *App) { a.BindDN = "" },
		"filter does not parse":  func(a *App) { a.Filter = "(uid=*" },
		"long filter":            func(a *App) { a.Filter = "(description=" + strings.Repeat("x", MaxFilter) + ")" },
		"no attributes":          func(a *App) { a.Attrs = nil },
		"star":                   func(a *App) { a.Attrs = []string{"uid", "*"} },
		"attribute twice":        func(a *App) { a.Attrs = []string{"uid", "UID"} },
		"attribute with a space": func(a *App) { a.Attrs = []string{"display Name"} },
	} {
		a := helpdesk()
		change(&a)
		if err := a.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a := helpdesk()
	a.Group, a.Filter, a.Attrs = "", "(department=IT)", []string{"uid", "1.2.840.113556.1.4.656", "mail;binary"}
	if err := a.Validate(); err != nil {
		t.Errorf("valid application: %v", err)
	}
	empty := ""
	if err := (Edit{Group: &empty}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("an edit without a group: %v", err)
	}
}

// TestService_SnapshotRestore: a write the daemon could not apply is
// undone: the records of the name return as they were, a record created
// meanwhile is removed, and the cached lists are read again.
func TestService_SnapshotRestore(t *testing.T) {
	t.Parallel()
	s, m := newService(t)

	// A new application: before it, nothing was kept.
	empty, err := s.Snapshot("helpdesk")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(helpdesk(), "j.smith"); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(empty); err != nil {
		t.Fatal(err)
	}
	if len(m.data) != 0 {
		t.Fatalf("records after the undone create: %v", slices.Collect(maps.Keys(m.data)))
	}
	if apps, err := s.Apps(); err != nil || len(apps) != 0 {
		t.Fatalf("apps after the undone create: %+v %v", apps, err)
	}

	// A change and a reissue: the old values and the old password return.
	pw, err := s.Create(helpdesk(), "j.smith")
	if err != nil {
		t.Fatal(err)
	}
	title := "Wiki of the team"
	if err := s.SetEdit("wiki", Edit{Title: &title}, "j.smith"); err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(m.data)
	snap, err := s.Snapshot("helpdesk")
	if err != nil {
		t.Fatal(err)
	}
	a := helpdesk()
	a.Title = "Service desk"
	if _, err := s.Update(a, "o.koval"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reissue("helpdesk", "o.koval"); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if !maps.EqualFunc(before, m.data, bytes.Equal) {
		t.Fatal("the records differ from those before the change")
	}
	got, err := s.App("helpdesk")
	if err != nil || got.Title != "Help desk" {
		t.Fatalf("app after restore: %+v %v", got, err)
	}
	h, _, err := s.PasswordHash("helpdesk")
	if err != nil {
		t.Fatal(err)
	}
	if ph, err := profile.ParsePasswordHash(h); err != nil || !ph.Verify([]byte(pw)) {
		t.Fatalf("the first password does not work after restore: %v", err)
	}

	// The values over wiki are records of another name: kept.
	snapWiki, err := s.Snapshot("wiki")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetEdit("wiki", Edit{}, "j.smith"); err != nil {
		t.Fatal(err)
	}
	if err := s.Restore(snapWiki); err != nil {
		t.Fatal(err)
	}
	if edits, err := s.Edits(); err != nil || edits["wiki"].Title == nil || *edits["wiki"].Title != title {
		t.Fatalf("edits after restore: %+v %v", edits, err)
	}
}
