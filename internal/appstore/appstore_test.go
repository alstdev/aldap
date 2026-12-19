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

// failStore refuses every write, and the listing too with list, as a
// store that fails.
type failStore struct {
	*memStore
	err  error
	list bool
}

func (f failStore) Put(string, string, []byte) error { return f.err }

func (f failStore) Delete(string, string) error { return f.err }

func (f failStore) ForEach(bucket string, fn func(string, []byte) error) error {
	if f.list {
		return f.err
	}
	return f.memStore.ForEach(bucket, fn)
}

// TestService_UnknownName: every call on a name the console did not
// create is refused as not found, and nothing is written.
func TestService_UnknownName(t *testing.T) {
	t.Parallel()
	s, m := newService(t)
	if _, err := s.App("nothing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("App: %v", err)
	}
	if err := s.Delete("nothing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete: %v", err)
	}
	if _, err := s.Reissue("nothing", "j.smith"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reissue: %v", err)
	}
	if _, _, err := s.PasswordHash("nothing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("PasswordHash: %v", err)
	}
	if err := s.SetEdit("wiki", Edit{}, "j.smith"); err != nil {
		t.Errorf("return to the file without values: %v", err)
	}
	if len(m.data) != 0 {
		t.Fatalf("records written: %v", slices.Collect(maps.Keys(m.data)))
	}
}

// TestService_Forget: after Forget the service reads the store again (an
// unlocked or restored store).
func TestService_Forget(t *testing.T) {
	t.Parallel()
	s, m := newService(t)
	if _, err := s.Create(helpdesk(), "j.smith"); err != nil {
		t.Fatal(err)
	}
	other := helpdesk()
	other.Name, other.Listen = "wiki-console", "127.0.0.1:6641"
	if _, err := New(m, Options{Hash: HashArgon2(cheap)}).Create(other, "o.koval"); err != nil {
		t.Fatal(err)
	}
	if apps, _ := s.Apps(); len(apps) != 1 {
		t.Fatalf("cached applications: %+v", apps)
	}
	s.Forget()
	if apps, err := s.Apps(); err != nil || len(apps) != 2 || apps[1].Name != "wiki-console" {
		t.Fatalf("applications after Forget: %+v %v", apps, err)
	}
}

// TestService_Corrupted: a damaged record is reported as corrupted, never
// read as an empty application, password or notice.
func TestService_Corrupted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, key string
		call      func(s *Service) error
	}{
		{"application", prefixApp + "helpdesk", func(s *Service) error { _, err := s.Apps(); return err }},
		{"edit", prefixEdit + "wiki", func(s *Service) error { _, err := s.Edits(); return err }},
		{"password", prefixPassword + "helpdesk", func(s *Service) error { _, _, err := s.PasswordHash("helpdesk"); return err }},
		{"password without hash", prefixPassword + "helpdesk", func(s *Service) error { _, _, err := s.PasswordHash("helpdesk"); return err }},
		{"notice", keyNotice, func(s *Service) error { _, err := s.NoticeClosed(); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, m := newService(t)
			raw := []byte("{not json")
			if tc.name == "password without hash" {
				raw = []byte(`{"hash":""}`)
			}
			if err := m.Put(store.BucketConsoleApps, tc.key, raw); err != nil {
				t.Fatal(err)
			}
			if err := tc.call(s); !errors.Is(err, store.ErrCorrupted) {
				t.Fatalf("damaged record: %v", err)
			}
		})
	}
}

// TestService_StoreFails: a failing store refuses the change and the
// service does not report it as done.
func TestService_StoreFails(t *testing.T) {
	t.Parallel()
	boom := errors.New("disk full")
	s, m := newService(t)
	if _, err := s.Create(helpdesk(), "j.smith"); err != nil {
		t.Fatal(err)
	}
	unreadable := New(failStore{memStore: m, err: boom, list: true}, Options{Hash: HashArgon2(cheap)})
	if _, err := unreadable.Apps(); !errors.Is(err, boom) {
		t.Errorf("Apps: %v", err)
	}
	if _, err := unreadable.Reissue("helpdesk", "j.smith"); !errors.Is(err, boom) {
		t.Errorf("Reissue, unreadable: %v", err)
	}
	broken := New(failStore{memStore: m, err: boom}, Options{Hash: HashArgon2(cheap)})
	other := helpdesk()
	other.Name = "wiki-console"
	if _, err := broken.Create(other, "j.smith"); !errors.Is(err, boom) {
		t.Errorf("Create: %v", err)
	}
	if _, err := broken.Reissue("helpdesk", "j.smith"); !errors.Is(err, boom) {
		t.Errorf("Reissue: %v", err)
	}
	if err := broken.Delete("helpdesk"); !errors.Is(err, boom) {
		t.Errorf("Delete: %v", err)
	}
	title := "Wiki"
	if err := broken.SetEdit("wiki", Edit{Title: &title}, "j.smith"); !errors.Is(err, boom) {
		t.Errorf("SetEdit: %v", err)
	}
	if err := broken.CloseNotice("fp-1", "j.smith"); !errors.Is(err, boom) {
		t.Errorf("CloseNotice: %v", err)
	}
	if apps, _ := broken.Apps(); len(apps) != 1 || apps[0].Name != "helpdesk" {
		t.Errorf("applications the failing service reports: %+v", apps)
	}
	if apps, err := s.Apps(); err != nil || len(apps) != 1 {
		t.Fatalf("applications after the refused changes: %+v %v", apps, err)
	}
}

// TestFieldError: a refused value names its field and matches ErrInvalid.
func TestFieldError(t *testing.T) {
	t.Parallel()
	a := helpdesk()
	a.Listen = ""
	err := a.Validate()
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "listen" || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("refusal: %v", err)
	}
}

// TestEdit_Passwords (SPEC §31.2, §31.9): the passwords an application
// of the file takes are one of the values of the file keys, and the
// limit of the age is 0 or within its bounds.
func TestEdit_Passwords(t *testing.T) {
	t.Parallel()
	s := func(v string) *string { return &v }
	n := func(v int64) *int64 { return &v }
	tests := []struct {
		name string
		e    Edit
		ok   bool
	}{
		{"main", Edit{Password: s("main")}, true},
		{"per profile", Edit{Password: s("per_profile"), AppPassword: s("own"), AppPasswordMaxAgeS: n(MinAppPasswordMaxAgeS)}, true},
		{"either", Edit{Password: s("main_or_per_profile"), AppPassword: s("generated"), AppPasswordMaxAgeS: n(MaxAppPasswordMaxAgeS)}, true},
		{"no limit", Edit{AppPasswordMaxAgeS: n(0)}, true},
		{"unknown password", Edit{Password: s("both")}, false},
		{"empty password", Edit{Password: s("")}, false},
		{"unknown app_password", Edit{AppPassword: s("random")}, false},
		{"limit too short", Edit{AppPasswordMaxAgeS: n(MinAppPasswordMaxAgeS - 1)}, false},
		{"limit too long", Edit{AppPasswordMaxAgeS: n(MaxAppPasswordMaxAgeS + 1)}, false},
		{"negative limit", Edit{AppPasswordMaxAgeS: n(-1)}, false},
	}
	for _, tc := range tests {
		err := tc.e.Validate()
		if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.e.Empty() {
			t.Errorf("%s: an edit with a value is empty", tc.name)
		}
	}
	if !(Edit{}).Empty() {
		t.Error("an edit without values is not empty")
	}
}
