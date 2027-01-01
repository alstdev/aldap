// Package appstore keeps in the store what the admin console set about
// applications (SPEC §32.11): the applications it created, the values it
// set over the applications of the configuration file, the hash of the
// technical password of each application it created and the notice of
// values that do not apply that an administrator closed.
//
// Every record lives in store.BucketConsoleApps and is sealed by the
// store. The technical password is generated here, returned once and
// kept only as an argon2id hash: it cannot be shown again, only reissued.
package appstore

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/country"
	"aldap/internal/ldapfilter"
	"aldap/internal/profile"
	"aldap/internal/store"
)

// Sentinel errors, matched with errors.Is.
var (
	ErrNotFound = errors.New("no such application of the admin panel")
	ErrExists   = errors.New("an application with this name exists")
	ErrInvalid  = errors.New("invalid value")
)

// FieldError is a refused value: Field names its key in the request
// (name, title, listen, base, group, bind_dn, filter, attrs). It matches
// ErrInvalid.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }

// Unwrap returns the cause, which wraps ErrInvalid.
func (e *FieldError) Unwrap() error { return e.Err }

// invalid refuses the value of field.
func invalid(field, format string, args ...any) error {
	return &FieldError{Field: field, Err: fmt.Errorf("%w: %s: %s", ErrInvalid, field, fmt.Sprintf(format, args...))}
}

// Keys of the bucket.
const (
	prefixApp      = "app/"
	prefixPassword = "password/"
	prefixEdit     = "edit/"
	keyNotice      = "notice"
)

// Bounds of the values.
const (
	// PasswordLen is the length of a technical password: 36 characters
	// of 62 give about 214 bits (SPEC §32.11 asks for at least 32).
	PasswordLen = 36
	MaxTitle    = 128
	MaxDN       = 1024
	MaxFilter   = 4096
	MaxAttrs    = 64
	maxName     = 32
)

// passwordChars are the characters of a technical password: letters and
// digits only, so it survives every configuration format of a client.
const passwordChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// Store is the part of the store the package uses.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// App is an application created in the console.
type App struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// Listen is one address of [web.admin] console_listen.
	Listen string `json:"listen"`
	// Base is the subtree of the people of the application.
	Base string `json:"base"`
	// Group is the directory group a person must be a member of; empty:
	// none.
	Group string `json:"group,omitempty"`
	// Filter is an LDAP filter the people must match too; empty: none.
	Filter string `json:"filter,omitempty"`
	// Attrs are the attributes the application sees.
	Attrs []string `json:"attrs"`
	// SecondFactor asks for a 2FA code after the password.
	SecondFactor bool `json:"second_factor,omitempty"`
	// DataLocation and TransferBasis are data_location and transfer_basis
	// of the application (SPEC §47.5).
	DataLocation  string `json:"data_location,omitempty"`
	TransferBasis string `json:"transfer_basis,omitempty"`
	// BindDN is the DN of the technical login of the application.
	BindDN    string    `json:"bind_dn"`
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"created_by"`
	Changed   time.Time `json:"changed"`
	ChangedBy string    `json:"changed_by"`
}

// Edit holds the values the console set over an application of the
// configuration file; a nil field keeps the value of the file.
type Edit struct {
	Title        *string `json:"title,omitempty"`
	Group        *string `json:"group,omitempty"`
	SecondFactor *bool   `json:"second_factor,omitempty"`
	// Password, AppPassword and AppPasswordMaxAgeS are the passwords an
	// application with auth = "local" takes (SPEC §31.2, §31.9): the
	// values of profile.<name>.password, app_password and
	// app_password_max_age (seconds, 0 = no limit).
	Password           *string `json:"password,omitempty"`
	AppPassword        *string `json:"app_password,omitempty"`
	AppPasswordMaxAgeS *int64  `json:"app_password_max_age_s,omitempty"`
	// InactiveAfter, InactiveWarning and InactiveRestore are the keys of
	// the lock for inactivity of the application (SPEC §34.5) as the
	// file writes them: empty (the value of [vault.policy]), off or a
	// duration; self or admin.
	InactiveAfter   *string `json:"inactive_after,omitempty"`
	InactiveWarning *string `json:"inactive_warning,omitempty"`
	InactiveRestore *string `json:"inactive_restore,omitempty"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (SPEC §47.5).
	DataLocation  *string   `json:"data_location,omitempty"`
	TransferBasis *string   `json:"transfer_basis,omitempty"`
	Changed       time.Time `json:"changed"`
	ChangedBy     string    `json:"changed_by"`
}

// Empty reports an edit that sets nothing.
func (e Edit) Empty() bool {
	return e.Title == nil && e.Group == nil && e.SecondFactor == nil && e.Password == nil && e.AppPassword == nil && e.AppPasswordMaxAgeS == nil &&
		e.InactiveAfter == nil && e.InactiveWarning == nil && e.InactiveRestore == nil && e.DataLocation == nil && e.TransferBasis == nil
}

// password is the record of the technical password of an application.
type password struct {
	Hash   string    `json:"hash"`
	Issued time.Time `json:"issued"`
	By     string    `json:"by"`
}

// notice is the record of the notice an administrator closed.
type notice struct {
	Closed string    `json:"closed"`
	At     time.Time `json:"at"`
	By     string    `json:"by"`
}

// Service reads and writes the records. It caches them; every write goes
// through it.
type Service struct {
	st  Store
	now func() time.Time
	// hash makes the argon2id hash of a technical password.
	hash func(pw []byte) (string, error)

	mu    sync.Mutex
	apps  map[string]App
	edits map[string]Edit
}

// Options of New; zero values mean the defaults.
type Options struct {
	Now func() time.Time
	// Hash makes the hash of a technical password (default argon2id with
	// the SPEC §9 costs); tests pass cheaper costs.
	Hash func(pw []byte) (string, error)
}

// AppName returns the name of the application a record of the bucket is of:
// one of the console, or one of the file the console changed (edit). ok is
// false for any other record. The keys of records are readable while the
// store is locked.
func AppName(record string) (name string, edit, ok bool) {
	if name, ok = strings.CutPrefix(record, prefixEdit); ok {
		return name, true, true
	}
	name, ok = strings.CutPrefix(record, prefixApp)
	return name, false, ok
}

// New returns the service over st.
func New(st Store, o Options) *Service {
	s := &Service{st: st, now: o.Now, hash: o.Hash}
	if s.now == nil {
		s.now = time.Now
	}
	if s.hash == nil {
		s.hash = HashArgon2(profile.DefaultArgon2)
	}
	return s
}

// HashArgon2 returns a hash function with the costs p.
func HashArgon2(p profile.Argon2Params) func(pw []byte) (string, error) {
	return func(pw []byte) (string, error) {
		h, err := profile.HashPassword(pw, p)
		if err != nil {
			return "", err
		}
		return h.String(), nil
	}
}

// load reads the applications and the edits once; s.mu is held.
func (s *Service) load() error {
	if s.apps != nil {
		return nil
	}
	apps, edits := map[string]App{}, map[string]Edit{}
	err := s.st.ForEach(store.BucketConsoleApps, func(k string, raw []byte) error {
		switch {
		case strings.HasPrefix(k, prefixApp):
			var a App
			if err := json.Unmarshal(raw, &a); err != nil {
				return fmt.Errorf("appstore: %s: %w", k, store.ErrCorrupted)
			}
			apps[a.Name] = a
		case strings.HasPrefix(k, prefixEdit):
			var e Edit
			if err := json.Unmarshal(raw, &e); err != nil {
				return fmt.Errorf("appstore: %s: %w", k, store.ErrCorrupted)
			}
			edits[strings.TrimPrefix(k, prefixEdit)] = e
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.apps, s.edits = apps, edits
	return nil
}

// Forget drops the cache: the next read goes to the store (after the
// store is unlocked or restored).
func (s *Service) Forget() {
	s.mu.Lock()
	s.apps, s.edits = nil, nil
	s.mu.Unlock()
}

// Apps returns the applications of the console sorted by name.
func (s *Service) Apps() ([]App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	out := make([]App, 0, len(s.apps))
	for _, a := range s.apps {
		a.Attrs = slices.Clone(a.Attrs)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// App returns one application of the console.
func (s *Service) App(name string) (App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return App{}, err
	}
	a, ok := s.apps[name]
	if !ok {
		return App{}, fmt.Errorf("%q: %w", name, ErrNotFound)
	}
	a.Attrs = slices.Clone(a.Attrs)
	return a, nil
}

// Create keeps a new application and returns its technical password,
// the only time it is given. The caller checked the name against the
// configuration file and the merged configuration.
func (s *Service) Create(a App, by string) (string, error) {
	if err := a.Validate(); err != nil {
		return "", err
	}
	pw, rec, err := s.newPassword(by)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return "", err
	}
	if _, ok := s.apps[a.Name]; ok {
		return "", fmt.Errorf("%q: %w", a.Name, ErrExists)
	}
	now := s.now().UTC().Truncate(time.Second)
	a.Created, a.CreatedBy, a.Changed, a.ChangedBy = now, by, now, by
	if err := s.putJSON(prefixPassword+a.Name, rec); err != nil {
		return "", err
	}
	if err := s.putJSON(prefixApp+a.Name, a); err != nil {
		_ = s.st.Delete(store.BucketConsoleApps, prefixPassword+a.Name) //nolint:errcheck // the application was not kept; the hash alone is never used
		return "", err
	}
	s.apps[a.Name] = a
	return pw, nil
}

// Update replaces an application of the console; the name, the time of
// creation and the technical password stay.
func (s *Service) Update(a App, by string) (App, error) {
	if err := a.Validate(); err != nil {
		return App{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return App{}, err
	}
	cur, ok := s.apps[a.Name]
	if !ok {
		return App{}, fmt.Errorf("%q: %w", a.Name, ErrNotFound)
	}
	a.Created, a.CreatedBy = cur.Created, cur.CreatedBy
	a.Changed, a.ChangedBy = s.now().UTC().Truncate(time.Second), by
	if err := s.putJSON(prefixApp+a.Name, a); err != nil {
		return App{}, err
	}
	s.apps[a.Name] = a
	return a, nil
}

// Delete removes an application of the console and its technical
// password.
func (s *Service) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if _, ok := s.apps[name]; !ok {
		return fmt.Errorf("%q: %w", name, ErrNotFound)
	}
	if err := s.st.Delete(store.BucketConsoleApps, prefixApp+name); err != nil {
		return err
	}
	delete(s.apps, name)
	if err := s.st.Delete(store.BucketConsoleApps, prefixPassword+name); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// Reissue replaces the technical password of an application of the
// console: the old one stops at once. It returns the new one, the only
// time it is given.
func (s *Service) Reissue(name, by string) (string, error) {
	pw, rec, err := s.newPassword(by)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return "", err
	}
	if _, ok := s.apps[name]; !ok {
		return "", fmt.Errorf("%q: %w", name, ErrNotFound)
	}
	if err := s.putJSON(prefixPassword+name, rec); err != nil {
		return "", err
	}
	return pw, nil
}

// PasswordHash returns the argon2id hash of the technical password of an
// application of the console and when it was issued.
func (s *Service) PasswordHash(name string) (string, time.Time, error) {
	raw, err := s.st.Get(store.BucketConsoleApps, prefixPassword+name)
	if errors.Is(err, store.ErrNotFound) {
		return "", time.Time{}, fmt.Errorf("%q: %w", name, ErrNotFound)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	var rec password
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Hash == "" {
		return "", time.Time{}, fmt.Errorf("appstore: %s%s: %w", prefixPassword, name, store.ErrCorrupted)
	}
	return rec.Hash, rec.Issued, nil
}

// newPassword generates a technical password and its record.
func (s *Service) newPassword(by string) (string, password, error) {
	pw, err := GeneratePassword()
	if err != nil {
		return "", password{}, err
	}
	h, err := s.hash([]byte(pw))
	if err != nil {
		return "", password{}, fmt.Errorf("appstore: hash: %w", err)
	}
	return pw, password{Hash: h, Issued: s.now().UTC().Truncate(time.Second), By: by}, nil
}

// GeneratePassword returns PasswordLen characters of passwordChars drawn
// uniformly from crypto/rand.
func GeneratePassword() (string, error) {
	const limit = 256 - 256%len(passwordChars)
	out := make([]byte, 0, PasswordLen)
	buf := make([]byte, 64)
	for len(out) < PasswordLen {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("appstore: random: %w", err)
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < PasswordLen {
				out = append(out, passwordChars[int(b)%len(passwordChars)])
			}
		}
	}
	return string(out), nil
}

// Edits returns the values the console set over applications of the
// file, by name.
func (s *Service) Edits() (map[string]Edit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	out := make(map[string]Edit, len(s.edits))
	for k, v := range s.edits {
		out[k] = v
	}
	return out, nil
}

// SetEdit keeps the values set over the application name of the file;
// an empty edit returns every value to the file.
func (s *Service) SetEdit(name string, e Edit, by string) error {
	if err := e.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if e.Empty() {
		if _, ok := s.edits[name]; !ok {
			return nil
		}
		if err := s.st.Delete(store.BucketConsoleApps, prefixEdit+name); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		delete(s.edits, name)
		return nil
	}
	e.Changed, e.ChangedBy = s.now().UTC().Truncate(time.Second), by
	if err := s.putJSON(prefixEdit+name, e); err != nil {
		return err
	}
	s.edits[name] = e
	return nil
}

// NoticeClosed returns the fingerprint of the set of values that do not
// apply an administrator closed the notice for ("" = none).
func (s *Service) NoticeClosed() (string, error) {
	raw, err := s.st.Get(store.BucketConsoleApps, keyNotice)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var n notice
	if err := json.Unmarshal(raw, &n); err != nil {
		return "", fmt.Errorf("appstore: %s: %w", keyNotice, store.ErrCorrupted)
	}
	return n.Closed, nil
}

// CloseNotice keeps the fingerprint of the set the notice was closed
// for; a changed set shows the notice again.
func (s *Service) CloseNotice(fingerprint, by string) error {
	return s.putJSON(keyNotice, notice{Closed: fingerprint, At: s.now().UTC().Truncate(time.Second), By: by})
}

// Snapshot holds the records of one name as the store keeps them, to
// undo a change the service could not apply.
type Snapshot struct {
	name string
	recs map[string][]byte
}

// Snapshot reads the records of the name: the application, its technical
// password and the values set over an application of the file.
func (s *Service) Snapshot(name string) (Snapshot, error) {
	sn := Snapshot{name: name, recs: map[string][]byte{}}
	for _, prefix := range []string{prefixApp, prefixPassword, prefixEdit} {
		raw, err := s.st.Get(store.BucketConsoleApps, prefix+name)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return Snapshot{}, err
		default:
			sn.recs[prefix] = raw
		}
	}
	return sn, nil
}

// Restore puts the records of sn back: a record sn does not hold is
// removed.
func (s *Service) Restore(sn Snapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps, s.edits = nil, nil
	var errs []error
	for _, prefix := range []string{prefixApp, prefixPassword, prefixEdit} {
		key := prefix + sn.name
		if raw, ok := sn.recs[prefix]; ok {
			errs = append(errs, s.st.Put(store.BucketConsoleApps, key, raw))
		} else if err := s.st.Delete(store.BucketConsoleApps, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) putJSON(key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.st.Put(store.BucketConsoleApps, key, raw)
}

// nameRe is the name of an application of the console: it is the name of
// a profile, so it can be overridden from the environment too.
var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// attrRe is an attribute description: a name or an OID, with options.
var attrRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*|[0-9]+(\.[0-9]+)+)(;[A-Za-z0-9-]+)*$`)

// ValidName checks the name of a new application.
func ValidName(name string) error {
	if len(name) > maxName || !nameRe.MatchString(name) || strings.HasSuffix(name, "-") {
		return invalid("name", "Latin lowercase letters, digits and hyphens, at most %d, starting with a letter", maxName)
	}
	return nil
}

// Validate checks the values of an application on their own; the merged
// configuration is checked by the caller.
func (a App) Validate() error {
	if err := ValidName(a.Name); err != nil {
		return err
	}
	if err := validTitle(a.Title); err != nil {
		return err
	}
	if a.Listen == "" {
		return invalid("listen", "required")
	}
	if err := validDN("base", a.Base, true); err != nil {
		return err
	}
	if err := validDN("group", a.Group, false); err != nil {
		return err
	}
	if err := validDN("bind_dn", a.BindDN, true); err != nil {
		return err
	}
	if a.Filter != "" {
		if len(a.Filter) > MaxFilter {
			return invalid("filter", "at most %d characters", MaxFilter)
		}
		if _, err := ldapfilter.Parse(a.Filter); err != nil {
			return invalid("filter", "%v", err)
		}
	}
	if err := validPlace(a.DataLocation, a.TransferBasis); err != nil {
		return err
	}
	return validAttrs(a.Attrs)
}

// MaxBasis bounds transfer_basis in characters, as aldap check does.
const MaxBasis = 256

// validPlace checks the text of the place of an application; whether the
// place will do is up to the caller, who knows the configuration.
func validPlace(location, basis string) error {
	if location != "" && location != "own" && !country.Known(location) {
		return invalid("data_location", `"own" or the code of a country, two capital letters such as "DE"`)
	}
	if utf8.RuneCountInString(basis) > MaxBasis || !utf8.ValidString(basis) || strings.IndexFunc(basis, unicode.IsControl) >= 0 {
		return invalid("transfer_basis", "at most %d characters on one line", MaxBasis)
	}
	return nil
}

// Validate checks the values of an edit.
func (e Edit) Validate() error {
	if e.Title != nil {
		if err := validTitle(*e.Title); err != nil {
			return err
		}
	}
	if e.Group != nil {
		if err := validDN("group", *e.Group, true); err != nil {
			return err
		}
	}
	if e.Password != nil && !slices.Contains([]string{"main", "per_profile", "main_or_per_profile"}, *e.Password) {
		return invalid("password", "main, per_profile or main_or_per_profile")
	}
	if e.AppPassword != nil && *e.AppPassword != "generated" && *e.AppPassword != "own" {
		return invalid("app_password", "generated or own")
	}
	if s := e.AppPasswordMaxAgeS; s != nil && *s != 0 && (*s < MinAppPasswordMaxAgeS || *s > MaxAppPasswordMaxAgeS) {
		return invalid("app_password_max_age", "0 (no limit) or %d to %d seconds", MinAppPasswordMaxAgeS, MaxAppPasswordMaxAgeS)
	}
	if err := validPlace(textOf(e.DataLocation), textOf(e.TransferBasis)); err != nil {
		return err
	}
	return e.validInactivity()
}

// textOf is the text of a value; "" for none.
func textOf(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// validInactivity checks the keys of the lock for inactivity of an edit.
func (e Edit) validInactivity() error {
	if e.InactiveAfter != nil && !validInactive(*e.InactiveAfter, minInactive, maxInactive) {
		return invalid("inactive_after", "empty, off or a duration from 24h to 87600h")
	}
	if e.InactiveWarning != nil && !validInactive(*e.InactiveWarning, minInactive, maxInactiveWarning) {
		return invalid("inactive_warning", "empty, off or a duration from 24h to 2160h")
	}
	if e.InactiveRestore != nil && *e.InactiveRestore != "" && *e.InactiveRestore != "self" && *e.InactiveRestore != "admin" {
		return invalid("inactive_restore", "self or admin")
	}
	return nil
}

// Bounds of the keys of the lock for inactivity, as aldap check has them.
const (
	minInactive        = 24 * time.Hour
	maxInactive        = 87600 * time.Hour
	maxInactiveWarning = 2160 * time.Hour
)

// validInactive reports a value of inactive_after or inactive_warning:
// empty, off or a duration within the bounds.
func validInactive(s string, lo, hi time.Duration) bool {
	if s == "" || s == "off" {
		return true
	}
	d, err := time.ParseDuration(s)
	return err == nil && d >= lo && d <= hi
}

// Bounds of app_password_max_age in seconds: 24h to 87600h, as
// config.ValidatePasswordAge has them.
const (
	MinAppPasswordMaxAgeS = 24 * 3600
	MaxAppPasswordMaxAgeS = 87600 * 3600
)

func validTitle(t string) error {
	if strings.TrimSpace(t) == "" || utf8.RuneCountInString(t) > MaxTitle || !utf8.ValidString(t) ||
		strings.IndexFunc(t, unicode.IsControl) >= 0 || strings.TrimSpace(t) != t {
		return invalid("title", "1 to %d characters on one line", MaxTitle)
	}
	return nil
}

func validDN(key, dn string, required bool) error {
	if dn == "" {
		if required {
			return invalid(key, "required")
		}
		return nil
	}
	if len(dn) > MaxDN {
		return invalid(key, "at most %d characters", MaxDN)
	}
	if _, err := ldapfilter.ParseDN(dn); err != nil {
		return invalid(key, "not a DN")
	}
	return nil
}

func validAttrs(attrs []string) error {
	if len(attrs) == 0 || len(attrs) > MaxAttrs {
		return invalid("attrs", "1 to %d attributes", MaxAttrs)
	}
	seen := map[string]bool{}
	for _, at := range attrs {
		switch {
		case at == "*" || !attrRe.MatchString(at):
			return invalid("attrs", "%q is not an attribute name", at)
		case seen[strings.ToLower(at)]:
			return invalid("attrs", "%q is listed twice", at)
		}
		seen[strings.ToLower(at)] = true
	}
	return nil
}
