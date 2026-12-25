package vault

// This file: the passwords of applications (SPEC §31): a person may have a
// password of their own for one application, so that a leak from one
// application opens no other and can be revoked alone. A record holds the
// passwords of every profile of an account; the hashes are argon2id like
// the own password (SPEC §31.6) and never leave the package.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Who sets the password of an application (profile.<name>.app_password).
const (
	// AppGenerated: the core draws a random password and shows it once.
	AppGenerated = "generated"
	// AppOwn: the person chooses it under the password policy.
	AppOwn = "own"
)

// Which password a bind matched (bind_ok, bind_fail data.password).
const (
	PasswordMain = "main"
	PasswordApp  = "app"
)

// AppGeneratedLen is the length of a generated password of an
// application: 24 characters of 70 give about 147 bits (SPEC §31.2).
const AppGeneratedLen = 24

// RuleMainPassword is the rule broken when the password of an application
// is the own password of the account.
const RuleMainPassword Rule = "main_password"

// RuleAppPassword is the rule broken when a new own password, or that of
// the console, is the password of one of the applications of the account.
const RuleAppPassword Rule = "app_password"

// RuleDirectoryPassword is the rule broken when a new password is the
// password of the directory (SPEC §35.7), which the store never keeps.
const RuleDirectoryPassword Rule = "directory_password"

// The characters of a generated password: those of the chars generator of
// the user page, without l, I, O, 0 and 1, which look alike.
const (
	genUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	genLower   = "abcdefghijkmnopqrstuvwxyz"
	genDigits  = "23456789"
	genSymbols = "!#$%&*+-.=?@_"
)

// appTouchEvery bounds how often the time of the last sign-in with the
// password of an application is written: the list tells roughly when it
// was used, and a bind does not write the store every time.
const appTouchEvery = time.Hour

// appRecord is the value of one account in the app_passwords bucket.
type appRecord struct {
	Profiles map[string]*appPassword `json:"profiles"`
}

// appPassword is the password of one profile.
type appPassword struct {
	// Hash is the PHC string of the password in force.
	Hash string `json:"hash"`
	// History holds the hashes of own passwords before it, newest first.
	History []string  `json:"history,omitempty"`
	Set     time.Time `json:"set"`
	Kind    string    `json:"kind"`
	// Last is the time of the last sign-in with it, at most appTouchEvery
	// late; zero before the first.
	Last time.Time `json:"last,omitzero"`
	passwordFlags
}

// AppPassword is the password of an application as the lists show it:
// never the hash.
type AppPassword struct {
	Profile string
	Set     time.Time
	// Kind is AppGenerated or AppOwn.
	Kind string
	// Last is the last sign-in with it; zero before the first.
	Last time.Time
	// Flags are the marks of SPEC §31.9.
	Flags Flags
}

// appTouches remembers when the last sign-in of each password was
// written (appTouchEvery).
type appTouches struct {
	mu      sync.Mutex
	written map[string]time.Time
}

func (v *Vault) appRecord(key string) (*appRecord, error) {
	raw, err := v.st.Get(store.BucketAppPasswords, key)
	if err != nil {
		return nil, storeErr(err)
	}
	var r appRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("vault: app password record: %w", store.ErrCorrupted)
	}
	for _, p := range r.Profiles {
		if p == nil || p.Hash == "" {
			return nil, fmt.Errorf("vault: app password record: %w", store.ErrCorrupted)
		}
	}
	return &r, nil
}

// appPassword returns the password of the profile; ErrNotFound without
// one.
func (v *Vault) appPassword(key, profile string) (*appPassword, error) {
	r, err := v.appRecord(key)
	if err != nil {
		return nil, err
	}
	p, ok := r.Profiles[profile]
	if !ok {
		return nil, ErrNotFound
	}
	return p, nil
}

// putAppRecord writes the record; one without passwords is deleted.
func (v *Vault) putAppRecord(key string, r *appRecord) error {
	if len(r.Profiles) == 0 {
		if err := v.st.Delete(store.BucketAppPasswords, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketAppPasswords, key, raw); err != nil {
		return err
	}
	v.written.Store(true)
	return nil
}

// HasApp reports whether the account has a password for the application
// of profile; it computes nothing.
func (v *Vault) HasApp(key, profile string) (bool, error) {
	_, err := v.appPassword(key, profile)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// AppPasswords lists the passwords of applications of the account, by
// profile name.
func (v *Vault) AppPasswords(key string) ([]AppPassword, error) {
	r, err := v.appRecord(key)
	if errors.Is(err, ErrNotFound) {
		return []AppPassword{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]AppPassword, 0, len(r.Profiles))
	for name, p := range r.Profiles {
		out = append(out, AppPassword{Profile: name, Set: p.Set, Kind: p.Kind, Last: p.Last, Flags: p.public()})
	}
	slices.SortFunc(out, func(a, b AppPassword) int { return strings.Compare(a.Profile, b.Profile) })
	return out, nil
}

// AppPasswordKeys returns the keys of the accounts that have a password
// for an application, by profile.
func (v *Vault) AppPasswordKeys() (map[string]map[string]bool, error) {
	keys, err := v.st.Keys(store.BucketAppPasswords)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, key := range keys {
		r, err := v.appRecord(key)
		if errors.Is(err, ErrNotFound) {
			continue // revoked meanwhile
		}
		if err != nil {
			return nil, err
		}
		for name := range r.Profiles {
			if out[name] == nil {
				out[name] = map[string]bool{}
			}
			out[name][key] = true
		}
	}
	return out, nil
}

// CheckApp compares password with the password of the application of
// profile in constant time, as Check does for the own password: without
// one it computes nothing and returns NoPassword; a wrong password takes
// as long as the placeholder hash; a hash with older costs is recomputed
// after a match.
func (v *Vault) CheckApp(ctx context.Context, key, profile string, password []byte) (Outcome, error) {
	start := time.Now()
	p, err := v.appPassword(key, profile)
	if errors.Is(err, ErrNotFound) {
		return NoPassword, nil
	}
	if err != nil {
		return Wrong, err
	}
	v.learnCosts()
	ok, stale, err := v.h.verify(ctx, p.Hash, password)
	if err != nil {
		return Wrong, err
	}
	if !ok {
		v.equalize(ctx, p.Hash, start, len(password))
		return Wrong, nil
	}
	if stale {
		v.rehashApp(ctx, key, profile, p.Hash, password)
	}
	return OK, nil
}

// CheckMainOrApp checks password against both the own password and the
// password of the application of profile (password =
// "main_or_per_profile", SPEC §31.3) and returns both outcomes. It always
// spends two hash computations, a placeholder for a password the account
// does not have, so the answer time tells neither which password the
// account has nor which one matched.
func (v *Vault) CheckMainOrApp(ctx context.Context, key, profile string, password []byte) (main, app Outcome, err error) {
	main, err = v.Check(ctx, key, password)
	if err != nil {
		return Wrong, Wrong, err
	}
	if main == NoPassword {
		if err := v.Dummy(ctx, password); err != nil {
			return Wrong, Wrong, err
		}
	}
	app, err = v.CheckApp(ctx, key, profile, password)
	if err != nil {
		return Wrong, Wrong, err
	}
	if app == NoPassword {
		if err := v.Dummy(ctx, password); err != nil {
			return Wrong, Wrong, err
		}
	}
	return main, app, nil
}

// rehashApp replaces the hash of an application password with one under
// the current costs; the sign-in already succeeded, so a failure is only
// logged.
func (v *Vault) rehashApp(ctx context.Context, key, profile, old string, password []byte) {
	fresh, err := v.h.hash(ctx, password)
	if err != nil {
		v.log.Warn("app password hash not recomputed", "err", err)
		return
	}
	unlock, ok := v.passwords.tryLock(key)
	if !ok {
		return // they are being changed; else the next sign-in does it
	}
	defer unlock()
	r, err := v.appRecord(key)
	if err != nil {
		return
	}
	p, ok := r.Profiles[profile]
	if !ok || p.Hash != old {
		return // changed meanwhile
	}
	p.Hash = fresh
	if err := v.putAppRecord(key, r); err != nil {
		v.log.Warn("app password hash not recomputed", "err", err)
	}
}

// TouchApp marks a sign-in with the password of the application of
// profile: the time is written at most once per appTouchEvery. A failure
// is only logged: the sign-in already succeeded. It never waits for a
// password change of the account: the next sign-in is marked instead.
func (v *Vault) TouchApp(key, profile string) {
	now := v.now().UTC()
	id := key + "\x00" + profile
	v.appTouch.mu.Lock()
	if w, ok := v.appTouch.written[id]; ok && now.Sub(w) < appTouchEvery {
		v.appTouch.mu.Unlock()
		return
	}
	unlock, free := v.passwords.tryLock(key)
	if !free {
		v.appTouch.mu.Unlock()
		return
	}
	defer unlock()
	v.appTouch.written[id] = now
	v.appTouch.mu.Unlock()
	r, err := v.appRecord(key)
	if err != nil {
		return
	}
	p, ok := r.Profiles[profile]
	if !ok {
		return
	}
	p.Last = now
	if err := v.putAppRecord(key, r); err != nil && !errors.Is(err, store.ErrLocked) {
		v.log.Debug("last sign-in of an app password not written", "err", err)
	}
}

// GenerateAppPassword gives the account a new random password for the
// application of profile (app_password = "generated") and returns it: the
// caller shows it once. The one there was stops at once.
func (v *Vault) GenerateAppPassword(ctx context.Context, a Account, profile string) (pw string, err error) {
	defer v.tell(a, SecretAppPassword, a.Name, &err)
	if a.Key == "" || profile == "" {
		return "", errors.New("vault: account key and profile are required")
	}
	if pw, err = generateChars(AppGeneratedLen); err != nil {
		return "", err
	}
	hash, err := v.h.hash(ctx, []byte(pw))
	if err != nil {
		return "", err
	}
	defer v.passwords.lock(a.Key)()
	if err := v.keepApp(a.Key, profile, &appPassword{Hash: hash, Set: v.now().UTC(), Kind: AppGenerated}); err != nil {
		return "", err
	}
	v.appSet(a, profile, AppGenerated)
	return pw, nil
}

// SetAppPassword gives the account the password it chose for the
// application of profile (app_password = "own"): the policy, the breached
// list and the history of that profile are checked, and it must differ
// from the own password and from that of the console (PolicyError names the
// broken rules). confirm,
// when not nil, runs once the password has passed every rule and before it
// is kept, as in SetPasswordAfter.
func (v *Vault) SetAppPassword(ctx context.Context, a Account, profile string, password []byte, confirm func() error) (err error) {
	defer v.tell(a, SecretAppPassword, a.Name, &err)
	if a.Key == "" || profile == "" {
		return errors.New("vault: account key and profile are required")
	}
	pol, err := v.Policy()
	if err != nil {
		return err
	}
	if err := v.checkNew(pol, pol.CheckOwn(password, append([]string{a.Name}, a.Names...)), a, password); err != nil {
		return err
	}
	defer v.passwords.lock(a.Key)()
	past, err := v.appPast(ctx, a.Key, profile, password, pol.History)
	if err != nil {
		return err
	}
	if err := v.notMain(ctx, a.Key, password); err != nil {
		return err
	}
	switch same, err := v.sameAsConsole(ctx, a.Key, password); {
	case err != nil:
		return err
	case same:
		return &PolicyError{Rules: []Rule{RuleOtherPassword}}
	}
	hash, err := v.h.hash(ctx, password)
	if err != nil {
		return err
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return err
		}
	}
	if n := pol.History - 1; n < 0 {
		past = nil
	} else if len(past) > n {
		past = past[:n]
	}
	if err := v.keepApp(a.Key, profile, &appPassword{Hash: hash, History: past, Set: v.now().UTC(), Kind: AppOwn}); err != nil {
		return err
	}
	v.appSet(a, profile, AppOwn)
	return nil
}

// appPast returns the hash and the history of the password of the
// application of profile, at most history of them, and a PolicyError when
// password is one of them. The lock of the account is held.
func (v *Vault) appPast(ctx context.Context, key, profile string, password []byte, history int) ([]string, error) {
	var past []string
	if p, err := v.appPassword(key, profile); err == nil {
		past = append([]string{p.Hash}, p.History...)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if len(past) > history {
		past = past[:history]
	}
	for _, h := range past {
		same, err := v.sameAs(ctx, h, password)
		if err != nil {
			return nil, err
		}
		if same {
			return nil, &PolicyError{Rules: []Rule{RuleHistory}}
		}
	}
	return past, nil
}

// notOfApp refuses password as an own password or that of the console when
// it is the password of one of the applications of the account
// (RuleAppPassword): what one of them keeps would open the account.
func (v *Vault) notOfApp(ctx context.Context, key string, password []byte) error {
	r, err := v.appRecord(key)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, p := range r.Profiles {
		same, err := v.sameAs(ctx, p.Hash, password)
		if err != nil {
			return err
		}
		if same {
			return &PolicyError{Rules: []Rule{RuleAppPassword}}
		}
	}
	return nil
}

// notMain refuses password when it is the own password of the account
// (RuleMainPassword). The lock of the account is held.
func (v *Vault) notMain(ctx context.Context, key string, password []byte) error {
	main, err := v.password(key)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	same, err := v.sameAs(ctx, main.Hash, password)
	if err != nil {
		return err
	}
	if same {
		return &PolicyError{Rules: []Rule{RuleMainPassword}}
	}
	return nil
}

// keepApp puts p as the password of profile. The lock of the account is
// held.
func (v *Vault) keepApp(key, profile string, p *appPassword) error {
	r, err := v.appRecord(key)
	switch {
	case errors.Is(err, ErrNotFound):
		r = &appRecord{}
	case err != nil:
		return err
	}
	if r.Profiles == nil {
		r.Profiles = map[string]*appPassword{}
	}
	r.Profiles[profile] = p
	v.appTouch.mu.Lock()
	delete(v.appTouch.written, key+"\x00"+profile)
	v.appTouch.mu.Unlock()
	return v.putAppRecord(key, r)
}

// appSet sends app_password_set: neither the password nor the hash.
func (v *Vault) appSet(a Account, profile, kind string) {
	v.ev.Emit(events.Event{Event: events.AppPasswordSet, Level: events.LevelLow, Account: a.Name, Profile: profile,
		Data: map[string]any{"kind": kind}})
}

// RevokeAppPassword deletes the password of the application of profile;
// by names who revoked it (an administrator, or the account itself).
// ErrNotFound: there is none.
func (v *Vault) RevokeAppPassword(a Account, profile, by string) (err error) {
	defer v.tell(a, SecretAppPassword, by, &err)
	defer v.passwords.lock(a.Key)()
	r, err := v.appRecord(a.Key)
	if err != nil {
		return err
	}
	if _, ok := r.Profiles[profile]; !ok {
		return ErrNotFound
	}
	delete(r.Profiles, profile)
	if err := v.putAppRecord(a.Key, r); err != nil {
		return err
	}
	v.appRevoked(a, profile, by)
	return nil
}

// RevokeAppPasswords deletes every password of applications of the
// account and returns how many there were; by names who revoked them.
func (v *Vault) RevokeAppPasswords(a Account, by string) (n int, err error) {
	defer func() {
		if n > 0 {
			v.tell(a, SecretAppPassword, by, &err)
		}
	}()
	defer v.passwords.lock(a.Key)()
	r, err := v.appRecord(a.Key)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	profiles := make([]string, 0, len(r.Profiles))
	for name := range r.Profiles {
		profiles = append(profiles, name)
	}
	slices.Sort(profiles)
	if err := v.putAppRecord(a.Key, &appRecord{}); err != nil {
		return 0, err
	}
	for _, name := range profiles {
		v.appRevoked(a, name, by)
	}
	return len(profiles), nil
}

// appRevoked sends app_password_revoked.
func (v *Vault) appRevoked(a Account, profile, by string) {
	v.ev.Emit(events.Event{Event: events.AppPasswordRevoked, Level: events.LevelMedium, Account: a.Name, Profile: profile,
		Data: map[string]any{"by": by}})
}

// generateChars returns n characters of the generator alphabet with every
// class among them, drawn uniformly from crypto/rand. A draw that lacks a
// class or ends with the separator of the 2FA code (SPEC §35.3) is thrown
// away as a whole, so no position is more predictable than the rules make
// it.
func generateChars(n int) (string, error) {
	all := genUpper + genLower + genDigits + genSymbols
	for {
		out := make([]byte, n)
		for i := range out {
			c, err := pick(all)
			if err != nil {
				return "", err
			}
			out[i] = c
		}
		s := string(out)
		if strings.ContainsAny(s, genUpper) && strings.ContainsAny(s, genLower) && strings.ContainsAny(s, genDigits) && strings.ContainsAny(s, genSymbols) && !endsWithSeparator(out) {
			return s, nil
		}
	}
}

// pick returns one byte of set, uniformly: a random byte at or above the
// largest multiple of len(set) is drawn again.
func pick(set string) (byte, error) {
	limit := 256 - 256%len(set)
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, fmt.Errorf("vault: random: %w", err)
		}
		if int(b[0]) < limit {
			return set[int(b[0])%len(set)], nil
		}
	}
}
