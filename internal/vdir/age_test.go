package vdir

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// expiredSet is the passwords past their age in a test, by key and kind.
type expiredSet struct {
	mu  sync.Mutex
	set map[string]bool
}

func (e *expiredSet) mark(key, kind string, on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set[key+"|"+kind] = on
}

func (e *expiredSet) expired(key, kind string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.set[key+"|"+kind]
}

// ageFixture is localFixture with passwords that may be past their age.
func ageFixture(t *testing.T, muts ...func(p *config.Profile)) (*fixture, *fakeLocal, *expiredSet) {
	t.Helper()
	f, fl := localFixture(t, muts...)
	ex := &expiredSet{set: map[string]bool{}}
	f.d.o.Local.Expired = ex.expired
	return f, fl, ex
}

// TestAge_Bind covers TESTING 250: a password past its age is refused
// with invalidCredentials and bind_fail{reason=password_expired} that
// names the password; when every password the profile takes is past its
// age the refusal costs the placeholders of a refusal, whatever password
// is sent; a password within its age is accepted.
func TestAge_Bind(t *testing.T) {
	tests := []struct {
		name     string
		password string
		expired  []string // kinds past their age
		send     string
		reason   upstream.Reason
		data     string
		checks   int
		dummies  int
	}{
		{"main, expired", config.PasswordMain, []string{vault.AgeMain}, ownPW, upstream.ReasonPasswordExpired, vault.PasswordMain, 0, 1},
		{"main, expired, wrong", config.PasswordMain, []string{vault.AgeMain}, "not-the-password", upstream.ReasonPasswordExpired, vault.PasswordMain, 0, 1},
		{"main, the app expired", config.PasswordMain, []string{vault.AgeApp("app")}, ownPW, "", "", 1, 0},
		{"per_profile, expired", config.PasswordPerProfile, []string{vault.AgeApp("app")}, appPW, upstream.ReasonPasswordExpired, vault.PasswordApp, 0, 1},
		{"per_profile, main expired", config.PasswordPerProfile, []string{vault.AgeMain}, appPW, "", "", 1, 0},
		{"either, both expired", config.PasswordMainOrProfile, []string{vault.AgeMain, vault.AgeApp("app")}, appPW, upstream.ReasonPasswordExpired, "", 0, 2},
		{"either, main expired, app sent", config.PasswordMainOrProfile, []string{vault.AgeMain}, appPW, "", "", 2, 0},
		{"either, main expired, main sent", config.PasswordMainOrProfile, []string{vault.AgeMain}, ownPW, upstream.ReasonPasswordExpired, vault.PasswordMain, 2, 0},
		{"either, app expired, app sent", config.PasswordMainOrProfile, []string{vault.AgeApp("app")}, appPW, upstream.ReasonPasswordExpired, vault.PasswordApp, 2, 0},
		{"either, app expired, wrong", config.PasswordMainOrProfile, []string{vault.AgeApp("app")}, "not-the-password", upstream.ReasonInvalidPassword, "", 2, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, fl, ex := ageFixture(t, func(p *config.Profile) { p.Password = tc.password })
			alice := f.key(t, "alice.adams")
			fl.pw[alice] = ownPW
			if tc.password != config.PasswordMain {
				fl.app[alice+"/app"] = appPW
			}
			for _, k := range tc.expired {
				ex.mark(alice, k, true)
			}
			fl.hashes()
			res, reason, reached := f.bindAs(t, "alice.adams", tc.send)
			if reached {
				t.Fatal("the upstream was asked")
			}
			if c, d := fl.hashes(); c != tc.checks || d != tc.dummies {
				t.Errorf("hash computations: %d checks, %d placeholders; want %d, %d", c, d, tc.checks, tc.dummies)
			}
			if tc.reason == "" {
				if res.Code != ldap.LDAPResultSuccess {
					t.Fatalf("refused: %v %q", res, reason)
				}
				return
			}
			if res.Code != ldap.LDAPResultInvalidCredentials || reason != string(tc.reason) {
				t.Fatalf("result %v, reason %q, want %q", res, reason, tc.reason)
			}
			ev := f.ev.last(events.BindFail)
			if got, _ := ev.Data["password"].(string); got != tc.data {
				t.Errorf("data.password = %q, want %q", got, tc.data)
			}
		})
	}
}

// TestAge_BindStateKey: the refusals of an expired password are counted
// under the key of the state, so the account itself is not locked: a new
// password within its age is accepted at once (SPEC §31.9).
func TestAge_BindStateKey(t *testing.T) {
	f, fl, ex := ageFixture(t)
	alice := f.key(t, "alice.adams")
	fl.pw[alice] = ownPW
	ex.mark(alice, vault.AgeMain, true)
	for range 12 {
		if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultInvalidCredentials ||
			(reason != string(upstream.ReasonPasswordExpired) && reason != "") {
			t.Fatalf("expired: %v %q", res, reason)
		}
	}
	fl.pw[alice] = "A-new-password-of-alice-2"
	ex.mark(alice, vault.AgeMain, false)
	if res, reason, _ := f.bindAs(t, "alice.adams", "A-new-password-of-alice-2"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("new password refused: %v %q", res, reason)
	}
}

// TestAge_BindNoLimit: without the function of the age nothing changes.
func TestAge_BindNoLimit(t *testing.T) {
	f, fl := localFixture(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("refused: %v %q", res, reason)
	}
}

// TestAge_Shadow covers SPEC §31.9: an auth = "local" profile that allows
// shadowLastChange, shadowMax and shadowWarning returns them for the
// password it accepts and filters on them locally; they are read only for
// a search that names them, and a profile that does not allow them never
// sees them.
func TestAge_Shadow(t *testing.T) {
	tests := []struct {
		name   string
		allow  []string
		filter string
		attrs  []string
		want   map[string]map[string]string // sAMAccountName → attribute → value ("" = absent)
		reads  bool
	}{
		{"returned", []string{"shadowLastChange", "shadowMax"}, "(|(sAMAccountName=alice.adams)(sAMAccountName=bob.brown))",
			[]string{"sAMAccountName", "shadowLastChange", "shadowMax", "shadowWarning"},
			map[string]map[string]string{
				"alice.adams": {"shadowLastChange": "20000", "shadowMax": "90", "shadowWarning": ""},
				"bob.brown":   {"shadowLastChange": "19000", "shadowMax": "", "shadowWarning": ""},
			}, true},
		{"filtered", []string{"shadowLastChange", "shadowMax", "shadowWarning"}, "(shadowMax=90)", []string{"sAMAccountName", "shadowWarning"},
			map[string]map[string]string{"alice.adams": {"shadowWarning": "14"}}, true},
		{"not named", []string{"shadowMax"}, "(sAMAccountName=alice.adams)", []string{"sAMAccountName"},
			map[string]map[string]string{"alice.adams": {"shadowMax": ""}}, false},
		{"not allowed", nil, "(sAMAccountName=alice.adams)", []string{"sAMAccountName", "shadowMax"},
			map[string]map[string]string{"alice.adams": {"shadowMax": ""}}, false},
		{"not allowed, filtered", nil, "(shadowMax=90)", []string{"sAMAccountName"}, map[string]map[string]string{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, _, _ := ageFixture(t, func(p *config.Profile) { p.Attrs.Allow = append(p.Attrs.Allow, tc.allow...) })
			alice, bob := f.key(t, "alice.adams"), f.key(t, "bob.brown")
			var reads atomic.Int64
			f.d.o.Local.Shadow = func(key string) (ShadowAge, bool) {
				reads.Add(1)
				switch key {
				case alice:
					return ShadowAge{LastChange: 20000, Max: 90, Warning: 14}, true
				case bob:
					return ShadowAge{LastChange: 19000}, true
				}
				return ShadowAge{}, false
			}
			res, es := f.search(t, usersDN, listener.ScopeSub, tc.filter, tc.attrs...)
			if res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("search: %+v", res)
			}
			got := map[string]listener.Entry{}
			for _, e := range es {
				got[first(e, "sAMAccountName")] = e
			}
			if len(got) != len(tc.want) {
				t.Fatalf("entries %v, want %v", dns(es), tc.want)
			}
			for sam, attrs := range tc.want {
				e, ok := got[sam]
				if !ok {
					t.Fatalf("no entry of %s: %v", sam, dns(es))
				}
				for a, v := range attrs {
					if g := first(e, a); g != v {
						t.Errorf("%s %s = %q, want %q", sam, a, g, v)
					}
				}
			}
			if (reads.Load() > 0) != tc.reads {
				t.Errorf("the store was read %d times", reads.Load())
			}
		})
	}
}

// first is the first value of the attribute of e; "" without one.
func first(e listener.Entry, name string) string {
	for _, a := range e.Attrs {
		if strings.EqualFold(a.Name, name) && len(a.Values) > 0 {
			return a.Values[0]
		}
	}
	return ""
}
