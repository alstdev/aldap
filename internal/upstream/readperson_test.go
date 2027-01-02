package upstream

import (
	"context"
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/identity"
)

// TestReadPerson: an entry is read wherever it lies now, without a password,
// and one that is not there is told apart from a directory that did not say
// (SPEC §50.2, rule 9).
func TestReadPerson(t *testing.T) {
	t.Parallel()
	for _, s := range []identity.Scheme{identity.GUID, identity.UUID} {
		own, other := identifiers(s)
		for _, tt := range []struct {
			name string
			at   map[string]string
			dn   string
			want string // the DN read, "" for nothing
		}{
			{"in its place", map[string]string{oldDN: own}, oldDN, oldDN},
			{"moved, its DN is given again", map[string]string{oldDN: other, newDN: own}, oldDN, newDN},
			{"no DN is known", map[string]string{newDN: own}, "", newDN},
			{"its DN is given to another entry", map[string]string{oldDN: other}, oldDN, ""},
			{"deleted", map[string]string{}, oldDN, ""},
		} {
			t.Run(s.Attr()+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				u, fss, _ := newFake(t, testConfig("ldap://a"))
				pl := newPlace(fss[0], s, tt.at)
				e, err := u.ReadPerson(context.Background(), Person{Scheme: s, ID: own, DN: tt.dn, Bases: []string{"dc=x"}})
				if tt.want == "" && !errors.Is(err, ErrNotThere) || tt.want != "" && err != nil || e.DN != tt.want {
					t.Errorf("entry %q, err %v, want %q", e.DN, err, tt.want)
				}
				if _, binds := pl.asked(); len(binds) != 0 {
					t.Errorf("a password was sent to %q", binds)
				}
			})
		}
		t.Run(s.Attr()+"/no answer", func(t *testing.T) {
			t.Parallel()
			u, fss, _ := newFake(t, testConfig("ldap://a"))
			newPlace(fss[0], s, map[string]string{oldDN: own})
			fss[0].refuse = func(*ldap.SearchRequest) error { return ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")) }
			if _, err := u.ReadPerson(context.Background(), Person{Scheme: s, ID: own, DN: oldDN, Bases: []string{"dc=x"}}); err == nil || errors.Is(err, ErrNotThere) {
				t.Errorf("a directory that does not answer: %v", err)
			}
		})
	}
}

// TestHas: whether an entry of former records is still there tells only a
// server that has the new entry (SPEC §50.3): a replica behind it has the
// deleted one and not the one made instead.
func TestHas(t *testing.T) {
	t.Parallel()
	for _, s := range []identity.Scheme{identity.GUID, identity.UUID} {
		own, former := identifiers(s)
		for _, tt := range []struct {
			name  string
			at    map[string]string
			there bool
			err   error
		}{
			{"both", map[string]string{oldDN: own, newDN: former}, true, nil},
			{"the new one alone", map[string]string{oldDN: own}, false, nil},
			{"a server behind", map[string]string{oldDN: former}, false, ErrNotThere},
		} {
			t.Run(s.Attr()+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				u, fss, _ := newFake(t, testConfig("ldap://a"))
				newPlace(fss[0], s, tt.at)
				there, err := u.Has(context.Background(), Person{Scheme: s, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, former)
				if there != tt.there || !errors.Is(err, tt.err) {
					t.Errorf("there %v, err %v, want %v %v", there, err, tt.there, tt.err)
				}
			})
		}
	}
}
