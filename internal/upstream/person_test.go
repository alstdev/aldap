package upstream

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/identity"
)

// place is a server with a few entries, which answers the searches BindPerson
// makes and remembers whom it was asked about.
type place struct {
	fs *fakeServer
	// attr is the attribute of the identifier, at the entries by their DN.
	attr string
	at   map[string]string
	// binds are the DNs a password was sent for.
	binds []string
}

const (
	oldDN = "cn=ann,ou=a,dc=x"
	newDN = "cn=ann,ou=b,dc=x"
)

// identifiers of a scheme: of the person and of somebody else.
func identifiers(s identity.Scheme) (own, other string) {
	if s == identity.GUID {
		return "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10", "\x11\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
	}
	return "0a1b2c3d-0000-4000-8000-000000000001", "0a1b2c3d-0000-4000-8000-000000000002"
}

func newPlace(fs *fakeServer, s identity.Scheme, at map[string]string) *place {
	p := &place{fs: fs, attr: s.Attr(), at: at}
	entry := func(dn string) *ldap.Entry { return ldap.NewEntry(dn, map[string][]string{p.attr: {p.at[dn]}}) }
	fs.refuse = func(req *ldap.SearchRequest) error {
		if _, there := p.at[req.BaseDN]; req.BaseDN != "" && req.Scope == ldap.ScopeBaseObject && !there && p.byGUID(req.BaseDN) == nil {
			return ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))
		}
		return nil
	}
	fs.answer = func(req *ldap.SearchRequest) []*ldap.Entry {
		if req.Scope == ldap.ScopeBaseObject {
			if dns := p.byGUID(req.BaseDN); dns != nil {
				return []*ldap.Entry{entry(dns[0])}
			}
			return []*ldap.Entry{entry(req.BaseDN)}
		}
		var out []*ldap.Entry
		for dn, id := range p.at {
			if strings.HasSuffix(dn, req.BaseDN) && req.Filter == "(entryUUID="+id+")" {
				out = append(out, entry(dn))
			}
		}
		return out
	}
	fs.passwords[oldDN], fs.passwords[newDN] = "pw-old", "pw-new"
	fs.afterBind = func(dn string) {
		if dn != "cn=svc,dc=x" {
			fs.mu.Lock()
			p.binds = append(p.binds, dn)
			fs.mu.Unlock()
		}
	}
	return p
}

// byGUID are the DNs of the entry a base <GUID=…> names.
func (p *place) byGUID(base string) []string {
	for dn, id := range p.at {
		if p.attr == identity.AttrGUID && base == "<GUID="+identity.GUIDString(id)+">" {
			return []string{dn}
		}
	}
	return nil
}

func (p *place) asked() (searches int, binds []string) {
	p.fs.mu.Lock()
	defer p.fs.mu.Unlock()
	for _, r := range p.fs.reqs {
		if r.BaseDN != "" {
			searches++
		}
	}
	return searches, slices.Clone(p.binds)
}

// TestBindPerson_Entry: the password goes to the entry with the identifier of
// the person, wherever it lies, and to no other (SPEC §50.2, rule 5).
func TestBindPerson_Entry(t *testing.T) {
	t.Parallel()
	const elsewhere = "cn=ann,ou=c,dc=y"
	for _, s := range []identity.Scheme{identity.GUID, identity.UUID} {
		own, other := identifiers(s)
		for _, tt := range []struct {
			name     string
			at       map[string]string
			person   string // the DN of the copy
			to       string // where the password goes, "" for nowhere
			password string
			searches int
		}{
			{"in its place", map[string]string{oldDN: own}, oldDN, oldDN, "pw-old", 1},
			{"moved", map[string]string{newDN: own}, oldDN, newDN, "pw-new", 2},
			{"moved, its DN is given again", map[string]string{oldDN: other, newDN: own}, oldDN, newDN, "pw-new", 2},
			{"no DN is known", map[string]string{newDN: own}, "", newDN, "pw-new", 1},
			{"deleted", map[string]string{}, oldDN, "", "pw-old", 2},
			{"deleted, its DN is given again", map[string]string{oldDN: other}, oldDN, "", "pw-old", 2},
			{"outside the bases", map[string]string{elsewhere: own}, oldDN, "", "pw-old", 2},
			{"without an identifier", map[string]string{oldDN: ""}, oldDN, "", "pw-old", 2},
		} {
			t.Run(s.Attr()+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				u, fss, _ := newFake(t, testConfig("ldap://a"))
				pl := newPlace(fss[0], s, tt.at)
				fss[0].passwords[elsewhere] = "pw-old"
				e, err := u.BindPerson(context.Background(), Person{Scheme: s, ID: own, DN: tt.person, Bases: []string{"dc=x"}}, tt.password)
				searches, binds := pl.asked()
				if tt.to == "" {
					if !errors.Is(err, ErrNotThere) || len(binds) != 0 || e.DN != "" {
						t.Fatalf("err %v, the password went to %v", err, binds)
					}
				} else if err != nil || e.DN != tt.to || !slices.Equal(binds, []string{tt.to}) {
					t.Fatalf("entry %q, err %v, the password went to %v", e.DN, err, binds)
				}
				if searches != tt.searches {
					t.Errorf("%d searches, want %d", searches, tt.searches)
				}
				if most := (&Person{Scheme: s, Bases: []string{"dc=x"}}).Requests(); searches+len(binds) > most {
					t.Errorf("%d requests, at most %d are told", searches+len(binds), most)
				}
			})
		}
	}
}

// TestBindPerson_Refused: no password is sent for an entry that cannot be told
// apart, for one that Insigno blocks and without a password or an identifier.
func TestBindPerson_Refused(t *testing.T) {
	t.Parallel()
	own, other := identifiers(identity.UUID)
	blocked := errors.New("blocked")
	for _, tt := range []struct {
		name   string
		at     map[string]string
		change func(p *Person)
		pw     string
		want   error
	}{
		{"two entries with it", map[string]string{newDN: own, "cn=ann,ou=c,dc=x": own}, nil, "pw-new", ErrNotThere},
		{"the person has no identifier", map[string]string{oldDN: own}, func(p *Person) { p.ID = "" }, "pw-old", ErrNotThere},
		{"not an identifier", map[string]string{oldDN: own}, func(p *Person) { p.ID = "*" }, "pw-old", ErrNotThere},
		{"no scheme", map[string]string{oldDN: own}, func(p *Person) { p.Scheme = identity.None }, "pw-old", ErrNotThere},
		{"blocked", map[string]string{oldDN: own}, func(p *Person) { p.Refuse = func(Entry, Has) error { return blocked } }, "pw-old", blocked},
		{"no password", map[string]string{oldDN: own}, nil, "", ErrEmptyPassword},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, fss, _ := newFake(t, testConfig("ldap://a"))
			pl := newPlace(fss[0], identity.UUID, tt.at)
			p := Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}
			if tt.change != nil {
				tt.change(&p)
			}
			if _, err := u.BindPerson(context.Background(), p, tt.pw); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			searches, binds := pl.asked()
			if len(binds) != 0 {
				t.Errorf("the password went to %v", binds)
			}
			if tt.change != nil && p.Refuse == nil && searches != 0 {
				t.Errorf("nobody to look for, and %d searches", searches)
			}
		})
	}

	// A directory that answers the search by the identifier with somebody else.
	u, fss, _ := newFake(t, testConfig("ldap://a"))
	pl := newPlace(fss[0], identity.UUID, map[string]string{oldDN: other, newDN: other})
	usual := fss[0].answer
	fss[0].answer = func(req *ldap.SearchRequest) []*ldap.Entry {
		if req.Scope != ldap.ScopeBaseObject && req.BaseDN != "" {
			return []*ldap.Entry{ldap.NewEntry(newDN, map[string][]string{identity.AttrUUID: {other}})}
		}
		return usual(req)
	}
	if _, err := u.BindPerson(context.Background(), Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, "pw-new"); !errors.Is(err, ErrNotThere) {
		t.Errorf("somebody else found: %v", err)
	}
	if _, binds := pl.asked(); len(binds) != 0 {
		t.Errorf("somebody else found: the password went to %v", binds)
	}

	// Refuse looks at the entry as it is now, not at the DN of the copy.
	u, fss, _ = newFake(t, testConfig("ldap://a"))
	pl = newPlace(fss[0], identity.UUID, map[string]string{oldDN: other, newDN: own})
	seen := ""
	p := Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}, Refuse: func(e Entry, _ Has) error { seen = e.DN; return blocked }}
	if _, err := u.BindPerson(context.Background(), p, "pw-new"); !errors.Is(err, blocked) || seen != newDN {
		t.Errorf("err %v, it looked at %q", err, seen)
	}
	if _, binds := pl.asked(); len(binds) != 0 {
		t.Errorf("the password went to %v", binds)
	}
}

// TestBindPerson_Bases: an entry two of the bases have is one entry, and every
// base is searched.
func TestBindPerson_Bases(t *testing.T) {
	t.Parallel()
	own, _ := identifiers(identity.UUID)
	u, fss, _ := newFake(t, testConfig("ldap://a"))
	pl := newPlace(fss[0], identity.UUID, map[string]string{newDN: own})
	p := Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"ou=a,dc=x", "ou=b,dc=x", "dc=x"}}
	if e, err := u.BindPerson(context.Background(), p, "pw-new"); err != nil || e.DN != newDN {
		t.Fatalf("entry %q, err %v", e.DN, err)
	}
	if searches, _ := pl.asked(); searches+1 != p.Requests() {
		t.Errorf("%d searches and a bind, %d requests are told", searches, p.Requests())
	}
	p.Bases = []string{"ou=a,dc=x"}
	if _, err := u.BindPerson(context.Background(), p, "pw-new"); !errors.Is(err, ErrNotThere) {
		t.Errorf("outside the bases: %v", err)
	}
}

// TestBindPerson_Server: an entry read in this very sign-in is not read again
// on the server that told it, and is read on any other before the password
// goes there.
func TestBindPerson_Server(t *testing.T) {
	t.Parallel()
	own, other := identifiers(identity.UUID)
	u, fss, _ := newFake(t, testConfig("ldap://a", "ldap://b"))
	a := newPlace(fss[0], identity.UUID, map[string]string{oldDN: own})
	// The second server does not have the change yet: the DN is somebody
	// else's there.
	b := newPlace(fss[1], identity.UUID, map[string]string{oldDN: other, newDN: own})
	r, err := u.Search(context.Background(), SearchRequest{Base: oldDN, Scope: ScopeBase, Filter: mustFilter(t, "(objectClass=*)"), Attrs: []string{identity.AttrUUID}})
	if err != nil || r.Server == "" {
		t.Fatalf("server %q, err %v", r.Server, err)
	}
	before, _ := a.asked()
	p := Person{Scheme: identity.UUID, ID: own, DN: oldDN, Server: r.Server, Bases: []string{"dc=x"}}
	if _, err := u.BindPerson(context.Background(), p, "pw-old"); err != nil {
		t.Fatal(err)
	}
	if after, binds := a.asked(); after != before || !slices.Equal(binds, []string{oldDN}) {
		t.Errorf("%d more searches, the password went to %v", after-before, binds)
	}
	fss[0].setAlive(false)
	if e, err := u.BindPerson(context.Background(), p, "pw-new"); err != nil || e.DN != newDN {
		t.Fatalf("on the other server: entry %q, err %v", e.DN, err)
	}
	if searches, binds := b.asked(); searches != 2 || !slices.Equal(binds, []string{newDN}) {
		t.Errorf("on the other server: %d searches, the password went to %v", searches, binds)
	}
}

// TestBindPerson_Unread: what the directory does not say is not «nobody»: the
// answer is that it is not available, and no password is sent.
func TestBindPerson_Unread(t *testing.T) {
	t.Parallel()
	own, _ := identifiers(identity.UUID)
	for _, code := range []uint16{ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultBusy, ldap.LDAPResultOperationsError, ldap.LDAPResultReferral, ldap.LDAPResultTimeLimitExceeded} {
		for _, second := range []bool{false, true} {
			u, fss, _ := newFake(t, testConfig("ldap://a"))
			pl := newPlace(fss[0], identity.UUID, map[string]string{newDN: own})
			answers := fss[0].refuse
			fss[0].refuse = func(req *ldap.SearchRequest) error {
				if req.BaseDN != "" && (req.Scope != ldap.ScopeBaseObject) == second {
					return ldap.NewError(code, errors.New("refused"))
				}
				return answers(req)
			}
			_, err := u.BindPerson(context.Background(), Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, "pw-new")
			if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotThere) || IsCredentialFailure(err) {
				t.Errorf("code %d, the lookup by the identifier: %v: err = %v", code, second, err)
			}
			if _, binds := pl.asked(); len(binds) != 0 {
				t.Errorf("code %d: the password went to %v", code, binds)
			}
		}
	}

	// A directory that allows no search by the identifier: a person in place is
	// read by the DN and signs in.
	u, fss, _ := newFake(t, testConfig("ldap://a"))
	pl := newPlace(fss[0], identity.UUID, map[string]string{oldDN: own})
	fss[0].refuse = func(req *ldap.SearchRequest) error {
		if req.BaseDN != "" && req.Scope != ldap.ScopeBaseObject {
			return ldap.NewError(ldap.LDAPResultInappropriateMatching, errors.New("no matching rule"))
		}
		return nil
	}
	if _, err := u.BindPerson(context.Background(), Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, "pw-old"); err != nil {
		t.Errorf("in place, without a search by the identifier: %v", err)
	}
	if _, binds := pl.asked(); !slices.Equal(binds, []string{oldDN}) {
		t.Errorf("in place: the password went to %v", binds)
	}

	// Nobody answers.
	u, fss, _ = newFake(t, testConfig("ldap://a"))
	pl = newPlace(fss[0], identity.UUID, map[string]string{oldDN: own})
	fss[0].setAlive(false)
	if _, err := u.BindPerson(context.Background(), Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, "pw-old"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no server: %v", err)
	}
	// The directory refuses the service account.
	fss[0].setAlive(true)
	delete(fss[0].passwords, "cn=svc,dc=x")
	u2, fs2, _ := newFake(t, testConfig("ldap://a"))
	pl2 := newPlace(fs2[0], identity.UUID, map[string]string{oldDN: own})
	fs2[0].passwords["cn=svc,dc=x"] = "changed"
	if _, err := u2.BindPerson(context.Background(), Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}, "pw-old"); !errors.Is(err, ErrServiceRefused) && !errors.Is(err, ErrUnavailable) {
		t.Errorf("the service account is refused: %v", err)
	}
	for _, pl := range []*place{pl, pl2} {
		if _, binds := pl.asked(); len(binds) != 0 {
			t.Errorf("the password went to %v", binds)
		}
	}
}

// TestBindPerson_OneBind: one sign-in sends the password once, whatever the
// directory answers and however many servers there are.
func TestBindPerson_OneBind(t *testing.T) {
	t.Parallel()
	own, _ := identifiers(identity.UUID)
	u, fss, _ := newFake(t, testConfig("ldap://a", "ldap://b"))
	a := newPlace(fss[0], identity.UUID, map[string]string{newDN: own})
	b := newPlace(fss[1], identity.UUID, map[string]string{newDN: own})
	p := Person{Scheme: identity.UUID, ID: own, DN: oldDN, Bases: []string{"dc=x"}}
	var be *BindError
	if _, err := u.BindPerson(context.Background(), p, "wrong"); !errors.As(err, &be) || be.Reason != ReasonInvalidPassword {
		t.Errorf("a wrong password: %v", err)
	}
	// The password is sent and no answer comes: it goes to no other server.
	fss[0].mu.Lock()
	fss[0].bindErr = ldap.NewError(ldap.ErrorNetwork, context.DeadlineExceeded)
	fss[0].mu.Unlock()
	if _, err := u.BindPerson(context.Background(), p, "pw-new"); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("no answer: %v", err)
	}
	_, onA := a.asked()
	_, onB := b.asked()
	if len(onA) != 2 || len(onB) != 0 {
		t.Errorf("two sign-ins sent passwords to %v and %v", onA, onB)
	}
}
