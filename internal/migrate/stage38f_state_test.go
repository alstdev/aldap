package migrate

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/upstream"
)

const sshaOld = "{SSHA}ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmquw=="

// opServer answers as RFC 4511 §4.5.1.8 says: «*» selects the user
// attributes; an operational attribute (op, by DN) comes when it is named.
// The reader is not allowed to see the attributes of hidden.
type opServer struct {
	entries []upstream.Entry
	op      map[string]map[string][]string
	hidden  []string
}

func (s *opServer) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	out := &upstream.Result{}
	for _, e := range s.entries {
		if !slices.Contains(e.Attrs["objectclass"], req.Filter.Value) {
			continue
		}
		at := maps.Clone(e.Attrs)
		for n, v := range s.op[e.DN] {
			if !slices.Contains(s.hidden, n) && slices.ContainsFunc(req.Attrs, func(a string) bool { return strings.EqualFold(a, n) }) {
				at[strings.ToLower(n)] = v
			}
		}
		out.Entries = append(out.Entries, upstream.Entry{DN: e.DN, Attrs: at})
	}
	return out, nil
}

// person adds a user with the operational attributes op.
func (s *opServer) person(uid string, op map[string][]string) {
	dn := "uid=" + uid + ",dc=example,dc=org"
	s.entries = append(s.entries, upstream.Entry{DN: dn, Attrs: map[string][]string{
		"objectclass": {"top", "inetOrgPerson"}, "uid": {uid}, "sn": {"Example"}, "cn": {uid}, "employeetype": {"TRUE"}, "userpassword": {sshaOld}}})
	if s.op == nil {
		s.op = map[string]map[string][]string{}
	}
	id := "a0000000-0000-4000-8000-" + strings.Repeat("0", 10) + string([]byte{'0' + byte(len(s.entries)/10), '0' + byte(len(s.entries)%10)})
	s.op[dn] = maps.Clone(op)
	if s.op[dn] == nil {
		s.op[dn] = map[string][]string{}
	}
	s.op[dn]["entryUUID"] = []string{id}
}

func genericServer(m map[string]string) config.Migration {
	return config.Migration{URL: "ldaps://ldap.example.org", Kind: "generic", BaseDN: "dc=example,dc=org",
		UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", Map: m}
}

// TestStage38f_SourceState: an account the server keeps disabled, or whose
// access has an end there, comes in that state although the attribute is
// operational; the report counts them.
func TestStage38f_SourceState(t *testing.T) {
	srv := &opServer{}
	for _, p := range []struct {
		uid string
		op  map[string][]string
	}{
		{"active", nil},
		{"unlocked", map[string][]string{"nsAccountLock": {"FALSE"}}},
		{"locked389", map[string][]string{"nsAccountLock": {"TRUE"}}},
		{"lockedopen", map[string][]string{"pwdAccountLockedTime": {"000001010000Z"}}},
		{"lockout", map[string][]string{"pwdAccountLockedTime": {"20261201080000Z"}}},
		{"ended", map[string][]string{"krbPrincipalExpiration": {"20200301080000Z"}}},
		{"noend", map[string][]string{"krbPrincipalExpiration": {"19700101000000Z"}}},
		{"pwdend", map[string][]string{"pwdEndTime": {"20990301100000+0200"}}},
		{"earliest", map[string][]string{"krbPrincipalExpiration": {"20990301080000Z"}, "pwdEndTime": {"20980301080000Z"}}},
		{"oneend", map[string][]string{"krbPrincipalExpiration": {"19700101000000Z"}, "pwdEndTime": {"20980301080000Z"}}},
		{"badend", map[string][]string{"krbPrincipalExpiration": {"soon"}}},
	} {
		srv.person(p.uid, p.op)
	}
	f := newFixture(t)
	f.use(sourceOf(t, srv, genericServer(nil)))
	rep := f.applyLDAP(t)
	if want := (State{Users: 11, Known: 4, Disabled: 2, Ends: 4}); rep.State == nil || *rep.State != want || rep.State.Unread() {
		t.Errorf("the state in the report: %+v, want %+v", rep.State, want)
	}
	us := f.users(t)
	if len(us) != 11 {
		t.Fatalf("users %+v, skipped %+v", rep.Users, rep.Skipped)
	}
	ends := map[string]string{"ended": "2020-03-01T08:00:00Z", "pwdend": "2099-03-01T08:00:00Z", "earliest": "2098-03-01T08:00:00Z", "oneend": "2098-03-01T08:00:00Z"}
	for uid, u := range us {
		if want := uid == "locked389" || uid == "lockedopen"; u.Disabled != want {
			t.Errorf("%s: disabled %v, want %v", uid, u.Disabled, want)
		}
		got := ""
		if u.Expires != nil {
			got = u.Expires.UTC().Format("2006-01-02T15:04:05Z07:00")
		}
		if got != ends[uid] {
			t.Errorf("%s: the access ends %q, want %q", uid, got, ends[uid])
		}
	}
	for _, want := range []NotMoved{{KindUser, "pwdAccountLockedTime", 1, ReasonLockout}, {KindUser, "krbPrincipalExpiration", 1, ReasonBadValue}} {
		if !slices.Contains(rep.NotMoved, want) {
			t.Errorf("not named as not moved: %+v in %+v", want, rep.NotMoved)
		}
	}
}

// TestStage38f_SourceStateHidden: when the server sends no state of any
// account, the report says so; an import with Update after the reader got
// the right disables the accounts moved before, and leaves an account
// disabled here as it is while the server says nothing of it.
func TestStage38f_SourceStateHidden(t *testing.T) {
	srv := &opServer{hidden: []string{"nsAccountLock"}}
	srv.person("ann", nil)
	srv.person("left", map[string][]string{"nsAccountLock": {"TRUE"}})
	srv.person("tried", map[string][]string{"pwdAccountLockedTime": {"20261201080000Z"}})
	srv.hidden = append(srv.hidden, "pwdAccountLockedTime")
	f := newFixture(t)
	f.use(sourceOf(t, srv, genericServer(nil)))
	rep := f.applyLDAP(t)
	if want := (State{Users: 3}); rep.State == nil || *rep.State != want || !rep.State.Unread() {
		t.Fatalf("the state in the report: %+v", rep.State)
	}
	disabled := true
	for _, uid := range []string{"ann", "tried"} {
		u := f.users(t)[uid]
		if _, err := f.d.UpdateUser(u.ID, directory.UserInput{Disabled: &disabled}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	srv.hidden = nil
	ctx := t.Context()
	o := Options{Format: FormatLDAP, Update: true}
	res, err := f.im.Check(ctx, nil, o, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Report.Updated) != 1 || res.Report.Updated[0].Name != "left" || res.Report.Updated[0].State != StateDisabled {
		t.Errorf("updated: %+v", res.Report.Updated)
	}
	if _, err := f.im.Apply(ctx, nil, o, "admin", res.Confirm); err != nil {
		t.Fatal(err)
	}
	for uid, u := range f.users(t) {
		if !u.Disabled {
			t.Errorf("%s is active", uid)
		}
	}
}

// TestStage38f_SourceStateMap: [migration.map] reads operational attributes
// too, and no mapping of an attribute that holds the state loses the state.
func TestStage38f_SourceStateMap(t *testing.T) {
	for name, mp := range map[string]map[string]string{
		"to itself":     {"nsAccountLock": "nsAccountLock"},
		"to disabled":   {"nsAccountLock": "disabled"},
		"to a field":    {"nsAccountLock": "description"},
		"from another":  {"employeeType": "nsAccountLock"},
		"other keeping": {"PWDACCOUNTLOCKEDTIME": "title"},
	} {
		t.Run(name, func(t *testing.T) {
			op := map[string][]string{"nsAccountLock": {"TRUE"}}
			switch name {
			case "from another":
				op = nil
			case "other keeping":
				op = map[string][]string{"pwdAccountLockedTime": {"000001010000Z"}}
			}
			srv := &opServer{}
			srv.person("left", op)
			f := newFixture(t)
			f.use(sourceOf(t, srv, genericServer(mp)))
			f.applyLDAP(t)
			u := f.users(t)["left"]
			if !u.Disabled {
				t.Error("the account comes active")
			}
			if name == "to a field" && u.Description != "TRUE" {
				t.Errorf("the mapped field: %q", u.Description)
			}
		})
	}
	srv := &opServer{}
	srv.person("ann", map[string][]string{"localEntryID": {"17"}})
	f := newFixture(t)
	f.use(sourceOf(t, srv, genericServer(map[string]string{"localEntryID": "employeeNumber"})))
	f.applyLDAP(t)
	if got := f.users(t)["ann"].EmployeeNumber; got != "17" {
		t.Errorf("an operational attribute of the map: %q", got)
	}
}

// TestStage38f_FileState: an LDIF file is counted the same; a table has no
// count.
func TestStage38f_FileState(t *testing.T) {
	f := newFixture(t)
	const ann = "version: 1\n\ndn: uid=ann,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\ncn: Ann\nsn: Example\n"
	o := Options{Format: FormatLDIF}
	if st := f.check(t, ann, o).State; st == nil || *st != (State{Users: 1}) || !st.Unread() {
		t.Errorf("a file without a state: %+v", st)
	}
	if st := f.check(t, ann+"nsAccountLock: true\nshadowExpire: 30000\n", o).State; st == nil || *st != (State{Users: 1, Known: 1, Disabled: 1, Ends: 1}) || st.Unread() {
		t.Errorf("a file with a state: %+v", st)
	}
	if st := f.check(t, "uid,cn,sn\nann,Ann,Example\n", Options{Format: FormatCSV}).State; st != nil || st.Unread() {
		t.Errorf("a table: %+v", st)
	}
}

// TestStage38f_EndOfTheAccess: the date of AD goes before every other one, of
// the others the earliest counts, and one that says «never» hides none.
func TestStage38f_EndOfTheAccess(t *testing.T) {
	f := newFixture(t)
	const ann = "version: 1\n\ndn: uid=ann,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\ncn: Ann\nsn: Example\n"
	const never, late, early = "19700101000000Z", "20270301100000Z", "20270201100000Z"
	for lines, want := range map[string]string{
		"accountExpires: 9223372036854775807\nshadowExpire: 20819\n":         "",
		"accountExpires: 134800000000000000\nshadowExpire: 20819\n":          "2028-03-01T12:26:40Z",
		"krbPrincipalExpiration: " + late + "\npwdEndTime: " + never + "\n":  "2027-03-01T10:00:00Z",
		"krbPrincipalExpiration: " + never + "\npwdEndTime: " + late + "\n":  "2027-03-01T10:00:00Z",
		"krbPrincipalExpiration: " + late + "\npwdEndTime: " + early + "\n":  "2027-02-01T10:00:00Z",
		"krbPrincipalExpiration: " + early + "\npwdEndTime: " + late + "\n":  "2027-02-01T10:00:00Z",
		"krbPrincipalExpiration: " + never + "\npwdEndTime: " + never + "\n": "",
	} {
		f.apply(t, ann+lines, Options{Format: FormatLDIF, Update: true})
		got := ""
		if e := f.users(t)["ann"].Expires; e != nil {
			got = e.UTC().Format(time.RFC3339)
		}
		if got != want {
			t.Errorf("%q: the end %q, want %q", lines, got, want)
		}
	}
}

// TestStage38f_GeneralTime: the forms of a generalized time.
func TestStage38f_GeneralTime(t *testing.T) {
	for v, want := range map[string]string{
		"20270301100000Z": "2027-03-01T10:00:00Z", "20270301100000.0Z": "2027-03-01T10:00:00Z", "20270301100000+0230": "2027-03-01T07:30:00Z",
		"202703011000Z": "2027-03-01T10:00:00Z", "2027030110Z": "2027-03-01T10:00:00Z",
	} {
		if got, ok := generalTime(v); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", v, got, ok, want)
		}
		if got, ok := generalTime(" " + v + " "); !ok || got != want {
			t.Errorf("%q between spaces: %q %v, want %q", v, got, ok, want)
		}
	}
	if got, ok := generalTime("19700101000000Z"); !ok || got != "" {
		t.Errorf("never: %q %v", got, ok)
	}
	for _, v := range []string{"", "soon", "20270301", "20270301100000", "20271301100000Z", "19691231235959Z", "000001010000Z"} {
		if got, ok := generalTime(v); ok {
			t.Errorf("%q is read as %q", v, got)
		}
	}
}
