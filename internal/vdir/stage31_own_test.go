package vdir

import (
	"context"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/listener"
)

// withGID returns the entries of ownEntries with gidNumber on the groups.
func withGID(now time.Time, gids map[string]string) []OwnEntry {
	es := ownEntries(now)
	for i := range es {
		if gid, ok := gids[es[i].DN]; ok {
			attrs := make(map[string][]string, len(es[i].Attrs)+1)
			for k, v := range es[i].Attrs {
				attrs[k] = v
			}
			attrs["objectClass"] = append(append([]string(nil), attrs["objectClass"]...), "posixGroup")
			attrs["gidNumber"] = []string{gid}
			es[i].Attrs = attrs
		}
	}
	return es
}

// resync reads the own directory again into the copy of the profile, as
// the daemon does after every change of the directory.
func (f *fixture) resyncOwn(t *testing.T, own *Own, entries []OwnEntry) {
	t.Helper()
	own.Set(entries)
	data, _, err := f.d.SyncReplica(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.d.o.Replica = staticReplica{data: data}
}

func (f *fixture) groupGID(t *testing.T, name string) []string {
	t.Helper()
	_, es := f.search(t, "cn="+name+","+groupsDN, listener.ScopeBase, "(objectClass=*)", "gidNumber", "memberUid")
	if len(es) != 1 {
		t.Fatalf("group %s: %v", name, es)
	}
	return attr(es[0], "gidNumber")
}

// TestOwn_PosixGroupGID covers TESTING.md 209: a virtual posixGroup with
// one group of the own directory in members.ad_groups gives the gidNumber
// of that group, a changed number is in the next snapshot, and a group with
// gid_number keeps it.
func TestOwn_PosixGroupGID(t *testing.T) {
	t.Parallel()
	f, _ := ownFixture(t, func(p *config.Profile) {
		p.Groups["linux"] = config.Group{ObjectClass: "posixGroup", Members: config.GroupMembers{ADGroups: []string{ownTeam}}}
		p.Groups["fixed"] = config.Group{ObjectClass: "posixGroup", GIDNumber: 5000, Members: config.GroupMembers{ADGroups: []string{ownTeam}}}
		p.Groups["pair"] = config.Group{ObjectClass: "posixGroup", GIDNumber: 5001, Members: config.GroupMembers{ADGroups: []string{ownTeam, ownStaff}}}
	})
	own, ok := f.d.src.(*Own)
	if !ok {
		t.Fatalf("source is %T", f.d.src)
	}
	now := time.Now()
	// Without a number in the directory the group has no gidNumber at all.
	if got := f.groupGID(t, "linux"); len(got) != 0 {
		t.Errorf("group without a number: gidNumber = %v, want none", got)
	}
	f.resyncOwn(t, own, withGID(now, map[string]string{ownTeam: "10001", ownStaff: "10002"}))
	if got := f.groupGID(t, "linux"); len(got) != 1 || got[0] != "10001" {
		t.Errorf("gidNumber = %v, want 10001 (the number of team)", got)
	}
	f.resyncOwn(t, own, withGID(now, map[string]string{ownTeam: "10007", ownStaff: "10002"}))
	if got := f.groupGID(t, "linux"); len(got) != 1 || got[0] != "10007" {
		t.Errorf("after the change gidNumber = %v, want 10007", got)
	}
	for name, want := range map[string]string{"fixed": "5000", "pair": "5001"} {
		if got := f.groupGID(t, name); len(got) != 1 || got[0] != want {
			t.Errorf("%s: gidNumber = %v, want %s from gid_number", name, got, want)
		}
	}
	// The copy written to disk keeps the number.
	b, err := f.d.EncodeReplica(f.d.o.Replica.(staticReplica).data)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := f.d.DecodeReplica(b)
	if err != nil {
		t.Fatal(err)
	}
	f.d.o.Replica = staticReplica{data: data}
	if got := f.groupGID(t, "linux"); len(got) != 1 || got[0] != "10007" {
		t.Errorf("decoded copy: gidNumber = %v, want 10007", got)
	}
}

// TestOwn_NoRealDNs covers TESTING.md 211 on the profile side: everything
// an application of the own directory reads names the virtual tree, never
// a DN of the own directory.
func TestOwn_NoRealDNs(t *testing.T) {
	t.Parallel()
	f, _ := ownFixture(t, func(p *config.Profile) {
		p.Groups["linux"] = config.Group{ObjectClass: "posixGroup", Members: config.GroupMembers{ADGroups: []string{ownTeam}}}
	})
	own := f.d.src.(*Own)
	f.resyncOwn(t, own, withGID(time.Now(), map[string]string{ownTeam: "10001"}))
	for _, base := range []string{vb, usersDN, groupsDN} {
		res, es := f.search(t, base, listener.ScopeSub, "(objectClass=*)")
		if res.Code != 0 || len(es) == 0 {
			t.Fatalf("%s: %v %d entries", base, res, len(es))
		}
		for _, e := range es {
			if !strings.HasSuffix(strings.ToLower(e.DN), vb) {
				t.Errorf("entry DN %q is outside virtual_base", e.DN)
			}
			for _, a := range e.Attrs {
				for _, v := range a.Values {
					if strings.Contains(strings.ToLower(v), ownBase) {
						t.Errorf("%s: %s = %q names the own directory", e.DN, a.Name, v)
					}
				}
			}
		}
	}
	// A search under the real DN of the own directory finds nothing.
	if res, es := f.search(t, ownPeople, listener.ScopeSub, "(objectClass=*)"); len(es) != 0 {
		t.Errorf("search under %s: %v %v", ownPeople, res, es)
	}
}
