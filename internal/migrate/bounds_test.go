package migrate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/upstream"
)

// check checks data and returns the report.
func (f *fixture) check(t *testing.T, data string, o Options) *Report {
	t.Helper()
	res, err := f.im.Check(context.Background(), []byte(data), o, "admin")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return res.Report
}

// TestImport_UnitDepth: a unit deeper than maxDepth levels is not made, in
// a table and in LDIF; its entries are skipped and the rest is imported.
func TestImport_UnitDepth(t *testing.T) {
	t.Parallel()
	path := func(n int) string { return strings.TrimSuffix(strings.Repeat("a/", n), "/") }
	f := newFixture(t)
	rep := f.check(t, "uid,sn,unit\nann,Example,"+path(maxDepth)+"\nbob,Example,"+path(maxDepth+1)+"\ncid,Example,"+path(2000)+"\ndee,Example,\n", Options{Format: FormatCSV})
	if rep.Units.Create != maxDepth || rep.Users.Create != 2 || rep.Users.Skip != 2 {
		t.Errorf("table: units %+v users %+v", rep.Units, rep.Users)
	}
	deep := 0
	for _, it := range rep.Skipped {
		if it.Kind == KindUnit && it.Reason == ReasonDepth && len(it.Name) <= MaxValue {
			deep++
		}
	}
	if deep != 2 {
		t.Errorf("skipped units: %+v", rep.Skipped)
	}

	var b strings.Builder
	b.WriteString("dn: dc=example,dc=org\nobjectClass: domain\ndc: example\n\n")
	dn := "dc=example,dc=org"
	for i := range maxDepth + 5 {
		dn = fmt.Sprintf("ou=u%d,%s", i, dn)
		fmt.Fprintf(&b, "dn: %s\nobjectClass: organizationalUnit\nou: u%d\n\n", dn, i)
	}
	fmt.Fprintf(&b, "dn: uid=eve,%s\nobjectClass: inetOrgPerson\nuid: eve\nsn: E\ncn: Eve\n\n", dn)
	rep = f.check(t, b.String(), Options{Format: FormatLDIF})
	if rep.Units.Create != maxDepth || rep.Units.Skip != 5 || rep.Users.Create != 0 || rep.Users.Skip != 1 {
		t.Errorf("LDIF: units %+v users %+v", rep.Units, rep.Users)
	}
}

// TestImport_TooMany: an import that would make more units, or more groups
// of the column groups, than one import may is refused as a whole.
func TestImport_TooMany(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var units, groups strings.Builder
	units.WriteString("uid,sn,unit\n")
	groups.WriteString("uid,sn,groups\n")
	for i := range maxUnits/10 + 1 {
		fmt.Fprintf(&units, "u%d,E,%d/a/b/c/d/e/f/g/h/i\n", i, i)
		names := make([]string, 10)
		for j := range names {
			names[j] = fmt.Sprintf("g%d-%d", i, j)
		}
		fmt.Fprintf(&groups, "u%d,E,%s\n", i, strings.Join(names, ";"))
	}
	for name, data := range map[string]string{"units": units.String(), "groups": groups.String()} {
		if _, err := f.im.Check(context.Background(), []byte(data), Options{Format: FormatCSV}, "admin"); !errors.Is(err, ErrTooMuch) {
			t.Errorf("%s: %v, want ErrTooMuch", name, err)
		}
	}
	if n := len(f.users(t)); n != 0 {
		t.Errorf("%d users after refused checks", n)
	}
}

// TestImport_Linear: twice the units take about twice the time, not four
// times, and the directory answers while an import is planned.
func TestImport_Linear(t *testing.T) {
	f := newFixture(t)
	file := func(n int) string {
		var b strings.Builder
		b.WriteString("dn: dc=example,dc=org\nobjectClass: domain\ndc: example\n\n")
		for i := range n {
			fmt.Fprintf(&b, "dn: ou=u%d,dc=example,dc=org\nobjectClass: organizationalUnit\nou: u%d\n\n", i, i)
		}
		return b.String()
	}
	small, large := file(maxUnits/4), file(maxUnits)
	took := func(data string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			s := time.Now()
			f.check(t, data, Options{Format: FormatLDIF})
			best = min(best, time.Since(s))
		}
		return best
	}
	// Four times the units: about 4 times the time when linear, 16 when
	// quadratic.
	if a, b := took(small), took(large); b > 10*a {
		t.Errorf("%d units take %v, %d take %v", maxUnits/4, a, maxUnits, b)
	}
}

// TestImport_Canceled: an import ends with the call that asked for it,
// while it is planned and while it waits for another import.
func TestImport_Canceled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.im.Check(ctx, []byte(sampleLDIF), Options{Format: FormatLDIF}, "admin"); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled check: %v", err)
	}
	done, err := f.im.turn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := f.im.Check(ctx, []byte(sampleLDIF), Options{Format: FormatLDIF}, "admin"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a check behind another import: %v", err)
	}
	if _, err := f.im.Apply(ctx, []byte(sampleLDIF), Options{Format: FormatLDIF}, "admin", "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an import behind another one: %v", err)
	}
	done()
	f.check(t, sampleLDIF, Options{Format: FormatLDIF})
}

// bigServer answers with entries whose values share their bytes.
type bigServer struct {
	entries int
	ranged  int
	reqs    []upstream.SearchRequest
}

func (s *bigServer) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	s.reqs = append(s.reqs, req)
	mib := strings.Repeat("a", 1<<20)
	if req.Scope == upstream.ScopeBase {
		lo, _ := strconv.Atoi(strings.TrimSuffix(req.Attrs[0][strings.Index(req.Attrs[0], "=")+1:], "-*"))
		return &upstream.Result{Entries: []upstream.Entry{{DN: req.Base, Attrs: map[string][]string{
			fmt.Sprintf("member;range=%d-%d", lo, lo): {mib}}}}}, nil
	}
	out := &upstream.Result{}
	for i := range s.entries {
		at := map[string][]string{"objectclass": {"top", "person"}, "uid": {fmt.Sprintf("u%d", i)}, "sn": {"E"}, "description": {mib}}
		if s.ranged > 0 {
			at["member;range=0-0"] = []string{mib}
		}
		out.Entries = append(out.Entries, upstream.Entry{DN: fmt.Sprintf("uid=u%d,dc=example,dc=org", i), Attrs: at})
	}
	return out, nil
}

// TestSource_ByteLimit: the bytes read from the server are bounded, over
// all its answers and over the parts of one attribute; the values of
// pictures are not asked to be kept.
func TestSource_ByteLimit(t *testing.T) {
	t.Parallel()
	m := config.Migration{URL: "ldaps://ldap.example.org", Kind: "generic", BaseDN: "dc=example,dc=org", UserFilter: "(objectClass=person)", GroupFilter: "(objectClass=groupOfNames)"}
	for name, srv := range map[string]*bigServer{"entries": {entries: maxRead>>20 + 1}, "ranges": {entries: 1, ranged: 1}} {
		src := sourceOf(t, srv, m)
		_, err := src.Read(context.Background())
		if !errors.Is(err, ErrSource) || !strings.Contains(err.Error(), "narrow base_dn") {
			t.Errorf("%s: %v", name, err)
		}
		if srv.reqs[0].MaxBytes != maxRead || !slices.Contains(srv.reqs[0].NameOnly, "jpegphoto") {
			t.Errorf("%s: the first request %+v", name, srv.reqs[0])
		}
	}
	if recs, err := sourceOf(t, &bigServer{entries: 3}, m).Read(context.Background()); err != nil || len(recs) != 3 {
		t.Errorf("a small answer: %d %v", len(recs), err)
	}
}

// TestImport_Members: a group of the file that would hold itself through a
// group that is already here is the one that stays as it is; the others get
// their members.
func TestImport_Members(t *testing.T) {
	t.Parallel()
	const group = "dn: cn=%s,ou=groups,dc=example,dc=org\nobjectClass: groupOfNames\ncn: %s\n"
	f := newFixture(t)
	// Here x contains y. The file puts the new group n into y, and x into n.
	f.apply(t, fmt.Sprintf(group+"member: cn=y,ou=groups,dc=example,dc=org\n\n"+group+"\n", "x", "x", "y", "y"), Options{Format: FormatLDIF})
	rep := f.apply(t, "dn: uid=ann,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\nsn: A\ncn: Ann\n\n"+
		fmt.Sprintf(group+"\n"+group+"member: cn=n,ou=groups,dc=example,dc=org\n\n"+group, "x", "x", "y", "y", "n", "n")+
		"member: cn=x,ou=groups,dc=example,dc=org\nmember: uid=ann,ou=people,dc=example,dc=org\n\n", Options{Format: FormatLDIF, Update: true})
	i := slices.IndexFunc(rep.Created, func(it Item) bool { return it.Name == "n" })
	if i < 0 || !slices.Equal(rep.Created[i].Added, []string{"ann", "x"}) {
		t.Fatalf("created %+v", rep.Created)
	}
	if len(rep.Skipped) != 1 || rep.Skipped[0].Name != "y" || rep.Skipped[0].Reason != ReasonCycle || len(rep.Notes) != 0 {
		t.Errorf("skipped %+v notes %+v", rep.Skipped, rep.Notes)
	}
	if n, y := f.group(t, "n"), f.group(t, "y"); len(n.Members) != 2 || len(y.Members) != 0 {
		t.Errorf("members of n: %+v, of y: %+v", n.Members, y.Members)
	}
}

// TestPlanner_AddMembers: when the directory refuses the members of a group
// together, each is tried alone: the others are added, and the refused one
// is named.
func TestPlanner_AddMembers(t *testing.T) {
	t.Parallel()
	const group = "dn: cn=%s,ou=groups,dc=example,dc=org\nobjectClass: groupOfNames\ncn: %s\n"
	f := newFixture(t)
	f.apply(t, "dn: uid=ann,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\nsn: A\ncn: Ann\n\n"+
		fmt.Sprintf(group+"member: cn=y,ou=groups,dc=example,dc=org\n\n"+group+"\n", "x", "x", "y", "y"), Options{Format: FormatLDIF})
	ann, x, y := f.users(t)["ann"].ID, f.group(t, "x").ID, f.group(t, "y").ID
	for _, tc := range []struct {
		ids, want []string
		notes     int
	}{{[]string{x, ann}, []string{ann}, 1}, {[]string{x}, nil, 1}, {[]string{ann}, []string{ann}, 0}, {nil, nil, 0}} {
		errKeep := errors.New("nothing is kept")
		err := f.d.Batch("admin", func(tx *directory.Tx) error {
			p := &planner{ctx: t.Context(), tx: tx, rep: newReport(FormatLDIF)}
			got, err := p.addMembers(y, "y", 5, tc.ids)
			if err != nil || !slices.Equal(got, tc.want) || len(p.rep.Notes) != tc.notes || tx.Members(y)[ann] != slices.Contains(tc.want, ann) {
				t.Errorf("%v: added %v notes %+v %v", tc.ids, got, p.rep.Notes, err)
			}
			for _, n := range p.rep.Notes {
				if n.Name != "y" || n.Line != 5 || n.Reason != ReasonMembers || n.Message == "" {
					t.Errorf("note %+v", n)
				}
			}
			return errKeep
		})
		if !errors.Is(err, errKeep) {
			t.Fatal(err)
		}
	}
}
