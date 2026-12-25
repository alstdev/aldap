package migrate

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestStage38d_LinkedPassword (N9): an account linked to the entry of the
// file before gets the hash of a file only with Options.Update, and the
// report names it either way.
func TestStage38d_LinkedPassword(t *testing.T) {
	t.Parallel()
	const without = "dn: uid=ann,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\ncn: Ann\nsn: E\nentryUUID: 11111111-2222-4333-8444-555555555555\n"
	const first = "{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9hzYWx0"
	const second = "{SSHA}Vt9qgXbVqtJx9PUbZCSyTgFSmr1zYWx0"
	f := newFixture(t)
	f.apply(t, without, Options{Format: FormatLDIF})
	ann := f.users(t)["ann"]
	key := "k-" + ann.ID
	named := func(rep *Report, reason string) {
		t.Helper()
		if len(rep.Matched) != 1 || rep.Matched[0].Name != "ann" || rep.Matched[0].DN != ann.DN || rep.Matched[0].Reason != reason {
			t.Errorf("matched %+v, want ann with %s", rep.Matched, reason)
		}
	}
	for range 2 {
		rep := f.apply(t, without+"userPassword: "+first+"\n", Options{Format: FormatLDIF})
		named(rep, ReasonPasswordLeft)
		if p := rep.Passwords; p.Moved+p.Stored+p.Kept+p.Without != 0 || f.v.hashes[key] != "" || rep.Users.Unchanged != 1 {
			t.Fatalf("without update: %+v %+v, a hash is kept: %t", rep.Users, rep.Passwords, f.v.hashes[key] != "")
		}
	}
	rep := f.apply(t, without+"userPassword: "+first+"\n", Options{Format: FormatLDIF, Update: true})
	named(rep, ReasonPasswordMoved)
	if rep.Passwords.Moved != 1 || rep.Passwords.Stored != 1 || f.v.hashes[key] != first {
		t.Errorf("with update: %+v", rep.Passwords)
	}
	// The hash that is here already changes nothing.
	for _, update := range []bool{false, true} {
		rep = f.apply(t, without+"userPassword: "+first+"\n", Options{Format: FormatLDIF, Update: update})
		if len(rep.Matched) != 0 || rep.Passwords.Moved != 0 || rep.Passwords.Kept != 1 {
			t.Errorf("the same hash, update %t: %+v %+v", update, rep.Matched, rep.Passwords)
		}
	}
	// Another one is a password somebody else may know.
	named(f.apply(t, without+"userPassword: "+second+"\n", Options{Format: FormatLDIF}), ReasonPasswordLeft)
	if f.v.hashes[key] != first {
		t.Error("another hash replaced the one that waits for the first sign-in")
	}
	// An own password stays whatever is given, and nobody has to look.
	f.v.own[key] = true
	rep = f.apply(t, without+"userPassword: "+second+"\n", Options{Format: FormatLDIF, Update: true})
	if len(rep.Matched) != 0 || rep.Passwords.Kept != 1 || rep.Passwords.Moved != 0 {
		t.Errorf("an own password: %+v %+v", rep.Matched, rep.Passwords)
	}
}

// chainLDIF are n groups, each with its neighbor as its only member; the
// innermost group is the first of the file or the last one.
func chainLDIF(n int, innermostFirst bool) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "dn: cn=g%d,dc=x\nobjectClass: group\ncn: g%d\n", i, i)
		m := i + 1
		if innermostFirst {
			m = i - 1
		}
		if m >= 0 && m < n {
			fmt.Fprintf(&b, "member: cn=g%d,dc=x\n", m)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// TestStage38d_GroupChain (N18): the check of a file with a long chain of
// nested groups takes time in proportion to the file, in either order.
func TestStage38d_GroupChain(t *testing.T) {
	for _, innermostFirst := range []bool{true, false} {
		f := newFixture(t)
		const n = 16000
		start := time.Now()
		res, err := f.im.Check(context.Background(), []byte(chainLDIF(n, innermostFirst)), Options{Format: FormatLDIF}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if g := res.Report.Groups; g.Create != n || len(res.Report.Notes) != 0 {
			t.Errorf("groups %+v, notes %d", g, len(res.Report.Notes))
		}
		// Growing with the square of the file this took minutes.
		if took := time.Since(start); took > 45*time.Second {
			t.Errorf("innermost first %t: the check took %v", innermostFirst, took)
		}
	}
}

// TestStage38d_GroupOrder (N18): the groups get their members from the
// innermost one on, and the report still follows the file.
func TestStage38d_GroupOrder(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const n = 6
	f.apply(t, chainLDIF(n, false), Options{Format: FormatLDIF})
	for i := range n - 1 {
		if g := f.group(t, fmt.Sprintf("g%d", i)); len(g.Members) != 1 || g.Members[0].ID != f.group(t, fmt.Sprintf("g%d", i+1)).ID {
			t.Errorf("g%d has %+v", i, g.Members)
		}
	}
	// A member that is missing in every group: the notes and the updates.
	file := strings.ReplaceAll(chainLDIF(n, false), "objectClass: group\n", "objectClass: group\ndescription: new\nmember: cn=gone,dc=x\n")
	rep := f.apply(t, file, Options{Format: FormatLDIF, Update: true})
	for what, items := range map[string][]Item{"updated": rep.Updated, "notes": rep.Notes} {
		if len(items) != n || !slices.IsSortedFunc(items, func(a, b Item) int { return a.Line - b.Line }) {
			t.Errorf("%s: %+v", what, items)
		}
	}
}
