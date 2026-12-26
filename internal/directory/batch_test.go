package directory

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"testing"

	"aldap/internal/store"
)

// checkIndexes compares the indexes kept change by change with indexes
// rebuilt from the entries.
func checkIndexes(t *testing.T, d *Directory) {
	t.Helper()
	norm := func(m map[string][]string) map[string][]string {
		out := map[string][]string{}
		for k, v := range m {
			out[k] = slices.Sorted(slices.Values(v))
		}
		return out
	}
	uids, mails, groups, memberOf := maps.Clone(d.uids), norm(d.mails), maps.Clone(d.groups), norm(d.memberOf)
	uidNums, gidNums, sources, ous := maps.Clone(d.uidNums), maps.Clone(d.gidNums), maps.Clone(d.sources), maps.Clone(d.ous)
	kids := maps.Clone(d.kids)
	d.reindex()
	switch {
	case !maps.Equal(kids, d.kids):
		t.Errorf("entries of the units %v, rebuilt %v", kids, d.kids)
	case !maps.EqualFunc(ous, d.ous, slices.Equal):
		t.Errorf("units %v, rebuilt %v", ous, d.ous)
	case !maps.Equal(uids, d.uids):
		t.Errorf("uids %v, rebuilt %v", uids, d.uids)
	case !maps.EqualFunc(mails, norm(d.mails), slices.Equal):
		t.Errorf("mails %v, rebuilt %v", mails, d.mails)
	case !maps.EqualFunc(groups, d.groups, slices.Equal):
		t.Errorf("groups %v, rebuilt %v", groups, d.groups)
	case !maps.EqualFunc(memberOf, norm(d.memberOf), slices.Equal):
		t.Errorf("memberOf %v, rebuilt %v", memberOf, d.memberOf)
	case !maps.Equal(uidNums, d.uidNums) || !maps.Equal(gidNums, d.gidNums):
		t.Errorf("numbers %v %v, rebuilt %v %v", uidNums, gidNums, d.uidNums, d.gidNums)
	case !maps.Equal(sources, d.sources):
		t.Errorf("sources %v, rebuilt %v", sources, d.sources)
	}
}

func TestBatch_WritesOnceAtTheEnd(t *testing.T) {
	f := newFixture(t)
	f.ev.take()
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	var ivan, sales string
	err := f.d.Batch("import", func(tx *Tx) error {
		ou, a, err := tx.CreateOU(OUInput{Name: sp("sales"), Parent: sp(people)}, "src-ou")
		if err != nil || !slices.Equal(a.Actions, []string{ActionCreate}) {
			t.Fatalf("CreateOU: %v %+v", err, a)
		}
		sales = ou.ID
		u, _, err := tx.CreateUser(UserInput{UID: sp("ivan"), SN: sp("Melnyk"), Mail: sp("ivan@example.org"), Parent: sp(sales)}, "src-ivan")
		if err != nil {
			t.Fatal(err)
		}
		ivan = u.ID
		if _, _, err := tx.CreateUser(UserInput{UID: sp("olena"), SN: sp("Koval"), Mail: sp("olena@example.org"), Parent: sp(sales)}, ""); err != nil {
			t.Fatal(err)
		}
		g, _, err := tx.CreateGroup(GroupInput{CN: sp("sales"), Parent: sp(sales), Members: &[]string{ivan}}, "src-g")
		if err != nil {
			t.Fatal(err)
		}
		_, a, err = tx.UpdateUser(ivan, UserInput{UID: sp("ivan.m"), Title: sp("Lead")}, "")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(a.Actions, []string{ActionRename, ActionUpdate}) || !slices.Equal(a.Fields, []string{"uid", "title"}) {
			t.Errorf("update: %+v", a)
		}
		if _, ok := tx.UserByUID("ivan"); ok {
			t.Error("the old login is still found")
		}
		if u, ok := tx.UserByUID("IVAN.M"); !ok || u.ID != ivan || len(u.Groups) != 1 || u.Groups[0].ID != g.ID {
			t.Errorf("UserByUID: %v %+v", ok, u)
		}
		if got, ok := tx.BySource("src-g"); !ok || got.ID != g.ID || got.Kind != KindGroup {
			t.Errorf("BySource: %v %+v", ok, got)
		}
		if _, ok := tx.ChildOU(people, "SALES"); !ok {
			t.Error("ChildOU did not find the new unit")
		}
		checkIndexes(t, tx.d)
		if evs := f.ev.take(); len(evs) != 0 {
			t.Errorf("events before the end: %v", evs)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Batch: %v", err)
	}
	if evs := f.ev.take(); len(evs) != 6 {
		t.Errorf("events: %d, want 6", len(evs))
	}
	f.reopen(t)
	u, err := f.d.User(ivan)
	if err != nil || u.UID != "ivan.m" || u.Title != "Lead" || u.Parent != sales || len(u.History) != 3 {
		t.Fatalf("after a restart: %v %+v", err, u)
	}
	// The sequence of the history goes on after the batch.
	o := f.user(t, "taras", sales)
	if o, err = f.d.User(o.ID); err != nil || len(o.History) != 1 {
		t.Fatalf("history of a later user: %v %+v", err, o.History)
	}
	if f.d.sources["src-ivan"] != ivan || f.d.sources["src-ou"] != sales {
		t.Errorf("sources after a restart: %v", f.d.sources)
	}
	if f.d.SourceOf(ivan) != "src-ivan" || f.d.SourceOf(o.ID) != "" || f.d.SourceOf("no-such-id") != "" {
		t.Errorf("SourceOf: %q %q", f.d.SourceOf(ivan), f.d.SourceOf(o.ID))
	}
}

func TestBatch_ErrorKeepsNothing(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	kept := f.user(t, "kept", people, func(in *UserInput) { in.Mail = sp("kept@example.org") })
	g := f.group(t, "team", people, kept.ID)
	f.ev.take()
	before := len(f.d.entries)
	stop := errors.New("stop")
	err := f.d.Batch("import", func(tx *Tx) error {
		u, _, err := tx.CreateUser(UserInput{UID: sp("new"), SN: sp("N"), Mail: sp("new@example.org"), Parent: sp(people)}, "s1")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.UpdateUser(kept.ID, UserInput{UID: sp("renamed"), Mail: sp("other@example.org")}, "s2"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.UpdateGroup(g.ID, GroupInput{AddMembers: []string{u.ID}}, ""); err != nil {
			t.Fatal(err)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("Batch: %v", err)
	}
	if len(f.d.entries) != before {
		t.Errorf("entries: %d, want %d", len(f.d.entries), before)
	}
	if u, err := f.d.User(kept.ID); err != nil || u.UID != "kept" || u.Mail != "kept@example.org" || u.Version != kept.Version {
		t.Errorf("kept user changed: %v %+v", err, u)
	}
	if gr, _ := f.d.Group(g.ID); len(gr.Members) != 1 {
		t.Errorf("members: %+v", gr.Members)
	}
	if len(f.d.sources) != 0 {
		t.Errorf("sources: %v", f.d.sources)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("events: %v", evs)
	}
	checkIndexes(t, f.d)
	// The names the batch took are free again.
	f.user(t, "new", people, func(in *UserInput) { in.Mail = sp("new@example.org") })
	f.user(t, "renamed", people)
	f.reopen(t)
	if u, err := f.d.User(kept.ID); err != nil || u.UID != "kept" {
		t.Errorf("after a restart: %v %+v", err, u)
	}
}

func TestBatch_Savepoint(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	old := f.user(t, "old", people)
	f.ev.take()
	err := f.d.Batch("import", func(tx *Tx) error {
		a, _, err := tx.CreateUser(UserInput{UID: sp("a"), SN: sp("A"), Parent: sp(people)}, "")
		if err != nil {
			t.Fatal(err)
		}
		sp1 := tx.Savepoint()
		if _, _, err := tx.UpdateUser(old.ID, UserInput{Title: sp("Changed"), UID: sp("older")}, "s-old"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.CreateUser(UserInput{UID: sp("b"), SN: sp("B"), Parent: sp(people)}, ""); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.CreateGroup(GroupInput{CN: sp("g"), Parent: sp(people), Members: &[]string{a.ID, old.ID}}, ""); err != nil {
			t.Fatal(err)
		}
		tx.RollbackTo(sp1)
		checkIndexes(t, tx.d)
		if _, ok := tx.UserByUID("b"); ok {
			t.Error("b is still there")
		}
		if u, ok := tx.UserByUID("old"); !ok || u.Title != "" || len(u.Groups) != 0 {
			t.Errorf("old after the rollback: %v %+v", ok, u)
		}
		if _, ok := tx.BySource("s-old"); ok {
			t.Error("the source is still bound")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if evs := f.ev.take(); len(evs) != 1 {
		t.Errorf("events: %v", evs)
	}
	f.reopen(t)
	if _, ok := f.d.uids["b"]; ok {
		t.Error("b was stored")
	}
	if _, ok := f.d.uids["a"]; !ok {
		t.Error("a was not stored")
	}
}

func TestBatch_SourceOnly(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "ivan", people)
	g := f.group(t, "team", people, u.ID)
	f.ev.take()
	err := f.d.Batch("import", func(tx *Tx) error {
		for _, c := range []func() (Applied, error){
			func() (Applied, error) {
				_, a, err := tx.UpdateUser(u.ID, UserInput{SN: sp("Melnyk")}, "s-u")
				return a, err
			},
			func() (Applied, error) { _, a, err := tx.UpdateGroup(g.ID, GroupInput{}, "s-g"); return a, err },
			func() (Applied, error) { _, a, err := tx.UpdateOU(people, OUInput{}, "s-o"); return a, err },
		} {
			a, err := c()
			if err != nil || a.Changed() || a.ID == "" {
				t.Errorf("binding a source: %v %+v", err, a)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("events: %v", evs)
	}
	f.reopen(t)
	got, _ := f.d.User(u.ID)
	if got.Version != u.Version || len(got.History) != 1 {
		t.Errorf("version %d history %d", got.Version, len(got.History))
	}
	if f.d.sources["s-u"] != u.ID || f.d.sources["s-g"] != g.ID || f.d.sources["s-o"] != people {
		t.Errorf("sources: %v", f.d.sources)
	}
	// A later change keeps the source.
	if _, err := f.d.UpdateUser(u.ID, UserInput{Title: sp("Lead")}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if f.d.sources["s-u"] != u.ID {
		t.Errorf("source lost: %v", f.d.sources)
	}
}

func TestBatch_Refusals(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	var kept *Tx
	err := f.d.Batch("import", func(tx *Tx) error {
		kept = tx
		if _, _, err := tx.CreateUser(UserInput{UID: sp("Bad Name"), SN: sp("X"), Parent: sp(people)}, ""); !isField(err, "uid", ErrInvalid) {
			t.Errorf("bad uid: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := kept.CreateUser(UserInput{UID: sp("late"), SN: sp("L"), Parent: sp(people)}, ""); !errors.Is(err, ErrBatchDone) {
		t.Errorf("a call after the batch: %v", err)
	}
	if _, ok := kept.UserByUID("late"); ok {
		t.Error("lookup after the batch")
	}
	kept.RollbackTo(0)
}

// failingStore refuses every write.
type failingStore struct{ Store }

func (failingStore) DirectoryUpdate(func(*store.DirTx) error) error { return errors.New("disk full") }

func TestBatch_WriteFails(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.ev.take()
	before := len(f.d.entries)
	f.d.st = failingStore{f.st}
	err := f.d.Batch("import", func(tx *Tx) error {
		_, _, err := tx.CreateUser(UserInput{UID: sp("x"), SN: sp("X"), Parent: sp(people)}, "s")
		return err
	})
	if err == nil {
		t.Fatal("no error")
	}
	if len(f.d.entries) != before || len(f.d.sources) != 0 {
		t.Errorf("entries %d sources %v", len(f.d.entries), f.d.sources)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("events: %v", evs)
	}
	f.d.st = f.st
	f.d.mu.Lock()
	f.d.loaded = false
	f.d.mu.Unlock()
	if err := f.d.Batch("import", func(*Tx) error { return nil }); !errors.Is(err, ErrUnavailable) {
		t.Errorf("not loaded: %v", err)
	}
}

// TestBatch_DirectoryStaysOpen: reads and changes go on while a batch runs;
// a change made meanwhile makes it run again over the new directory.
func TestBatch_DirectoryStaysOpen(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.user(t, "first", people)
	runs := 0
	err := f.d.Batch("import", func(tx *Tx) error {
		runs++
		if _, _, err := f.d.Users(Query{}); err != nil {
			t.Fatal(err)
		}
		if _, ok := tx.UserByUID("meanwhile"); ok != (runs > 1) {
			t.Errorf("run %d sees the change made meanwhile: %v", runs, ok)
		}
		if runs == 1 {
			f.user(t, "meanwhile", people)
		}
		_, _, err := tx.CreateUser(UserInput{UID: sp("imported"), SN: sp("I"), Parent: sp(people)}, "")
		return err
	})
	if err != nil || runs != 2 {
		t.Fatalf("Batch: %v after %d runs", err, runs)
	}
	checkIndexes(t, f.d)
	f.reopen(t)
	for _, uid := range []string{"first", "meanwhile", "imported"} {
		if us, _, err := f.d.Users(Query{Name: uid}); err != nil || len(us) != 1 {
			t.Errorf("%s after a restart: %d, %v", uid, len(us), err)
		}
	}
}

// TestBatch_ChangedEveryTime: nothing is kept when the directory changes
// during every run.
func TestBatch_ChangedEveryTime(t *testing.T) {
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	f.ev.take()
	runs := 0
	err := f.d.Batch("import", func(tx *Tx) error {
		runs++
		f.user(t, "u"+strconv.Itoa(runs), people)
		f.ev.take()
		_, _, err := tx.CreateUser(UserInput{UID: sp("imported"), SN: sp("I"), Parent: sp(people)}, "")
		return err
	})
	if !errors.Is(err, ErrBatchChanged) || runs != batchTries {
		t.Fatalf("Batch: %v after %d runs", err, runs)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("events: %v", evs)
	}
	if us, _, err := f.d.Users(Query{Name: "imported"}); err != nil || len(us) != 0 {
		t.Errorf("kept: %d, %v", len(us), err)
	}
}
