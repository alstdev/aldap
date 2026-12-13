package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/directory"
)

// Stage 29c: the restore of a backup taken under load (TESTING.md 132).

// trySetOwnPassword is setOwnPassword for a goroutine: it returns the
// error instead of failing the test.
func (r *running) trySetOwnPassword(name, password string) error {
	ctx := context.Background()
	l, err := r.controller().UserLinkAs(ctx, name, "admin", config.RoleAdmin)
	if err != nil {
		return fmt.Errorf("link for %s: %w", name, err)
	}
	ca, err := r.d.findCopyAccount(name)
	if err != nil {
		return err
	}
	a := vaultAccount(ca.acct)
	return r.d.state.vault.pw.SetPasswordByLink(ctx, &a, l.Code, []byte(password))
}

// rewriteOnce replaces the one match of re in s by repl.
func rewriteOnce(t *testing.T, s, re, repl string) string {
	t.Helper()
	rx := regexp.MustCompile(re)
	if n := len(rx.FindAllStringIndex(s, -1)); n != 1 {
		t.Fatalf("%s matches %d times", re, n)
	}
	return rx.ReplaceAllLiteralString(s, repl)
}

// restoreBackup extracts a backup of the store into a new directory, the
// way docs/standalone.md «Backup and restore» says: every file of the
// archive, mode 0600, nothing else.
func restoreBackup(t *testing.T, backup io.Reader) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(backup)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return dir
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(h.Name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// s29pw is the own password of uid; it does not contain the login.
func s29pw(uid string) string { return "S3CR3T-own-Passw0rd-k" + uid[1:] }

// TestStage29_RestoreUnderLoad is TESTING.md scenario 132: a backup is
// taken while users are created and added to a group, passwords are set
// and an application searches; the old instance is gone, a new one starts
// from the extracted backup with the same key halves, and the directory,
// the groups, the custom fields and the own passwords are in place.
func TestStage29_RestoreUnderLoad(t *testing.T) {
	r := startOwnApp(t)
	d := r.d.state.vault.dir
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, o := range ous {
		ids[o.Name] = o.ID
	}
	fieldName, kind, typ := "room", "user", "string"
	if _, err := d.CreateField(directory.FieldInput{Name: &fieldName, Kind: &kind, Type: &typ, Labels: &directory.Labels{EN: "Room", UK: "Кімната"}}, "test"); err != nil {
		t.Fatal(err)
	}
	// Before the load: u000..u119 with a room; groups staff (u000..u009,
	// the virtual group everyone of the profile), g01..g11 of ten users
	// each, all of them nested in "all"; own passwords of u000..u009.
	const users = 120
	uids := make([]string, users)
	for i := range users {
		uids[i] = fmt.Sprintf("u%03d", i)
		u, err := d.CreateUser(directory.UserInput{
			UID: &uids[i], SN: sptr("Example"), Mail: sptr(uids[i] + "@example.org"), Parent: sptr(ids["people"]),
			Fields: map[string][]string{fieldName: {fmt.Sprintf("R-%03d", i)}},
		}, "test")
		if err != nil {
			t.Fatalf("user %s: %v", uids[i], err)
		}
		ids[uids[i]] = u.ID
	}
	members := map[string][]string{}
	group := func(cn string, m []string) {
		t.Helper()
		g, err := d.CreateGroup(directory.GroupInput{CN: sptr(cn), Parent: sptr(ids["groups"]), Members: &m}, "test")
		if err != nil {
			t.Fatalf("group %s: %v", cn, err)
		}
		ids[cn], members[cn] = g.ID, m
	}
	byUID := func(from, to int) []string {
		out := []string{}
		for i := from; i < to; i++ {
			out = append(out, ids[uids[i]])
		}
		return out
	}
	group("staff", byUID(0, 10))
	var nested []string
	for k := 1; k <= 11; k++ {
		cn := fmt.Sprintf("g%02d", k)
		group(cn, byUID(10*(k-1)+10, 10*(k-1)+20))
		nested = append(nested, ids[cn])
	}
	group("all", nested)
	group("g00", byUID(0, 10))
	for _, uid := range uids[:10] {
		r.setOwnPassword(t, uid, s29pw(uid))
	}

	// The load: new users added to g00, passwords of u100..u119, an
	// application searching; the backup is taken in the middle of it.
	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var created, pwSet atomic.Int64
	errs := make(chan error, 8)
	app := r.ldaps(t)
	if err := app.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	wg.Go(func() {
		for i := 0; ctx.Err() == nil && i < 600; i++ {
			uid := fmt.Sprintf("load%04d", i)
			u, err := d.CreateUser(directory.UserInput{
				UID: &uid, SN: sptr("Load"), Parent: sptr(ids["people"]),
				Fields: map[string][]string{fieldName: {"L-" + uid}},
			}, "test")
			if err == nil {
				_, err = d.UpdateGroup(ids["g00"], directory.GroupInput{AddMembers: []string{u.ID}}, "test")
			}
			if err != nil {
				errs <- fmt.Errorf("writer: %w", err)
				return
			}
			created.Store(int64(i + 1))
		}
	})
	wg.Go(func() {
		for _, uid := range uids[100:] {
			if ctx.Err() != nil {
				return
			}
			if err := r.trySetOwnPassword(uid, s29pw(uid)); err != nil {
				errs <- fmt.Errorf("passwords: %w", err)
				return
			}
			pwSet.Add(1)
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			req := ldap.NewSearchRequest(ownVirtualUsers, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
				"(uid=u0*)", []string{"uid"}, nil)
			if _, err := app.Search(req); err != nil {
				errs <- fmt.Errorf("search: %w", err)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	waitFor(t, func() bool { return created.Load() >= 20 && pwSet.Load() >= 2 })
	doneBefore, pwBefore := created.Load(), pwSet.Load()
	var backup bytes.Buffer
	err = r.controller().StoreBackup(context.Background(), &backup)
	doneAfter := created.Load()
	time.Sleep(100 * time.Millisecond) // the load goes on after the backup
	stop()
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if err != nil {
		t.Fatalf("backup under load: %v", err)
	}
	if doneAfter == doneBefore && created.Load() == doneAfter {
		t.Fatal("the directory did not change while the backup was taken")
	}

	// The old instance is gone; a new one gets the extracted files, the
	// same key halves, a new port, CA and control socket.
	stopStandalone(r)
	restored := restoreBackup(t, &backup)
	text, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(text)
	port := freePort(t)
	caDir := filepath.Join(t.TempDir(), "ca")
	conf = rewriteOnce(t, conf, `(?m)^ipc_socket = ".*"$`, fmt.Sprintf("ipc_socket = %q", ipcPath(t)))
	conf = rewriteOnce(t, conf, `(?m)^ca_dir = ".*"$`, fmt.Sprintf("ca_dir = %q", caDir))
	conf = rewriteOnce(t, conf, `(?m)^listen = \["127\.0\.0\.1:\d+"\]$`, fmt.Sprintf(`listen = ["127.0.0.1:%d"]`, port))
	conf = rewriteOnce(t, conf, `(?m)^\[store\]\ndir = ".*"$`, fmt.Sprintf("[store]\ndir = %q", restored))
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := runOwn(t, path, fmt.Sprintf("127.0.0.1:%d", port), caDir)
	d2 := r2.d.state.vault.dir
	// The start builds the copy of the profile from directory.db; binds
	// get «unavailable» until then.
	ctl2 := r2.controller()
	waitFor(t, func() bool { return copySynced(ctl2, "app") })

	if f, err := d2.Field(fieldName); err != nil || f.Labels.UK != "Кімната" {
		t.Errorf("field %s after the restore: %+v, %v", fieldName, f, err)
	}
	for i, uid := range uids {
		u, err := d2.User(ids[uid])
		if err != nil || u.UID != uid || u.Mail != uid+"@example.org" || !slices.Equal(u.Fields[fieldName], []string{fmt.Sprintf("R-%03d", i)}) {
			t.Errorf("user %s after the restore: %+v, %v", uid, u, err)
		}
	}
	for cn, want := range members {
		g, err := d2.Group(ids[cn])
		if err != nil {
			t.Errorf("group %s after the restore: %v", cn, err)
			continue
		}
		got := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			got = append(got, m.ID)
		}
		if cn == "g00" {
			if !containsAll(got, want) {
				t.Errorf("g00 lost members of before the load: %d", len(got))
			}
			want = got
		}
		if slices.Sort(got); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
			t.Errorf("members of %s after the restore: %v, want %v", cn, got, want)
		}
	}
	// The users made under load: at least those done before the backup
	// started, each whole (its field came with it), and every member of
	// g00 a user that exists: the copy is of one moment.
	load, total, err := d2.Users(directory.Query{Text: "load", Limit: directory.MaxLimit})
	if err != nil || int64(total) < doneBefore || total != len(load) {
		t.Fatalf("users made under load: %d (%d before the backup), %v", total, doneBefore, err)
	}
	for _, u := range load {
		if !slices.Equal(u.Fields[fieldName], []string{"L-" + u.UID}) {
			t.Errorf("%s restored without its field: %v", u.UID, u.Fields)
		}
	}
	t.Logf("under load: %d users made before the backup started, %d when it ended, %d at the stop; %d passwords set before it; %d restored",
		doneBefore, doneAfter, created.Load(), pwBefore, total)
	g00, _ := d2.Group(ids["g00"])
	for _, m := range g00.Members {
		if _, err := d2.User(m.ID); err != nil {
			t.Errorf("g00 names %s, which is not in the restored directory", m.ID)
		}
	}
	if len(g00.Members) < 10+int(doneBefore) {
		t.Errorf("g00 has %d members, want at least %d", len(g00.Members), 10+doneBefore)
	}

	// Own passwords: those set before the load and those set under load
	// before the backup started; a wrong one is still refused. The binds
	// are paced below the bind limit of one address.
	sign := append(slices.Clone(uids[:10]), uids[100:100+pwBefore]...)
	for _, uid := range sign {
		if err := r2.userBind(t, uid, s29pw(uid)); err != nil {
			t.Errorf("bind %s after the restore: %v", uid, err)
		}
		time.Sleep(120 * time.Millisecond)
	}
	if err := r2.userBind(t, uids[0], s29pw(uids[1])); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("a wrong password after the restore: %v", err)
	}
	// The application sees the restored directory through its profile.
	c := r2.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	res := search(t, c, ownVirtualUsers, "(uid=u005)", "memberOf", "mail")
	if len(res.Entries) != 1 || !slices.Equal(res.Entries[0].GetAttributeValues("memberOf"), []string{"cn=everyone,ou=groups,ou=app,dc=aldap"}) {
		t.Errorf("u005 over the profile after the restore: %+v", res.Entries)
	}
	res = search(t, c, ownVirtualUsers, "(objectClass=inetOrgPerson)", "uid")
	if len(res.Entries) != users+total {
		t.Errorf("the profile shows %d users, want %d", len(res.Entries), users+total)
	}
}

// containsAll reports whether every element of want is in got.
func containsAll(got, want []string) bool {
	for _, w := range want {
		if !slices.Contains(got, w) {
			return false
		}
	}
	return true
}
