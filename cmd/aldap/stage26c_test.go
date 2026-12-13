package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"aldap/internal/config"
	"aldap/internal/directory"
)

// testSSHKey makes an ed25519 key in the authorized_keys form.
func testSSHKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + comment
}

// tomlList writes names as a TOML array body.
func tomlList(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = `"` + n + `"`
	}
	return strings.Join(q, ", ")
}

const (
	ownRoom    = "Orchard wing 17"
	ownBadge   = "B-4471-plum"
	ownBadgeDN = "badge"
)

// TestStage26c_PosixAndFields covers TESTING 105–108 through the daemon: an
// application sees the Linux attributes, the keys and a custom field in
// attrs.allow, and never a custom field outside it, not even through a
// filter; the numbers survive a restart and are never given twice; a reload
// that names a missing primary group is refused.
func TestStage26c_PosixAndFields(t *testing.T) {
	allow := []string{"uid", "cn", "mail", "memberOf", "objectClass", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos", "sshPublicKey", "room"}
	r := startOwnAppAllow(t, allow)
	d := r.d.state.vault.dir
	unique := true
	for _, f := range []directory.FieldInput{
		{Name: sptr("room"), Kind: sptr(directory.KindUser), Type: sptr(directory.TypeString), Labels: &directory.Labels{EN: "Room", UK: "Кімната"}},
		{Name: sptr(ownBadgeDN), Kind: sptr(directory.KindUser), Type: sptr(directory.TypeString), Labels: &directory.Labels{EN: "Badge", UK: "Перепустка"}, Unique: &unique},
	} {
		if _, err := d.CreateField(f, "test"); err != nil {
			t.Fatalf("field %s: %v", *f.Name, err)
		}
	}
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	annSSHKey := testSSHKey(t, "ann@example.org")
	keys := []string{annSSHKey}
	fields := map[string][]string{"room": {ownRoom}, ownBadgeDN: {ownBadge}}
	ann, err := d.UpdateUser(ids["ann"], directory.UserInput{SSHPublicKey: &keys, Fields: fields}, "test")
	if err != nil {
		t.Fatal(err)
	}
	groups, _, err := d.Groups(directory.Query{Name: "users"})
	if err != nil || len(groups) != 1 {
		t.Fatalf("group users: %v %v", groups, err)
	}
	users := groups[0]
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	res := search(t, c, ownVirtualUsers, "(uid=ann)", append([]string{ownBadgeDN}, allow...)...)
	if len(res.Entries) != 1 {
		t.Fatalf("ann: %d entries", len(res.Entries))
	}
	e := res.Entries[0]
	for attr, want := range map[string]string{
		"uidNumber":     strconv.FormatInt(ann.UIDNumber, 10),
		"gidNumber":     strconv.FormatInt(users.GIDNumber, 10),
		"homeDirectory": strings.ReplaceAll(config.DefaultPosix().Home, "{uid}", "ann"),
		"loginShell":    "/bin/bash",
		"gecos":         ann.CN,
		"sshPublicKey":  annSSHKey,
		"room":          ownRoom,
	} {
		if got := e.GetAttributeValue(attr); got != want {
			t.Errorf("%s = %q, want %q", attr, got, want)
		}
	}
	for _, class := range []string{"posixAccount", "ldapPublicKey"} {
		if !slices.ContainsFunc(e.GetAttributeValues("objectClass"), func(v string) bool { return strings.EqualFold(v, class) }) {
			t.Errorf("objectClass of ann = %v, want %s", e.GetAttributeValues("objectClass"), class)
		}
	}
	// TESTING 106: a field outside attrs.allow is neither returned nor
	// matched by a filter.
	if got := e.GetAttributeValues(ownBadgeDN); len(got) != 0 {
		t.Errorf("badge returned: %v", got)
	}
	if n := len(search(t, c, ownVirtualUsers, "(badge="+ownBadge+")", "uid").Entries); n != 0 {
		t.Errorf("filter on badge matched %d entries", n)
	}
	if n := len(search(t, c, ownVirtualUsers, "(room="+ownRoom+")", "uid").Entries); n != 1 {
		t.Errorf("filter on room matched %d entries, want 1", n)
	}
	// Without keys no ldapPublicKey.
	bob := search(t, c, ownVirtualUsers, "(uid=bob)", "objectClass", "sshPublicKey")
	if len(bob.Entries) != 1 || slices.Contains(bob.Entries[0].GetAttributeValues("objectClass"), "ldapPublicKey") {
		t.Errorf("bob = %+v", bob.Entries)
	}

	// TESTING 107: the numbers survive a restart; the number of a renumbered
	// user is never given again.
	before := map[string]int64{}
	for _, uid := range []string{"ann", "bob", "cid"} {
		u, err := d.User(ids[uid])
		if err != nil {
			t.Fatal(err)
		}
		before[uid] = u.UIDNumber
	}
	manual := int64(20000)
	if _, err := d.UpdateUser(ids["cid"], directory.UserInput{UIDNumber: &manual}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateUser(ids["bob"], directory.UserInput{UIDNumber: &manual}, "test"); !errors.Is(err, directory.ErrExists) {
		t.Errorf("number in use: %v", err)
	}
	retired := before["cid"]
	if _, err := d.UpdateUser(ids["bob"], directory.UserInput{UIDNumber: &retired}, "test"); !errors.Is(err, directory.ErrExists) {
		t.Errorf("retired number: %v", err)
	}
	addr, caDir := r.ldapsAddr, r.caDir
	stopStandalone(r)
	r = runOwn(t, r.path, addr, caDir)
	d = r.d.state.vault.dir
	for uid, want := range map[string]int64{"ann": before["ann"], "bob": before["bob"], "cid": manual} {
		u, err := d.User(ids[uid])
		if err != nil || u.UIDNumber != want {
			t.Errorf("%s after restart: %d, %v; want %d", uid, u.UIDNumber, err, want)
		}
	}
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	people := ""
	for _, o := range ous {
		if o.Name == "people" {
			people = o.ID
		}
	}
	fay, err := d.CreateUser(directory.UserInput{UID: sptr("fay"), SN: sptr("Example"), Parent: &people}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for uid, n := range before {
		if fay.UIDNumber == n {
			t.Errorf("fay got the number %d of %s", n, uid)
		}
	}
	if top := slices.Max([]int64{before["ann"], before["bob"], before["cid"]}); fay.UIDNumber <= top {
		t.Errorf("fay = %d, not after the numbers given before the restart %v", fay.UIDNumber, before)
	}

	// A reload naming a missing primary group is refused; the running
	// configuration stays.
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, []byte(string(b)+"\n[directory.posix]\nprimary_group = \"nobody-here\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := r.d.opts
	o.State = r.d.state
	if _, err := reload(context.Background(), r.d, r.path, true, o, nil); err == nil || !strings.Contains(err.Error(), "directory.posix.primary_group") {
		t.Fatalf("reload with a missing primary group: %v", err)
	}
	if got := d.Posix().PrimaryGroup; got != "users" {
		t.Errorf("primary group after the refused reload = %q", got)
	}

	// Events: valid, and no value of a field, key or number in the output.
	// The stdout sink writes from a queue: flush it before reading.
	r.d.state.bus.Flush()
	out := r.logs.String()
	for _, secret := range []string{ownRoom, ownBadge, strings.Fields(annSSHKey)[1]} {
		if strings.Contains(out, secret) {
			t.Errorf("output has %q", secret)
		}
	}
	checkAllEvents(t, out)
}
