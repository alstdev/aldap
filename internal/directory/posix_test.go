package directory

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"aldap/internal/events/schematest"
	"aldap/internal/store"
)

func i64(n int64) *int64 { return &n }

// posixOn turns [directory.posix] on with the defaults of the
// configuration.
func (f *fixture) posixOn(more ...func(*Posix)) {
	f.posix = Posix{Enabled: true, PrimaryGroup: "users", Home: "/home/{uid}", Shell: "/bin/bash"}
	for _, m := range more {
		m(&f.posix)
	}
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, Posix: f.posix})
}

func (f *fixture) groupID(t *testing.T, cn string) Group {
	t.Helper()
	gs, _, err := f.d.Groups(Query{Name: cn})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.CN == cn {
			return g
		}
	}
	t.Fatalf("no group %s", cn)
	return Group{}
}

// TestNumbers_Sequence covers scenario 107: numbers are given in order
// from uid_min and gid_min, a number can be set by hand, a number in use
// or retired is refused, and a retired number is never given again, also
// after a restart.
func TestNumbers_Sequence(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groups := f.ouID(t, "ou=groups,dc=example,dc=org")
	if g := f.groupID(t, "users"); g.GIDNumber != 10000 {
		t.Fatalf("gidNumber of the default group = %d, want 10000", g.GIDNumber)
	}
	ann := f.user(t, "ann", people)
	bob := f.user(t, "bob", people)
	if ann.UIDNumber != 10000 || bob.UIDNumber != 10001 {
		t.Fatalf("uidNumbers = %d, %d, want 10000, 10001", ann.UIDNumber, bob.UIDNumber)
	}
	if g := f.group(t, "team", groups); g.GIDNumber != 10001 {
		t.Fatalf("gidNumber of a new group = %d, want 10001", g.GIDNumber)
	}
	// A number set by hand; the next automatic one skips it.
	cid := f.user(t, "cid", people, func(in *UserInput) { in.UIDNumber = i64(10002) })
	if cid.UIDNumber != 10002 {
		t.Fatalf("uidNumber by hand = %d", cid.UIDNumber)
	}
	if dee := f.user(t, "dee", people); dee.UIDNumber != 10003 {
		t.Fatalf("next uidNumber = %d, want 10003", dee.UIDNumber)
	}
	for _, c := range []struct {
		name  string
		n     int64
		class error
	}{
		{"in_use", 10001, ErrExists},
		{"system", 999, ErrInvalid},
		{"nobody", 65534, ErrInvalid},
		{"minus_one", 65535, ErrInvalid},
		{"too_big", 1 << 31, ErrInvalid},
	} {
		_, err := f.d.CreateUser(UserInput{UID: sp("x-" + c.name), SN: sp("X"), Parent: sp(people), UIDNumber: i64(c.n)}, "alice")
		if !isField(err, "uidNumber", c.class) {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
	// A number replaced by hand is retired: never given again, by hand
	// or automatically, also after a restart.
	if _, err := f.d.UpdateUser(ann.ID, UserInput{UIDNumber: i64(20000)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if _, err := f.d.CreateUser(UserInput{UID: sp("eve"), SN: sp("E"), Parent: sp(people), UIDNumber: i64(10000)}, "alice"); !isField(err, "uidNumber", ErrExists) ||
		!strings.Contains(err.Error(), "never given twice") {
		t.Errorf("retired number by hand: %v", err)
	}
	if _, err := f.d.UpdateUser(bob.ID, UserInput{UIDNumber: i64(10000)}, "alice"); !isField(err, "uidNumber", ErrExists) {
		t.Errorf("retired number on a change: %v", err)
	}
	if eve := f.user(t, "eve", people); eve.UIDNumber != 10004 {
		t.Errorf("uidNumber after a restart = %d, want 10004", eve.UIDNumber)
	}
	// uid_min moves the next automatic number, not the ones given.
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, Posix: Posix{UIDMin: 50000, GIDMin: 60000}})
	if fay := f.user(t, "fay", people); fay.UIDNumber != 50000 {
		t.Errorf("uidNumber after uid_min = %d, want 50000", fay.UIDNumber)
	}
	if g := f.group(t, "staff", groups); g.GIDNumber != 60000 {
		t.Errorf("gidNumber after gid_min = %d, want 60000", g.GIDNumber)
	}
	if u, _ := f.d.User(bob.ID); u.UIDNumber != 10001 {
		t.Errorf("a given number changed: %d", u.UIDNumber)
	}
	// Groups: by hand, in use, retired.
	team := f.groupID(t, "team")
	if _, err := f.d.UpdateGroup(team.ID, GroupInput{GIDNumber: i64(10000)}, "alice"); !isField(err, "gidNumber", ErrExists) {
		t.Errorf("gidNumber in use: %v", err)
	}
	g, err := f.d.UpdateGroup(team.ID, GroupInput{GIDNumber: i64(30000)}, "alice")
	if err != nil || g.GIDNumber != 30000 {
		t.Fatalf("gidNumber by hand: %v %d", err, g.GIDNumber)
	}
	if _, err := f.d.CreateGroup(GroupInput{CN: sp("ops"), Parent: sp(groups), GIDNumber: i64(10001)}, "alice"); !isField(err, "gidNumber", ErrExists) {
		t.Errorf("retired gidNumber: %v", err)
	}
	h, err := f.d.Group(team.ID)
	if err != nil || len(h.History) == 0 || !slices.Equal(h.History[0].Fields, []string{"gidNumber"}) {
		t.Errorf("history of a new number: %+v %v", h.History, err)
	}
	schematest.CheckEvents(t, f.ev.take()...)
}

// TestNumbers_Concurrent gives numbers from several goroutines: each is
// given once.
func TestNumbers_Concurrent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	var wg sync.WaitGroup
	nums := make(chan int64, 20)
	for i := range 20 {
		wg.Go(func() {
			u, err := f.d.CreateUser(UserInput{UID: sp("u" + string(rune('a'+i))), SN: sp("U"), Parent: sp(people)}, "alice")
			if err != nil {
				t.Error(err)
				return
			}
			nums <- u.UIDNumber
		})
	}
	wg.Wait()
	close(nums)
	seen := map[int64]bool{}
	for n := range nums {
		if seen[n] || n < 10000 || n > 10019 {
			t.Errorf("number %d given twice or out of order", n)
		}
		seen[n] = true
	}
}

// TestNumbers_Upgrade gives numbers to the entries of a directory written
// before numbers existed, with a history record and an event.
func TestNumbers_Upgrade(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ann := f.user(t, "ann", people)
	users := f.groupID(t, "users")
	// Take the numbers out, as a file of version 0.21 has them.
	err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		for _, id := range []string{ann.ID, users.ID} {
			b, err := tx.Get(store.BucketDirEntries, id)
			if err != nil {
				return err
			}
			var e entry
			if err := json.Unmarshal(b, &e); err != nil {
				return err
			}
			if e.User != nil {
				e.User.UIDNumber = 0
			}
			if e.Group != nil {
				e.Group.GIDNumber = 0
			}
			if b, err = json.Marshal(&e); err != nil {
				return err
			}
			if err := tx.Put(store.BucketDirEntries, id, b); err != nil {
				return err
			}
		}
		b, err := tx.Get(store.BucketDirMeta, metaState)
		if err != nil {
			return err
		}
		var st state
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
		st.numbers = numbers{}
		b, _ = json.Marshal(st)
		return tx.Put(store.BucketDirMeta, metaState, b)
	})
	if err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	f.reopen(t)
	u, _ := f.d.User(ann.ID)
	g, _ := f.d.Group(users.ID)
	if u.UIDNumber != 10000 || g.GIDNumber != 10000 {
		t.Fatalf("numbers after the upgrade = %d, %d", u.UIDNumber, g.GIDNumber)
	}
	if len(u.History) == 0 || u.History[0].By != By || !slices.Equal(u.History[0].Fields, []string{"uidNumber"}) {
		t.Errorf("history of the upgrade: %+v", u.History)
	}
	evs := f.ev.take()
	if len(evs) != 2 {
		t.Errorf("events of the upgrade = %d, want 2", len(evs))
	}
	schematest.CheckEvents(t, evs...)
	f.reopen(t)
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("a second start changed numbers: %d events", len(evs))
	}
}

// TestLoad_DuplicateNumbers refuses a file where two users share a
// number: only a damaged or edited file has that.
func TestLoad_DuplicateNumbers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ann := f.user(t, "ann", people)
	bob := f.user(t, "bob", people)
	err := f.st.DirectoryUpdate(func(tx *store.DirTx) error {
		b, err := tx.Get(store.BucketDirEntries, bob.ID)
		if err != nil {
			return err
		}
		var e entry
		if err := json.Unmarshal(b, &e); err != nil {
			return err
		}
		e.User.UIDNumber = ann.UIDNumber
		b, _ = json.Marshal(&e)
		return tx.Put(store.BucketDirEntries, bob.ID, b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := New(f.st, Options{}).Load(); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("Load = %v, want ErrCorrupted", err)
	}
}

func authorized(t *testing.T, pk any, comment string) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// wire is an authorized_keys line of a key of type name in its SSH wire
// form v.
func wire(name string, v any) string {
	return name + " " + base64.StdEncoding.EncodeToString(ssh.Marshal(v))
}

// TestSSHKeys covers scenario 108: accepted types are taken and written
// in one form; short RSA, DSA, certificates, options, several keys in one
// value, broken lines and duplicates are refused.
func TestSSHKeys(t *testing.T) {
	t.Parallel()
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaShort, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaLong, _ := rsa.GenerateKey(rand.Reader, 3072)
	ed := authorized(t, edPub, "ann@example.org")
	sk := wire(ssh.KeyAlgoSKED25519, struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKED25519, []byte(edPub), "ssh:"})
	dsa := wire("ssh-dss", struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)})
	signer, _ := ssh.NewSignerFromKey(edPriv)
	pk, _ := ssh.NewPublicKey(edPub)
	cert := &ssh.Certificate{Key: pk, CertType: ssh.UserCert, ValidPrincipals: []string{"ann"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	certLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	fields := strings.Fields(ed)

	good := []struct {
		name, in, want string
	}{
		{"ed25519", ed, ed},
		{"ed25519_spaces", "  " + fields[0] + "\t" + fields[1] + "   ann@example.org ", ed},
		{"no_comment", fields[0] + " " + fields[1], fields[0] + " " + fields[1]},
		{"ecdsa", authorized(t, &ec.PublicKey, ""), authorized(t, &ec.PublicKey, "")},
		{"rsa_3072", authorized(t, &rsaLong.PublicKey, "x"), authorized(t, &rsaLong.PublicKey, "x")},
		{"sk_ed25519", sk, sk},
	}
	for _, c := range good {
		got, err := normalizeSSHKeys([]string{c.in})
		if err != nil || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %v %q", c.name, err, got)
		}
	}
	bad := []struct {
		name string
		in   []string
		msg  string
	}{
		{"rsa_2048", []string{authorized(t, &rsaShort.PublicKey, "")}, "3072"},
		{"dsa", []string{dsa}, "DSA"},
		{"certificate", []string{certLine}, "certificate"},
		{"options", []string{`from="192.0.2.1" ` + ed}, "options"},
		{"two_keys_one_line", []string{ed + "\n" + ed}, "one line"},
		{"garbage", []string{"ssh-ed25519 AAAA-not-base64"}, "public key"},
		{"type_only", []string{"ssh-ed25519"}, "public key"},
		{"same_key_twice", []string{ed, fields[0] + " " + fields[1] + " other"}, "twice"},
		{"too_many", slices.Repeat([]string{ed}, maxSSHKeys+1), "at most"},
		{"comment_control", []string{ed + "\x01"}, "comment"},
	}
	for _, c := range bad {
		_, err := normalizeSSHKeys(c.in)
		if !isField(err, "sshPublicKey", ErrInvalid) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: err = %v, want a refusal with %q", c.name, err, c.msg)
		}
	}
}

// TestPosix_Snapshot checks the Linux classes of the snapshot (SPEC
// §25.6): posixAccount with the number of the primary group and the
// templates, ldapPublicKey with the keys, posixGroup with memberUid of the
// users with access; nothing of it while [directory.posix] is off.
func TestPosix_Snapshot(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groups := f.ouID(t, "ou=groups,dc=example,dc=org")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := authorized(t, pub, "ann")
	ann := f.user(t, "ann", people, func(in *UserInput) { in.SSHPublicKey = &[]string{key} })
	bob := f.user(t, "bob", people, func(in *UserInput) {
		in.GivenName, in.SN = sp("Богдан"), sp("Коваль")
		in.HomeDirectory, in.LoginShell = sp("/srv/bob"), sp("/bin/zsh")
	})
	cid := f.user(t, "cid", people, func(in *UserInput) { off := true; in.Disabled = &off })
	inner := f.group(t, "inner", groups, bob.ID, cid.ID)
	f.group(t, "outer", groups, ann.ID, inner.ID)
	users := f.groupID(t, "users")

	es := byDN(f.d.Snapshot(f.now))
	a := es["uid=ann,ou=people,dc=example,dc=org"].Attrs
	if slices.Contains(a["objectClass"], "posixAccount") || a["uidNumber"] != nil || a["sshPublicKey"] != nil {
		t.Errorf("posix attributes while [directory.posix] is off: %v", a)
	}
	if g := es["cn=outer,ou=groups,dc=example,dc=org"].Attrs; slices.Contains(g["objectClass"], "posixGroup") {
		t.Errorf("posixGroup while off: %v", g)
	}

	f.posixOn()
	es = byDN(f.d.Snapshot(f.now))
	a = es["uid=ann,ou=people,dc=example,dc=org"].Attrs
	want := map[string][]string{
		"objectClass":   {"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount", "ldapPublicKey"},
		"uidNumber":     {itoa(ann.UIDNumber)},
		"gidNumber":     {itoa(users.GIDNumber)},
		"homeDirectory": {strings.ReplaceAll(f.posix.Home, "{uid}", "ann")},
		"loginShell":    {"/bin/bash"},
		"gecos":         {"Ivan Melnyk"},
		"sshPublicKey":  {key},
	}
	for k, v := range want {
		if !slices.Equal(a[k], v) {
			t.Errorf("ann %s = %v, want %v", k, a[k], v)
		}
	}
	b := es["uid=bob,ou=people,dc=example,dc=org"].Attrs
	if !slices.Equal(b["homeDirectory"], []string{"/srv/bob"}) || !slices.Equal(b["loginShell"], []string{"/bin/zsh"}) {
		t.Errorf("bob overrides: %v %v", b["homeDirectory"], b["loginShell"])
	}
	if b["gecos"] != nil || slices.Contains(b["objectClass"], "ldapPublicKey") {
		t.Errorf("bob: gecos of a name outside ASCII or a class without keys: %v", b)
	}
	outer := es["cn=outer,ou=groups,dc=example,dc=org"].Attrs
	if !slices.Contains(outer["objectClass"], "posixGroup") || outer["gidNumber"] == nil {
		t.Errorf("outer: %v", outer)
	}
	if !slices.Equal(outer["memberUid"], []string{"ann", "bob"}) {
		t.Errorf("memberUid nested = %v, want ann, bob (cid has no access)", outer["memberUid"])
	}
	f.posixOn()
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: false, Posix: f.posix})
	outer = byDN(f.d.Snapshot(f.now))["cn=outer,ou=groups,dc=example,dc=org"].Attrs
	if !slices.Equal(outer["memberUid"], []string{"ann"}) {
		t.Errorf("memberUid direct = %v, want ann", outer["memberUid"])
	}

	// Without the primary group a user has no posixAccount; its keys stay.
	f.posixOn(func(p *Posix) { p.PrimaryGroup = "nope" })
	a = byDN(f.d.Snapshot(f.now))["uid=ann,ou=people,dc=example,dc=org"].Attrs
	if slices.Contains(a["objectClass"], "posixAccount") || a["uidNumber"] != nil || !slices.Equal(a["sshPublicKey"], []string{key}) {
		t.Errorf("without the primary group: %v", a)
	}
}

// TestPosix_UserFields checks homeDirectory, loginShell and the keys of a
// user: checked, written to the history by name, cleared by an empty
// value; the primary group cannot be renamed.
func TestPosix_UserFields(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.posixOn()
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	ann := f.user(t, "ann", people)
	for _, c := range []struct {
		name  string
		in    UserInput
		field string
	}{
		{"home_relative", UserInput{HomeDirectory: sp("home/ann")}, "homeDirectory"},
		{"home_dotdot", UserInput{HomeDirectory: sp("/srv/../etc")}, "homeDirectory"},
		{"home_colon", UserInput{HomeDirectory: sp("/srv/a:b")}, "homeDirectory"},
		{"shell_space", UserInput{LoginShell: sp("/bin/ba sh")}, "loginShell"},
		{"key", UserInput{SSHPublicKey: ls("ssh-rsa AAAA")}, "sshPublicKey"},
	} {
		if _, err := f.d.UpdateUser(ann.ID, c.in, "alice"); !isField(err, c.field, ErrInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := authorized(t, pub, "")
	u, err := f.d.UpdateUser(ann.ID, UserInput{HomeDirectory: sp("/data/ann"), SSHPublicKey: ls(key)}, "alice")
	if err != nil || u.HomeDirectory != "/data/ann" || !slices.Equal(u.SSHPublicKey, []string{key}) {
		t.Fatalf("UpdateUser: %v %+v", err, u)
	}
	if h, _ := f.d.User(ann.ID); len(h.History) == 0 || !slices.Equal(h.History[0].Fields, []string{"homeDirectory", "sshPublicKey"}) {
		t.Errorf("history = %+v", h.History)
	}
	u, err = f.d.UpdateUser(ann.ID, UserInput{HomeDirectory: sp(""), SSHPublicKey: ls()}, "alice")
	if err != nil || u.HomeDirectory != "" || u.SSHPublicKey != nil {
		t.Errorf("clearing: %v %+v", err, u)
	}
	if !f.d.HasGroup("USERS") || f.d.HasGroup("nope") || !f.d.Posix().Enabled || f.d.Posix().UIDMin != 10000 {
		t.Errorf("HasGroup or Posix: %+v", f.d.Posix())
	}
	users := f.groupID(t, "users")
	if _, err := f.d.UpdateGroup(users.ID, GroupInput{CN: sp("staff")}, "alice"); !isField(err, "cn", ErrInvalid) {
		t.Errorf("renaming the primary group: %v", err)
	}
	if _, err := f.d.UpdateGroup(users.ID, GroupInput{Description: sp("Everyone")}, "alice"); err != nil {
		t.Errorf("changing the primary group: %v", err)
	}
	for _, e := range f.ev.take() {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "/data/ann") || strings.Contains(string(b), strings.Fields(key)[1]) {
			t.Errorf("an event carries a value: %s", b)
		}
	}
}

// TestNumbers_LowIsForAdmins: a number below uid_min or gid_min may belong
// to a local account of a server, so a caller below the role admin does not
// set one; leaving a number as it is and a higher one stay allowed.
func TestNumbers_LowIsForAdmins(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	groups := f.ouID(t, "ou=groups,dc=example,dc=org")
	g := f.d.Guarded(Caller{})
	low := func(name string, err error, field string) {
		t.Helper()
		if !isField(err, field, ErrLowNumber) || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrLowNumber of %s", name, err, field)
		}
	}
	ann := f.user(t, "ann", people)
	team := f.group(t, "team", groups)
	for _, n := range []int64{1000, 9999} {
		_, err := g.CreateUser(UserInput{UID: sp("bob"), SN: sp("B"), Parent: sp(people), UIDNumber: i64(n)}, "op")
		low("create user", err, "uidNumber")
		_, err = g.UpdateUser(ann.ID, UserInput{UIDNumber: i64(n)}, "op")
		low("update user", err, "uidNumber")
		_, err = g.CreateGroup(GroupInput{CN: sp("ops"), Parent: sp(groups), GIDNumber: i64(n)}, "op")
		low("create group", err, "gidNumber")
		_, err = g.UpdateGroup(team.ID, GroupInput{GIDNumber: i64(n)}, "op")
		low("update group", err, "gidNumber")
		low("batch", g.Batch("op", func(tx *Tx) error {
			_, _, err := tx.UpdateUser(ann.ID, UserInput{UIDNumber: i64(n)}, "")
			return err
		}), "uidNumber")
	}
	if u, err := g.UpdateUser(ann.ID, UserInput{UIDNumber: i64(20000)}, "op"); err != nil || u.UIDNumber != 20000 {
		t.Errorf("a number above uid_min: %d %v", u.UIDNumber, err)
	}
	if u, err := f.d.UpdateUser(ann.ID, UserInput{UIDNumber: i64(1500)}, "admin"); err != nil || u.UIDNumber != 1500 {
		t.Errorf("an administrator: %d %v", u.UIDNumber, err)
	}
	// The form of a user sends the number it shows.
	if u, err := g.UpdateUser(ann.ID, UserInput{UIDNumber: i64(1500), Title: sp("Lead")}, "op"); err != nil || u.Title != "Lead" {
		t.Errorf("a change that keeps the number: %+v %v", u.Title, err)
	}
}
