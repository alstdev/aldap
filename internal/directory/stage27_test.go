package directory

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// edKey returns a new Ed25519 key line with the comment and its SHA256
// fingerprint.
func edKey(t *testing.T, comment string) (line, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " " + comment, ssh.FingerprintSHA256(pk)
}

// TestSSHKeys_Added: every key carries its type, comment, fingerprint and
// the time it was added; a kept key keeps its time, a removed one loses it.
func TestSSHKeys_Added(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	k1, fp1 := edKey(t, "olena@laptop")
	k2, fp2 := edKey(t, "olena@desk")
	t0 := f.now
	u := f.user(t, "o.koval", people, func(in *UserInput) { in.SSHPublicKey = ls(k1) })
	if len(u.SSHKeys) != 1 || u.SSHKeys[0].Type != ssh.KeyAlgoED25519 || u.SSHKeys[0].Comment != "olena@laptop" ||
		u.SSHKeys[0].Fingerprint != fp1 || u.SSHKeys[0].Added == nil || !u.SSHKeys[0].Added.Equal(t0) {
		t.Fatalf("keys of a new user = %+v", u.SSHKeys)
	}
	f.now = t0.Add(48 * time.Hour)
	u, err := f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(k1, k2)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(u.SSHKeys) != 2 || !u.SSHKeys[0].Added.Equal(t0) || u.SSHKeys[1].Fingerprint != fp2 || !u.SSHKeys[1].Added.Equal(f.now) {
		t.Fatalf("keys after adding one = %+v", u.SSHKeys)
	}
	// A change of another field keeps the dates.
	f.now = f.now.Add(time.Hour)
	if u, err = f.d.UpdateUser(u.ID, UserInput{Title: sp("Accountant")}, "alice"); err != nil || !u.SSHKeys[1].Added.Equal(t0.Add(48*time.Hour)) {
		t.Fatalf("keys after another change = %+v, %v", u.SSHKeys, err)
	}
	// Removing the first key drops its date; adding it back is a new key.
	if _, err = f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(k2)}, "alice"); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	u, err = f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(k2, k1)}, "alice")
	if err != nil || len(u.SSHKeys) != 2 || !u.SSHKeys[1].Added.Equal(f.now) {
		t.Fatalf("a key added again = %+v, %v", u.SSHKeys, err)
	}
	// The dates survive a restart; no keys, no dates.
	f.reopen(t)
	if u, err = f.d.User(u.ID); err != nil || len(u.SSHKeys) != 2 || u.SSHKeys[0].Added == nil {
		t.Fatalf("after a restart = %+v, %v", u.SSHKeys, err)
	}
	if u, err = f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls()}, "alice"); err != nil || u.SSHKeys != nil || u.SSHPublicKey != nil {
		t.Fatalf("without keys = %+v, %v", u, err)
	}
}

// TestSSHKeys_Undated: a key stored before dates were kept shows none,
// and a later change of the user gives it none; a key added then does get
// its date.
func TestSSHKeys_Undated(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	k1, _ := edKey(t, "olena@laptop")
	k2, fp2 := edKey(t, "olena@desk")
	u := f.user(t, "o.koval", people, func(in *UserInput) { in.SSHPublicKey = ls(k1) })
	f.d.mu.Lock()
	f.d.entries[u.ID].User.SSHKeyAdded = nil
	f.d.mu.Unlock()
	f.now = f.now.Add(24 * time.Hour)
	u, err := f.d.UpdateUser(u.ID, UserInput{Title: sp("Accountant")}, "alice")
	if err != nil || len(u.SSHKeys) != 1 || u.SSHKeys[0].Added != nil {
		t.Fatalf("an undated key after another change = %+v, %v", u.SSHKeys, err)
	}
	u, err = f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(k1, k2)}, "alice")
	if err != nil || len(u.SSHKeys) != 2 || u.SSHKeys[0].Added != nil ||
		u.SSHKeys[1].Fingerprint != fp2 || u.SSHKeys[1].Added == nil || !u.SSHKeys[1].Added.Equal(f.now) {
		t.Fatalf("an undated key next to a new one = %+v, %v", u.SSHKeys, err)
	}
}

// TestBulk_Always: the list of the panel needs its confirmation whatever
// its length; nothing changes before it, and a list with nothing to change
// needs none.
func TestBulk_Always(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	id := f.user(t, "u1", people).ID
	f.ev.take()
	_, err := f.d.Bulk(BulkInput{Action: BulkDelete, IDs: []string{id}, Always: true}, "alice")
	var ce *BulkConfirmError
	if !errors.As(err, &ce) || ce.Count != 1 || len(ce.Items) != 1 || ce.Items[0].ID != id || ce.Token == "" {
		t.Fatalf("one account, always = %v", err)
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("the refused call changed something")
	}
	// A confirmation that is not the one given is refused.
	if _, err := f.d.Bulk(BulkInput{Action: BulkDisable, IDs: []string{id}, Confirm: "x", Always: true}, "alice"); !errors.Is(err, ErrConfirm) {
		t.Fatalf("a wrong confirmation: %v", err)
	}
	res, err := f.d.Bulk(BulkInput{Action: BulkDelete, IDs: []string{id}, Confirm: ce.Token, Always: true}, "alice")
	if err != nil || len(res.Changed) != 1 {
		t.Fatalf("confirmed = %+v, %v", res, err)
	}
	res, err = f.d.Bulk(BulkInput{Action: BulkDelete, IDs: []string{id}, Always: true}, "alice")
	if err != nil || len(res.Changed) != 0 || len(res.Unchanged) != 1 {
		t.Fatalf("nothing to change = %+v, %v", res, err)
	}
}

// TestOU_InUse: a unit that is the search base of a profile, or holds
// one, is not renamed, moved or deleted; the refusal names the profiles.
// A unit above every base, and a base that does not parse, do not stop
// the change.
func TestOU_InUse(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	svc, err := f.d.CreateOU(OUInput{Name: sp("service"), Parent: sp("")}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	service := svc.ID
	inner, err := f.d.CreateOU(OUInput{Name: sp("contractors"), Parent: sp(people)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	empty, err := f.d.CreateOU(OUInput{Name: sp("Archive"), Parent: sp(service)}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, Bases: []ProfileBase{
		{Profile: "wiki", DN: "OU=Contractors, ou=People,DC=example,dc=org"},
		{Profile: "chat", DN: "ou=contractors,ou=people,dc=example,dc=org"},
		{Profile: "chat", DN: "ou=people,dc=example,dc=org"},
		{Profile: "mail", DN: "ou=archive,ou=service,dc=example,dc=org"},
		{Profile: "broken", DN: "not a dn"},
		{Profile: "all", DN: "dc=example,dc=org"},
	}})
	f.ev.take()
	refused := func(name string, err error, want ...string) {
		t.Helper()
		var iu *InUseError
		if !errors.As(err, &iu) || !errors.Is(err, ErrInUse) || strings.Join(iu.Profiles, ",") != strings.Join(want, ",") {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = f.d.UpdateOU(people, OUInput{Name: sp("staff")}, "alice")
	refused("rename of people", err, "chat", "wiki")
	_, err = f.d.UpdateOU(inner.ID, OUInput{Parent: sp(service)}, "alice")
	refused("move of contractors", err, "chat", "wiki")
	refused("delete of an empty unit that is a base", f.d.DeleteOU(empty.ID, nil, "alice"), "mail")
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("refused changes emitted %v", evs)
	}
	if _, err := f.d.OU(people); err != nil {
		t.Fatal(err)
	}
	// service holds the base of mail; once the base moves, the unit is free.
	if _, err := f.d.UpdateOU(service, OUInput{Name: sp("services")}, "alice"); !errors.Is(err, ErrInUse) {
		t.Errorf("service holds the base of mail: %v", err)
	}
	f.d.Configure(Settings{BaseDN: "dc=example,dc=org", UniqueMail: true, NestedMemberOf: true, Bases: []ProfileBase{{Profile: "all", DN: "dc=example,dc=org"}}})
	if _, err := f.d.UpdateOU(service, OUInput{Name: sp("services")}, "alice"); err != nil {
		t.Errorf("rename below the only base: %v", err)
	}
	if err := f.d.DeleteOU(empty.ID, nil, "alice"); err != nil {
		t.Errorf("delete below the only base: %v", err)
	}
}

// TestFields_SelfService: «the user changes it» is a property of fields
// of users only, stored and named in the change of the definition.
func TestFields_SelfService(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	room := f.field(t, "room", KindUser, TypeString, func(in *FieldInput) { in.SelfService = bp(true) })
	if !room.SelfService {
		t.Fatal("the property is not set")
	}
	_, err := f.d.CreateField(FieldInput{Name: sp("costCenter"), Kind: sp(KindGroup), Type: sp(TypeString),
		Labels: &Labels{EN: "Cost", UK: "Витрати"}, SelfService: bp(true)}, "alice")
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "self_service" || !errors.Is(err, ErrInvalid) {
		t.Fatalf("a field of groups the user changes: %v", err)
	}
	g := f.field(t, "costCenter", KindGroup, TypeString)
	if _, err := f.d.UpdateField(g.Name, FieldInput{SelfService: bp(true)}, "alice"); !errors.As(err, &fe) || fe.Field != "self_service" {
		t.Fatalf("a field of groups changed to the user: %v", err)
	}
	off, err := f.d.UpdateField("room", FieldInput{SelfService: bp(false)}, "alice")
	if err != nil || off.SelfService {
		t.Fatalf("turning it off: %+v %v", off, err)
	}
	if got := fieldProps(&room, &off); len(got) != 1 || got[0] != "self_service" {
		t.Errorf("the change names %v", got)
	}
	f.reopen(t)
	if fd, err := f.d.Field("room"); err != nil || fd.SelfService {
		t.Errorf("the stored property: %+v %v", fd, err)
	}
}

// TestUpdateUserAfter: the confirmation runs only for a change that passed
// every check, and its refusal stores nothing.
func TestUpdateUserAfter(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "o.koval", people)
	calls := 0
	confirm := func() error { calls++; return nil }
	refuse := errors.New("refused code")
	if _, err := f.d.UpdateUserAfter(u.ID, UserInput{SSHPublicKey: ls("ssh-dss AAAA")}, "o.koval", confirm); !errors.Is(err, ErrInvalid) || calls != 0 {
		t.Fatalf("a refused key: %v, %d confirmations", err, calls)
	}
	k, _ := edKey(t, "olena@laptop")
	if _, err := f.d.UpdateUserAfter(u.ID, UserInput{SSHPublicKey: ls(k)}, "o.koval", func() error { return refuse }); !errors.Is(err, refuse) {
		t.Fatalf("a refused confirmation: %v", err)
	}
	if got, _ := f.d.User(u.ID); len(got.SSHPublicKey) != 0 || got.Version != u.Version {
		t.Fatalf("stored after a refused confirmation: %+v", got)
	}
	got, err := f.d.UpdateUserAfter(u.ID, UserInput{SSHPublicKey: ls(k)}, "o.koval", confirm)
	if err != nil || calls != 1 || len(got.SSHPublicKey) != 1 {
		t.Fatalf("a confirmed change: %v, %d confirmations", err, calls)
	}
	full, err := f.d.User(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range full.History {
		found = found || (h.By == "o.koval" && slices.Contains(h.Fields, "sshPublicKey"))
	}
	if !found {
		t.Errorf("the history: %+v", full.History)
	}
}

// TestChangeSSHKey: one key is added or removed by its fingerprint while a
// key added meanwhile stays; a key the user has already and a fingerprint
// the user has no key with are refused before the confirmation runs.
func TestChangeSSHKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "o.koval", people)
	calls := 0
	confirm := func() error { calls++; return nil }
	laptop, laptopFP := edKey(t, "olena@laptop")
	other, _ := edKey(t, "olena@desktop")
	got, err := f.d.ChangeSSHKey(u.ID, KeyChange{Add: laptop}, "o.koval", confirm)
	if err != nil || calls != 1 || len(got.SSHKeys) != 1 || got.SSHKeys[0].Fingerprint != laptopFP || got.SSHKeys[0].Added == nil {
		t.Fatalf("adding: %+v %v, %d confirmations", got.SSHKeys, err, calls)
	}
	// An administrator adds a key meanwhile: the next change keeps it.
	if _, err := f.d.UpdateUser(u.ID, UserInput{SSHPublicKey: ls(laptop, other)}, "alice"); err != nil {
		t.Fatal(err)
	}
	same := strings.TrimSuffix(laptop, "olena@laptop") + "another comment"
	var fe *FieldError
	if _, err := f.d.ChangeSSHKey(u.ID, KeyChange{Add: same}, "o.koval", confirm); !errors.As(err, &fe) || fe.Field != "sshPublicKey" || !errors.Is(err, ErrExists) || calls != 1 {
		t.Fatalf("the same key again: %v, %d confirmations", err, calls)
	}
	if _, err := f.d.ChangeSSHKey(u.ID, KeyChange{Add: "ssh-dss AAAA"}, "o.koval", confirm); !errors.Is(err, ErrInvalid) || calls != 1 {
		t.Fatalf("a refused key: %v", err)
	}
	if _, err := f.d.ChangeSSHKey(u.ID, KeyChange{Remove: "SHA256:none"}, "o.koval", confirm); !errors.Is(err, ErrNotFound) || calls != 1 {
		t.Fatalf("an unknown fingerprint: %v", err)
	}
	for _, ch := range []KeyChange{{}, {Add: other, Remove: laptopFP}} {
		if _, err := f.d.ChangeSSHKey(u.ID, ch, "o.koval", confirm); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v", ch, err)
		}
	}
	got, err = f.d.ChangeSSHKey(u.ID, KeyChange{Remove: laptopFP}, "o.koval", confirm)
	if err != nil || calls != 2 || len(got.SSHKeys) != 1 || got.SSHKeys[0].Comment != "olena@desktop" {
		t.Fatalf("removing: %+v %v", got.SSHKeys, err)
	}
	if _, err := f.d.ChangeSSHKey("no-such-id", KeyChange{Add: laptop}, "o.koval", confirm); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown user: %v", err)
	}
}

// TestUpdateOwnFields: the user page changes only the fields of users
// marked «the user changes it»; any other name refuses the whole change.
func TestUpdateOwnFields(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	people := f.ouID(t, "ou=people,dc=example,dc=org")
	u := f.user(t, "o.koval", people)
	f.field(t, "room", KindUser, TypeString, func(in *FieldInput) { in.SelfService = bp(true) })
	f.field(t, "badge", KindUser, TypeString)
	f.field(t, "costCenter", KindGroup, TypeString)
	confirm := func() error { return nil }
	for _, name := range []string{"badge", "costCenter", "nothing", "title"} {
		var fe *FieldError
		_, err := f.d.UpdateOwnFields(u.ID, map[string][]string{"room": {"214"}, name: {"x"}}, nil, "o.koval", confirm)
		if !errors.As(err, &fe) || fe.Field != name || !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := f.d.UpdateOwnFields(u.ID, nil, nil, "o.koval", confirm); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no field: %v", err)
	}
	old := u.Version
	got, err := f.d.UpdateOwnFields(u.ID, map[string][]string{"room": {"214"}}, &old, "o.koval", confirm)
	if err != nil || !slices.Equal(got.Fields["room"], []string{"214"}) {
		t.Fatalf("a field the user changes: %+v %v", got.Fields, err)
	}
	if _, err := f.d.UpdateOwnFields(u.ID, map[string][]string{"room": {"215"}}, &old, "o.koval", confirm); !errors.Is(err, ErrChanged) {
		t.Fatalf("a stale version: %v", err)
	}
	if _, err := f.d.UpdateField("room", FieldInput{SelfService: bp(false)}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.UpdateOwnFields(u.ID, map[string][]string{"room": {"215"}}, nil, "o.koval", confirm); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a field the user no longer changes: %v", err)
	}
}
