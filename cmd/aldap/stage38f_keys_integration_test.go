//go:build integration

package main

// The records of the accounts of a kind = "generic" directory whatever
// server.mode and the names of the entries are (SPEC §16.1, §17.4). The
// people are made up.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// The names of two people with one text in the versions before 0.109.0.
const (
	veraDN  = `CN=Vera Hill,OU=it,OU=Office,DC=test,DC=aldap`
	otherDN = `CN=Vera Hill\,OU\=it,OU=Office,DC=test,DC=aldap`
	// commaDN is a name that nobody else had in those versions either.
	commaDN = `CN=Moss\, Ida,OU=Office,DC=test,DC=aldap`
)

// addPerson adds a copy of the entry of bob.brown under another name.
func (r *running) addPerson(t *testing.T, dn, uid, number string) {
	t.Helper()
	n := &testdir.Entry{DN: dn}
	for _, a := range r.dc.Dir.Lookup(aliceDN).Clone().Attrs {
		switch strings.ToLower(a.Name) {
		case "distinguishedname", "objectguid", "memberof", "entryuuid":
		default:
			n.Add(a.Name, a.Values...)
		}
	}
	for attr, v := range map[string]string{"sAMAccountName": uid, "uid": uid, "employeeNumber": number, "userPrincipalName": uid + "@test.aldap", "mail": uid + "@test.aldap", "displayName": uid, "userPassword": uid + "-pass"} {
		n.Set(attr, v)
	}
	r.upsert(t, n)
}

func (r *running) upsert(t *testing.T, e *testdir.Entry) {
	t.Helper()
	if err := r.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

// namesakes adds vera.hill in a unit and other.one one level above it.
func (r *running) namesakes(t *testing.T) {
	t.Helper()
	ou := &testdir.Entry{DN: "OU=it,OU=Office,DC=test,DC=aldap"}
	ou.Add("objectClass", "top", "organizationalUnit")
	r.upsert(t, ou)
	r.addPerson(t, veraDN, "vera.hill", "E-1001")
	r.addPerson(t, otherDN, "other.one", "E-2002")
}

// openStore opens the store of a stopped daemon.
func (k *storeKeys) openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := store.ParseHalf(k.text1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.ParseHalf(k.text2)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	return st
}

// formerKeys makes a store what a version before 0.109.0 left: the records
// of the accounts at the DNs stand under the former keys, and the scheme
// names no form of the text.
func (k *storeKeys) formerKeys(t *testing.T, buckets []string, dns ...string) {
	t.Helper()
	st := k.openStore(t)
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	pairs := map[string]string{}
	for _, dn := range dns {
		pairs[dirstate.AccountKey("", dn)] = dirstate.FormerDNKey(dn)
	}
	var moves []store.Move
	for i := range accountBuckets {
		b := &accountBuckets[i]
		if !slices.Contains(buckets, b.name) {
			continue
		}
		recs, err := b.records(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if to := pairs[r.account]; to != "" {
				moves = append(moves, b.move(r, to))
			}
		}
	}
	done, left, err := st.MoveKeys(moves, []store.Record{{Bucket: store.BucketSettings, Key: keySettingPrefix + "ad", Value: []byte("{}")}})
	if err != nil || len(left) > 0 || len(done) == 0 {
		t.Fatalf("former keys: %d moved, %d left, %v", len(done), len(left), err)
	}
}

// stopDaemon ends a daemon and closes its state.
func (r *running) stopDaemon() {
	r.d.stop()
	r.d.state.close()
}

// keysText is the form of the text of the DN in the stored scheme.
func (r *running) keysText(t *testing.T) int {
	t.Helper()
	raw, err := r.d.state.vault.st.Get(store.BucketSettings, keySettingPrefix+"ad")
	if err != nil {
		return 0
	}
	var rec keyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.Text
}

// TestStage38f_BlockAfterModeChange is TESTING.md 551: a block set in vault
// mode holds after server.mode is set back to proxy, whether the store is
// open or locked and wherever the entry stands now, in an application with
// a copy of the directory and in one without.
func TestStage38f_BlockAfterModeChange(t *testing.T) {
	for name, c := range map[string]struct {
		idAttr        string
		locked, moved bool
	}{
		"id_attribute, store locked":       {"employeeNumber", true, false},
		"id_attribute, store open":         {"employeeNumber", false, false},
		"id_attribute, entry in other ou":  {"employeeNumber", false, true},
		"no id_attribute, store locked":    {"", true, false},
		"no id_attribute, store open":      {"", false, false},
		"id_attribute, locked, other unit": {"employeeNumber", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			vaultMode(t)
			t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", c.idAttr)
			k := newStoreKeys(t)
			srv := k.keyholder(t)
			r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
			r.genericUsers(t, nil)
			ctl := r.controller()
			waitFor(t, func() bool { return !r.d.state.vault.Locked() })
			r.syncCopy(t)
			waitFor(t, func() bool { return !r.d.state.vault.keys.moving("ad") })
			if _, err := ctl.UserBlock(t.Context(), "bob.brown", webapi.BlockRequest{Reason: "dismissed"}, "admin", config.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Fatal("vault mode: the block does not hold")
			}
			r.stopDaemon()

			t.Setenv("ALDAP_SERVER_MODE", "proxy")
			if c.locked {
				srv.SetMode(khtest.Refuse)
			}
			r = startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
			r.genericUsers(t, nil)
			if c.moved {
				dn := strings.Replace(bobDN, "OU=Office", "OU=Branch", 1)
				e := &testdir.Entry{DN: dn, Attrs: r.dc.Dir.Lookup(bobDN).Clone().Attrs}
				e.Set("distinguishedName", dn)
				e.Set("objectGUID", "0123456789abcdef")
				for _, a := range []string{"uid", "sAMAccountName", "userPrincipalName", "employeeNumber"} {
					r.setDirAttr(t, bobDN, a, "nobody") // the former place of the entry
				}
				r.upsert(t, e)
			}
			ctl = r.controller()
			waitFor(t, func() bool {
				return r.d.state.vault.Locked() == c.locked && (!c.locked || ctl.StoreStatus().Reason != "")
			})
			r.syncCopy(t)
			if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
				t.Errorf("alice.adams: %v", err)
			}
			for app, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
				if err := bind(t, "bob.brown", "bob.brown-pass"); err == nil {
					t.Errorf("application %s: the blocked person signs in", app)
				}
			}
		})
	}
}

// TestStage38f_BlockMovesInProxy is TESTING.md 552: in proxy mode a block
// kept by the DN moves to the key of id_attribute once the attribute is
// set, also without any copy of the directory, and then holds for the
// person under another DN.
func TestStage38f_BlockMovesInProxy(t *testing.T) {
	for name, app := range map[string]string{"copy": replicaApp, "no copy": "cache.mode = \"none\"\n"} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			k := newStoreKeys(t)
			r := startDaemonApp(t, k.fileTOML(), app)
			r.genericUsers(t, nil)
			ctl := r.controller()
			waitFor(t, func() bool { return !r.d.state.vault.Locked() })
			if _, err := ctl.BlockSet(t.Context(), api.BlockRequest{Account: "bob.brown", Reason: "dismissed"}, "admin", api.BlockSourceCLI, "admin"); err != nil {
				t.Fatal(err)
			}
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Fatal("the block does not hold")
			}
			r.moveKeys(t)
			list, err := r.d.state.vault.blocks.List()
			if err != nil || len(list) != 1 || list[0].Key != dirstate.IDKey("E-bob.brown") {
				t.Fatalf("the block after id_attribute is set: %+v, %v", list, err)
			}
			// The person under another DN.
			for _, a := range []string{"uid", "sAMAccountName", "userPrincipalName", "employeeNumber"} {
				r.setDirAttr(t, bobDN, a, "nobody")
			}
			r.addPerson(t, `CN=Bob Brown,OU=Branch,DC=test,DC=aldap`, "bob.brown", "E-bob.brown")
			if app == replicaApp {
				r.syncCopy(t)
				if err := r.userBind(t, "bob.brown", "bob.brown-pass"); err == nil {
					t.Error("application with a copy: the blocked person signs in after a move")
				}
			}
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Error("application without a copy: the blocked person signs in after a move")
			}
		})
	}
}

// TestStage38f_GroupsOfNamesakes is TESTING.md 550 in the daemon: a person
// whose name holds the characters that join the parts of a DN does not get
// the groups of another person.
func TestStage38f_GroupsOfNamesakes(t *testing.T) {
	const group = `CN=Staff Admins,CN=Users,DC=test,DC=aldap`
	for name, app := range map[string]string{"live": "cache.mode = \"none\"\n", "copy": replicaApp} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			r := startDaemonApp(t, "\n[profile.app.groups.admins]\nmembers.ad_groups = [\""+group+"\"]\n", app)
			r.genericUsers(t, nil)
			r.namesakes(t)
			gr := &testdir.Entry{DN: group}
			gr.Add("objectClass", "top", "groupOfNames")
			gr.Add("member", veraDN)
			r.upsert(t, gr)
			if app == replicaApp {
				r.syncProfile(t, "app")
			}
			c := r.ldaps(t)
			if err := c.Bind(tClientDN, clientPassword); err != nil {
				t.Fatal(err)
			}
			for uid, want := range map[string]bool{"vera.hill": true, "other.one": false, "bob.brown": false} {
				res, err := c.Search(ldap.NewSearchRequest(tUsersDN, ldap.ScopeWholeSubtree, 0, 0, 0, false, "(sAMAccountName="+uid+")", []string{"memberOf"}, nil))
				if err != nil || len(res.Entries) != 1 {
					t.Fatalf("%s: %+v, %v", uid, res, err)
				}
				has := slices.ContainsFunc(res.Entries[0].GetAttributeValues("memberOf"), func(s string) bool {
					return strings.EqualFold(s, "cn=admins,ou=groups,ou=app,dc=aldap")
				})
				if has != want {
					t.Errorf("%s: a member of the group: %v, want %v", uid, has, want)
				}
			}
		})
	}
}

// TestStage38f_PasswordOfNamesakes is TESTING.md 550 for the records: the
// own password of a person signs nobody else in.
func TestStage38f_PasswordOfNamesakes(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(employeeNumber=E-2002)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(employeeNumber=E-1001)")
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "local")
	r := startDaemonApp(t, newStoreKeys(t).fileTOML()+"\n[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n", "auth = \"local\"\n"+replicaApp)
	r.namesakes(t)
	r.syncProfile(t, "app")
	r.syncProfile(t, "plain")
	r.settled(t)
	r.setOwnPassword(t, "other.one", bobOwn)
	if err := r.userBind(t, "other.one", bobOwn); err != nil {
		t.Errorf("other.one in the own application: %v", err)
	}
	if err := r.plainBind(t, "vera.hill", bobOwn); err == nil {
		t.Error("the password of other.one signs in as vera.hill")
	}
}

// TestStage38f_FormerKeysMove is TESTING.md 553: records under the former
// key of a DN move to the key of now after the first sync; until then the
// block holds and the accounts wait. The move runs once.
func TestStage38f_FormerKeysMove(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	k := newStoreKeys(t)
	const reedDN, laneDN = `CN=Reed\, Tom,OU=Office,DC=test,DC=aldap`, `CN=Lane\, Eve,OU=Office,DC=test,DC=aldap`
	r := startDaemonApp(t, k.fileTOML(), "auth = \"local\"\n"+replicaApp)
	r.genericUsers(t, nil)
	r.addPerson(t, commaDN, "ida.moss", "E-3003")
	r.addPerson(t, reedDN, "tom.reed", "E-3004")
	r.addPerson(t, laneDN, "eve.lane", "E-3005")
	r.syncCopy(t)
	waitFor(t, func() bool { return r.keysText(t) == keyText })
	if strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) {
		t.Error("a store without records of a former version tells a move")
	}
	r.setOwnPassword(t, "ida.moss", bobOwn)
	r.setOwnPassword(t, "eve.lane", danOwn)
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	if _, err := r.controller().UserBlock(t.Context(), "tom.reed", webapi.BlockRequest{Reason: "dismissed"}, "admin", config.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	r.stopDaemon()
	k.formerKeys(t, []string{store.BucketPasswords, store.BucketBlocks}, commaDN, reedDN, laneDN)

	// eve.lane is away while the records move.
	r.setDirAttr(t, laneDN, "objectClass", "device")
	r = restart(t, r)
	if err := r.plainBind(t, "tom.reed", "bob.brown-pass"); err == nil {
		t.Error("the block under the former key does not hold")
	}
	r.syncCopy(t)
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) })
	waitFor(t, func() bool { return r.userBind(t, "ida.moss", bobOwn) == nil })
	if err := r.userBind(t, "alice.adams", aliceOwn); err != nil {
		t.Errorf("alice.adams: %v", err)
	}
	if err := r.plainBind(t, "tom.reed", "bob.brown-pass"); err == nil {
		t.Error("the block does not hold after the move")
	}
	st := r.d.state.vault.st
	for _, dn := range []string{commaDN, laneDN} {
		if hasKey(t, st, store.BucketPasswords, dirstate.FormerDNKey(dn)) || !hasKey(t, st, store.BucketPasswords, dirstate.AccountKey("", dn)) {
			t.Errorf("%s: the password is not under the key of now alone", dn)
		}
	}
	list, err := r.d.state.vault.blocks.List()
	if err != nil || len(list) != 1 || list[0].Key != dirstate.AccountKey("", reedDN) {
		t.Errorf("the block after the move: %+v, %v", list, err)
	}
	for _, a := range r.controller().Alerts() {
		if a.Cause == api.AlertRecords {
			t.Errorf("an alert about records of one person: %+v", a)
		}
	}
	r.stopDaemon()

	r = restart(t, r)
	r.syncCopy(t)
	if r.keysText(t) != keyText || strings.Contains(r.logs.String(), `"event":"store_keys_migrated"`) {
		t.Error("the records move a second time")
	}
}

// TestStage38f_FormerKeyOfTwo is TESTING.md 554: records that two people
// had in common in a former version belong to nobody, an alert names both,
// and a block holds for both.
func TestStage38f_FormerKeyOfTwo(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), "auth = \"local\"\n"+replicaApp)
	r.genericUsers(t, nil)
	r.namesakes(t)
	r.syncCopy(t)
	waitFor(t, func() bool { return r.keysText(t) == keyText })
	r.setOwnPassword(t, "other.one", bobOwn)
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.stopDaemon()
	k.formerKeys(t, []string{store.BucketPasswords}, otherDN)

	r = restart(t, r)
	r.syncCopy(t)
	waitFor(t, func() bool { return r.keysText(t) == keyText })
	waitFor(t, func() bool { return r.userBind(t, "alice.adams", aliceOwn) == nil })
	for _, name := range []string{"other.one", "vera.hill"} {
		if err := r.userBind(t, name, bobOwn); err == nil {
			t.Errorf("%s signs in with a password two people had in common", name)
		}
	}
	var told []api.Alert
	for _, a := range r.controller().Alerts() {
		if a.Cause == api.AlertRecords {
			told = append(told, a)
		}
	}
	if len(told) != 1 || told[0].Object != "other.one, vera.hill" || told[0].Reason != api.RecordsShared || told[0].Accounts != 2 || told[0].Since.IsZero() {
		t.Errorf("the alert: %+v", told)
	}
	// New passwords are the ones of each person alone.
	r.setOwnPassword(t, "vera.hill", danOwn)
	if err := r.userBind(t, "vera.hill", danOwn); err != nil {
		t.Errorf("vera.hill with a new password: %v", err)
	}
	if err := r.userBind(t, "other.one", danOwn); err == nil {
		t.Error("other.one signs in with the password of vera.hill")
	}
}
