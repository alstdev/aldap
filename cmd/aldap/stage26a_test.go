package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"weak"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/secret"
	"aldap/internal/store"
)

// standaloneConfig writes the configuration of server.mode = standalone
// with the store of k: no upstream and no profile.
func standaloneConfig(t *testing.T, k *storeKeys, extra string) string {
	t.Helper()
	body := fmt.Sprintf(`
[server]
mode = "standalone"
log_level = "debug"
log_format = "json"
shutdown_timeout = "2s"
ipc_socket = %q

[vault.policy]
breached_check = "off"

[directory.local]
base_dn = "dc=example,dc=org"
%s
%s`, ipcPath(t), extra, k.fileTOML())
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startStandalone loads and starts the daemon of path.
func startStandalone(t *testing.T, path string) *running {
	t.Helper()
	logs := &safeBuffer{}
	d, err := loadDaemon(path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
	if err != nil {
		t.Fatalf("loadDaemon: %v", err)
	}
	if err := d.start(context.Background()); err != nil {
		d.state.close()
		t.Fatalf("start: %v\n%s", err, logs.String())
	}
	r := &running{d: d, logs: logs, path: path}
	t.Cleanup(func() { stopStandalone(r) })
	return r
}

// closedStates are the runtime states stopStandalone has closed, as weak
// pointers: the map does not keep them in memory until the last test.
var closedStates sync.Map

// stopStandalone stops the daemon and closes its store, once.
func stopStandalone(r *running) {
	if _, done := closedStates.LoadOrStore(weak.Make(r.d.state), true); done {
		return
	}
	r.d.stop()
	r.d.state.close()
}

// TestStage26a_StandaloneDaemon: server.mode = standalone opens
// directory.db 0600 in the store, the own directory survives a restart, a
// reload applies directory.local and refuses unique_mail over shared
// addresses.
func TestStage26a_StandaloneDaemon(t *testing.T) {
	k := newStoreKeys(t)
	path := standaloneConfig(t, k, "unique_mail = false")
	r := startStandalone(t, path)
	v := r.d.state.vault
	if v == nil || v.dir == nil || !v.dir.Loaded() || !v.st.HasDirectory() {
		t.Fatalf("own directory not open: %+v", v)
	}
	fi, err := os.Stat(filepath.Join(k.dir, store.DirectoryFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("directory.db: %v %v", fi, err)
	}
	if st := r.controller().StoreStatus(); st.Mode != "standalone" || st.State != api.StoreUnlocked {
		t.Fatalf("store status = %+v", st)
	}
	d := v.dir
	ous, err := d.OUs()
	if err != nil || len(ous) != 2 {
		t.Fatalf("default units = %+v, %v", ous, err)
	}
	people := ""
	for _, o := range ous {
		if o.Name == "people" {
			people = o.ID
		}
	}
	mail := "shared@example.org"
	ids := make([]string, 0, 2)
	for _, uid := range []string{"olena", "petro"} {
		u, err := d.CreateUser(directory.UserInput{UID: &uid, SN: &uid, Mail: &mail, Parent: &people}, "test")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	// unique_mail cannot be turned on over a shared address.
	o := r.d.opts
	o.State = r.d.state
	b, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), "unique_mail = false", "unique_mail = true", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reload(context.Background(), r.d, path, true, o, nil); err == nil || !strings.Contains(err.Error(), "directory.local.unique_mail") {
		t.Fatalf("reload turning unique_mail on: %v", err)
	}
	// A new base_dn moves the whole tree; the entries keep their entryUUID.
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), `base_dn = "dc=example,dc=org"`, `base_dn = "dc=example,dc=net"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := reload(context.Background(), r.d, path, true, o, nil)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	r.d = next
	if u, err := d.User(ids[0]); err != nil || u.DN != "uid=olena,ou=people,dc=example,dc=net" {
		t.Fatalf("after a new base_dn: %+v, %v", u, err)
	}
	// The backup holds directory.db; extracted into a new store.dir it
	// brings the whole directory back, with the halves of the store only.
	var buf bytes.Buffer
	if err := r.controller().StoreBackup(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(&buf)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(restored, filepath.Base(h.Name)), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(names, store.DirectoryFile) {
		t.Fatalf("backup files = %v", names)
	}
	rs, err := store.Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	if err := rs.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	if err := rs.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	rd := directory.New(rs, directory.Options{Settings: directory.Settings{BaseDN: "dc=example,dc=net"}})
	if err := rd.Load(); err != nil {
		t.Fatal(err)
	}
	if us, total, err := rd.Users(directory.Query{}); err != nil || total != 2 || us[0].ID != ids[0] || us[1].Mail != mail {
		t.Fatalf("restored users = %+v, %v", us, err)
	}
	stopStandalone(r)
	r2 := startStandalone(t, path)
	u, err := r2.d.state.vault.dir.User(ids[1])
	if err != nil || u.UID != "petro" || u.Mail != mail {
		t.Fatalf("after a restart: %+v, %v", u, err)
	}
	if ous, _ := r2.d.state.vault.dir.OUs(); len(ous) != 2 {
		t.Fatalf("a restart seeded again: %d units", len(ous))
	}
}

// TestNoDirectoryOutsideStandalone: in proxy and vault mode with [store]
// directory.db is neither created nor opened, and a store that has one is
// refused at start.
func TestNoDirectoryOutsideStandalone(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "vault" {
				vaultMode(t)
			}
			k := newStoreKeys(t)
			r := startDaemon(t, k.fileTOML())
			v := r.d.state.vault
			if v == nil || v.dir != nil || v.st.HasDirectory() {
				t.Fatalf("own directory in %s mode", mode)
			}
			if _, err := os.Lstat(filepath.Join(k.dir, store.DirectoryFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("directory.db in %s mode: %v", mode, err)
			}
			stopStandalone(r)

			// A store that has directory.db belongs to standalone.
			st, err := store.Open(k.dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(k.dir, store.DirectoryFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			_ = st.Close()
			logs := &safeBuffer{}
			_, err = loadDaemon(r.path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
			if err == nil || !strings.Contains(err.Error(), "directory.db exists") {
				t.Fatalf("start over a store with directory.db: %v", err)
			}
		})
	}
}

// TestStage26a_StandaloneOverAccountStore: a store with the records of
// accounts of another directory is refused for standalone.
func TestStage26a_StandaloneOverAccountStore(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	r := startDaemon(t, k.fileTOML())
	if _, err := r.controller().BlockSet(context.Background(), api.BlockRequest{Account: "alice.adams", Reason: "test"}, "test", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatalf("block: %v", err)
	}
	stopStandalone(r)
	t.Setenv("ALDAP_SERVER_MODE", "standalone")
	path := standaloneConfig(t, k, "")
	logs := &safeBuffer{}
	_, err := loadDaemon(path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
	if !errors.Is(err, store.ErrOtherMode) {
		t.Fatalf("standalone over a vault store: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(k.dir, store.DirectoryFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory.db created: %v", err)
	}
}

// TestNoSecretsInOutput_Standalone: the log, the events, the store state
// and the backup of a standalone daemon hold no key half, and the log and
// the events hold no value of a field of the own directory: built-in,
// custom, SSH key or Linux path.
func TestNoSecretsInOutput_Standalone(t *testing.T) {
	k := newStoreKeys(t)
	r := startStandalone(t, standaloneConfig(t, k, ""))
	d := r.d.state.vault.dir
	ctl := r.controller()
	uid, sn, given, mail, root := "marta.h", "Hnatiuk", "Marta", "marta.h@example.org", ""
	u, err := d.CreateUser(directory.UserInput{UID: &uid, SN: &sn, GivenName: &given, Mail: &mail, Parent: &root}, "ipc")
	if err != nil {
		t.Fatal(err)
	}
	newMail := "m.hnatiuk@example.org"
	if _, err := d.UpdateUser(u.ID, directory.UserInput{Mail: &newMail}, "ipc"); err != nil {
		t.Fatal(err)
	}
	fieldName, kind, typ := "badgeRoom", directory.KindUser, directory.TypeString
	if _, err := d.CreateField(directory.FieldInput{Name: &fieldName, Kind: &kind, Type: &typ, Labels: &directory.Labels{EN: "Badge room", UK: "Кімната"}}, "ipc"); err != nil {
		t.Fatal(err)
	}
	room, home, key := "Orchard wing 17", "/srv/marta-home", testSSHKey(t, "marta@example.org")
	keys := []string{key}
	if _, err := d.UpdateUser(u.ID, directory.UserInput{Fields: map[string][]string{fieldName: {room}}, HomeDirectory: &home, SSHPublicKey: &keys}, "ipc"); err != nil {
		t.Fatal(err)
	}
	// Marking, restoring and mass actions write no value either.
	if _, err := d.DeleteUser(u.ID, nil, "ipc"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreUser(u.ID, "ipc"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Bulk(directory.BulkInput{Action: directory.BulkDisable, IDs: []string{u.ID}}, "ipc"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	st, _ := json.Marshal(ctl.StoreStatus())
	out.Write(st)
	var backup bytes.Buffer
	if err := ctl.StoreBackup(context.Background(), &backup); err != nil {
		t.Fatal(err)
	}
	stopStandalone(r)
	logs := r.logs.String()
	out.WriteString(logs)
	if !strings.Contains(logs, `"event":"dir_changed"`) {
		t.Fatalf("no dir_changed in the log:\n%s", logs)
	}
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	markers := [][]byte{bytes.TrimSpace(k.text1), bytes.TrimSpace(k.text2), h1, h2, []byte(fmt.Sprintf("%x", h1)), []byte(fmt.Sprintf("%x", h2))}
	for i, m := range markers {
		if bytes.Contains(out.Bytes(), m) || bytes.Contains(backup.Bytes(), m) {
			t.Errorf("key marker %d found", i)
		}
	}
	for _, v := range []string{sn, given, mail, newMail, room, home, strings.Fields(key)[1]} {
		if strings.Contains(logs, v) {
			t.Errorf("the log holds %q", v)
		}
		if bytes.Contains(backup.Bytes(), []byte(v)) {
			t.Errorf("the backup holds %q in clear", v)
		}
	}
}
