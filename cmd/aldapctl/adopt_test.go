package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/directory"
	"aldap/internal/store"
)

// clashStore creates a store of server.mode = standalone whose own
// directory has a custom field dateOfBirth, as a directory kept before the
// field was built in: alice has a date, bob has text. It returns the
// configuration and the store directory.
func clashStore(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "store")
	var paths [2]string
	var halves [2][]byte
	for i := range paths {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		if halves[i], err = store.ParseHalf(text); err != nil {
			t.Fatal(err)
		}
		paths[i] = filepath.Join(base, fmt.Sprintf("half%d", i+1))
		if err := os.WriteFile(paths[i], text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Init(dir, halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.OpenDirectory(); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	d := directory.New(st, directory.Options{Settings: directory.Settings{BaseDN: "dc=example,dc=org"}, Now: func() time.Time { return fixedNow }})
	if err := d.Load(); err != nil {
		t.Fatal(err)
	}
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	people := ""
	for _, o := range ous {
		if o.DN == "ou=people,dc=example,dc=org" {
			people = o.ID
		}
	}
	str := func(s string) *string { return &s }
	if _, err := d.CreateField(directory.FieldInput{Name: str("dob"), Kind: str(directory.KindUser), Type: str(directory.TypeString), Labels: &directory.Labels{EN: "Birthday", UK: "День народження"}}, "alice"); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, 2)
	for uid, v := range map[string]string{"alice": "1990-05-14", "bob": "in spring"} {
		u, err := d.CreateUser(directory.UserInput{UID: str(uid), SN: str("Smith"), Parent: str(people), Fields: map[string][]string{"dob": {v}}}, "alice")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	err = st.DirectoryUpdate(func(tx *store.DirTx) error {
		rename := func(bucket, key string, fn func(map[string]any)) error {
			b, err := tx.Get(bucket, key)
			if err != nil {
				return err
			}
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				return err
			}
			switch x := v.(type) {
			case []any:
				for _, f := range x {
					fn(f.(map[string]any))
				}
			case map[string]any:
				fn(x)
			}
			b, err = json.Marshal(v)
			if err != nil {
				return err
			}
			return tx.Put(bucket, key, b)
		}
		if err := rename(store.BucketDirMeta, "fields", func(f map[string]any) { f["name"] = "dateOfBirth" }); err != nil {
			return err
		}
		for _, id := range ids {
			if err := rename(store.BucketDirEntries, id, func(e map[string]any) {
				fs := e["fields"].(map[string]any)
				fs["dateOfBirth"] = fs["dob"]
				delete(fs, "dob")
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(base, "aldap.toml")
	body := fmt.Sprintf(`[server]
mode = "standalone"

[vault.policy]
breached_check = "off"

[directory.local]
base_dn = "dc=example,dc=org"

[store]
dir = %q
[store.key]
half1_file = %q
half2_file = %q
`, dir, paths[0], paths[1])
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, dir
}

// TestDirFieldAdopt covers scenario 244 from the CLI: the command asks,
// refuses a store in use, moves the date, keeps the text under a new name
// with a report, and finds nothing the second time.
func TestDirFieldAdopt(t *testing.T) {
	t.Parallel()
	cfg, dir := clashStore(t)
	if r := runApp(t, "", false, "dir", "field", "adopt", "mail", "--config", cfg, "--yes"); r.code != exitUsage {
		t.Fatalf("adopt mail: %+v", r)
	}
	if r := runApp(t, "", false, "dir", "field", "adopt", "dateOfBirth", "--config", cfg); r.code != exitAborted {
		t.Fatalf("without --yes: %+v", r)
	}
	held, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := runApp(t, "", false, "dir", "field", "adopt", "dateOfBirth", "--config", cfg, "--yes")
	_ = held.Close()
	if r.code != exitError || !strings.Contains(r.stderr, "stop aldap first") {
		t.Fatalf("store in use: %+v", r)
	}
	r = runApp(t, "", false, "dir", "field", "adopt", "dateOfBirth", "--config", cfg, "--yes")
	if r.code != 0 {
		t.Fatalf("adopt: %+v", r)
	}
	for _, want := range []string{"moved into the built-in field dateOfBirth: 1 users", "kept in the custom field dateOfBirth-old: 1 entries", "bob", "in spring", directory.KeptNotDate, "uid=bob,ou=people,dc=example,dc=org"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("report lacks %q:\n%s", want, r.stdout)
		}
	}
	r = runApp(t, "", false, "dir", "field", "adopt", "dateOfBirth", "--config", cfg, "--yes", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"found": false`) {
		t.Fatalf("second run: %+v", r)
	}
	proxy := storeConfig(t, t.TempDir(), "[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n")
	if r := runApp(t, "", false, "dir", "field", "adopt", "dateOfBirth", "--config", proxy, "--yes"); r.code != exitError || !strings.Contains(r.stderr, "standalone only") {
		t.Fatalf("proxy mode: %+v", r)
	}
}
