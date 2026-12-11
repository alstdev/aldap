package main

// Stage 25e (security audit of the vault mode), area V.1: regression tests
// of the store commands.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/store"
)

// runAppRekey runs aldapctl with rekey in place of (*store.Store).Rekey.
func runAppRekey(t *testing.T, rekey func(st *store.Store, oldHalf1, oldHalf2, newHalf1, newHalf2 []byte) error, args ...string) cliResult {
	t.Helper()
	var out, errb bytes.Buffer
	a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, now: func() time.Time { return fixedNow },
		runTUI: func(context.Context, tuiAPI, io.Writer) error { return nil }, rekey: rekey}
	code := a.run(context.Background(), args)
	return cliResult{code, out.String(), errb.String()}
}

// TestAudit25e_StoreRekey_FailureKeepsHalves: a re-key that fails once
// vault.db was replaced keeps the new half files, the only ones that open
// the store then, and names them (finding E-13). A re-key that fails before
// (here: a vault.db.rekey left by an interrupted run) changed nothing: the
// new files go, and the previous halves keep opening the store.
func TestAudit25e_StoreRekey_FailureKeepsHalves(t *testing.T) {
	base := t.TempDir()
	secrets := filepath.Join(base, "secrets")
	if r := runApp(t, "", false, "store", "init", "--dir", secrets, "--config", storeConfig(t, base, ""), "--yes"); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	p1, p2 := filepath.Join(secrets, "store_half1"), filepath.Join(secrets, "store_half2")
	cfg := storeConfig(t, base, fmt.Sprintf("[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", p1, p2))
	storeDir := filepath.Join(base, "store")
	n1, n2 := filepath.Join(secrets, "store_half1-20261023T120000Z"), filepath.Join(secrets, "store_half2-20261023T120000Z")

	// A failure before vault.db is replaced.
	leftover := filepath.Join(storeDir, store.VaultFile+".rekey")
	if err := os.WriteFile(leftover, []byte("left by an interrupted re-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runApp(t, "", false, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 1 || !strings.Contains(r.stderr, "remove the file") || !strings.Contains(r.stderr, "keeps its previous key") {
		t.Fatalf("rekey with a file left by an interrupted one: %+v", r)
	}
	for _, p := range []string{n1, n2} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s of a re-key that changed nothing was left: %v", p, err)
		}
	}
	if !opens(t, storeDir, p1, p2) {
		t.Fatal("the previous halves no longer open the store after a refused re-key")
	}
	if b, _ := os.ReadFile(leftover); string(b) != "left by an interrupted re-key" {
		t.Fatal("the re-key changed a file it did not write")
	}
	if err := os.Remove(leftover); err != nil {
		t.Fatal(err)
	}

	// A failure once vault.db was replaced.
	r = runAppRekey(t, func(st *store.Store, oldHalf1, oldHalf2, newHalf1, newHalf2 []byte) error {
		if err := st.Rekey(oldHalf1, oldHalf2, newHalf1, newHalf2); err != nil {
			return err
		}
		return errors.New("a failure after vault.db was replaced")
	}, "store", "rekey", "--dir", secrets, "--config", cfg, "--yes")
	if r.code != 1 {
		t.Fatalf("rekey that failed after the change: %+v", r)
	}
	for _, p := range []string{n1, n2} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s was removed, but only the new halves open the re-keyed store: %v", p, err)
		}
	}
	if !opens(t, storeDir, n1, n2) || opens(t, storeDir, p1, p2) {
		t.Fatal("the new halves do not open the re-keyed store")
	}
	for _, want := range []string{"created " + n1, "created " + n2, fmt.Sprintf("half1_file = %q", n1), fmt.Sprintf("half2_file = %q", n2), "keep the previous halves too"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, r.stdout)
		}
	}
}
