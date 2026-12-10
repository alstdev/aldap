package store

// Stage 25e (security audit of the vault mode), area V.1: regression tests
// of the store and its key.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// audit25eChildEnv makes the test binary run the open of a truncated store
// in a child process (a fatal runtime fault cannot be recovered in-process);
// its value is the bucket to read, the store and the halves are in the
// working directory of the child.
const audit25eChildEnv = "ALDAP_AUDIT25E_TRUNCATED"

// TestAudit25e_Open_TruncatedFileIsDamage: a store file cut short (an
// interrupted copy or restore, a full disk while extracting a backup) ends
// in ErrCorrupted from Open with the file named, never in a crash of the
// process (finding E-9). bbolt maps the file and trusts the page ids of its
// meta page: a page past the end of the file raises SIGBUS or SIGSEGV,
// which the Go runtime turns into a fatal error, not a panic, so it would
// take down the proxy profiles too, at every start. A short cut faults
// already in bbolt's open (the free list page), a longer one at the first
// read. The open runs in a child process so that a crash fails the test
// instead of ending it.
func TestAudit25e_Open_TruncatedFileIsDamage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, bucket string
		pages        int64 // the length after the cut, in OS pages; 0: half the file
	}{
		{ReplicaFile, BucketReplica, 0},
		{VaultFile, BucketBlocks, 0},
		{ReplicaFile, BucketReplica, 3},
		{VaultFile, BucketBlocks, 3},
	} {
		t.Run(fmt.Sprintf("%s/%d", c.file, c.pages), func(t *testing.T) {
			t.Parallel()
			s, dir, h1, h2 := newStore(t)
			val := bytes.Repeat([]byte("directory copy "), 200)
			for i := range 200 {
				if err := s.Put(c.bucket, fmt.Sprintf("k%03d", i), val); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			work := filepath.Dir(dir)
			keys := filepath.Join(work, "keys")
			if err := os.Mkdir(keys, 0o700); err != nil {
				t.Fatal(err)
			}
			for name, h := range map[string][]byte{"h1": h1, "h2": h2} {
				if err := os.WriteFile(filepath.Join(keys, name), []byte(base64.StdEncoding.EncodeToString(h)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, c.file)
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			page := int64(os.Getpagesize())
			cut := fi.Size() / 2 / page * page
			if c.pages > 0 {
				cut = c.pages * page
			}
			if err := os.Truncate(path, cut); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestAudit25e_Open_TruncatedFileChild$", "-test.count=1")
			cmd.Dir = work
			cmd.Env = append(os.Environ(), audit25eChildEnv+"="+c.bucket)
			out, err := cmd.CombinedOutput()
			result := ""
			for _, line := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(line, "AUDIT25E-RESULT ") {
					result = line
				}
			}
			if result == "" {
				first := ""
				for _, line := range strings.Split(string(out), "\n") {
					if strings.Contains(line, "fatal error") || strings.Contains(line, "[signal") || strings.HasPrefix(line, "aldap/internal/store.") || strings.HasPrefix(line, "go.etcd.io/bbolt.") {
						first += "\n    " + line
					}
				}
				t.Fatalf("%s cut to %d bytes: the process died (%v) instead of reporting a damaged file:%s", c.file, cut, err, first)
			}
			if !strings.Contains(result, "stage=open ") || !strings.Contains(result, "corrupted=true") || !strings.Contains(result, path) {
				t.Fatalf("%s cut to %d bytes: %s, want ErrCorrupted from Open naming %s", c.file, cut, result, path)
			}
			t.Log(result)
		})
	}
}

// TestAudit25e_Open_TruncatedFileChild is the child process of
// TestAudit25e_Open_TruncatedFileIsDamage: it opens the store in its
// working directory, reads the bucket named by audit25eChildEnv and prints
// how that ended.
func TestAudit25e_Open_TruncatedFileChild(t *testing.T) {
	bucket := os.Getenv(audit25eChildEnv)
	if bucket == "" {
		t.Skip("the child process of TestAudit25e_Open_TruncatedFileIsDamage")
	}
	work, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var halves [2][]byte
	for i, name := range []string{"h1", "h2"} {
		b, err := os.ReadFile(filepath.Join(work, "keys", name))
		if err != nil {
			t.Fatal(err)
		}
		if halves[i], err = ParseHalf(b); err != nil {
			t.Fatal(err)
		}
	}
	report := func(stage string, err error) {
		fmt.Printf("AUDIT25E-RESULT stage=%s corrupted=%t err=%v\n", stage, errors.Is(err, ErrCorrupted), err)
	}
	s, err := Open(filepath.Join(work, "store"))
	if err != nil {
		report("open", err)
		return
	}
	defer func() { _ = s.Close() }()
	if err := s.Unlock(halves[0], halves[1]); err != nil {
		report("unlock", err)
		return
	}
	if _, err := s.Keys(bucket); err != nil {
		report("keys", err)
		return
	}
	err = s.ForEach(bucket, func(string, []byte) error { return nil })
	report("foreach", err)
}
