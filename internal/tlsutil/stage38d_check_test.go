package tlsutil

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCheck: Check answers what New does and writes nothing.
func TestCheck(t *testing.T) {
	have, broken := t.TempDir(), t.TempDir()
	if _, _, err := EnsureCA(have, true, ECDSAP256, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, CACertFile), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, CAKeyFile), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	none := filepath.Join(t.TempDir(), "none")
	caFile, caKey := filepath.Join(have, CACertFile), filepath.Join(have, CAKeyFile)
	for name, tc := range map[string]struct {
		o    Options
		want string
	}{
		"built-in":                 {o: Options{CADir: have}},
		"built-in, to be created":  {o: Options{CADir: none, AutoInit: true}},
		"built-in, not created":    {o: Options{CADir: none}, want: ErrNoCA.Error()},
		"built-in, broken":         {o: Options{CADir: broken, AutoInit: true}, want: "ca.crt"},
		"external":                 {o: Options{Mode: ModeExternal, Cert: caFile, Key: caKey}},
		"external, no file":        {o: Options{Mode: ModeExternal, Cert: caFile, Key: none}, want: none},
		"external, another key":    {o: Options{Mode: ModeExternal, Cert: caFile, Key: caFile}, want: "certificate"},
		"CA of clients":            {o: Options{CADir: have, ClientAuth: "require", ClientCA: caFile}},
		"CA of clients, no file":   {o: Options{CADir: have, ClientAuth: "require", ClientCA: none}, want: none},
		"CA of clients, none set":  {o: Options{CADir: have, ClientAuth: "require"}, want: "client"},
		"unknown mode":             {o: Options{Mode: "acme"}, want: "acme"},
		"unknown kind of the key":  {o: Options{CADir: have, KeyType: "rsa512"}, want: "rsa512"},
		"unknown version of TLS":   {o: Options{CADir: have, MinVersion: "0.9"}, want: "0.9"},
		"unknown check of clients": {o: Options{CADir: have, ClientAuth: "maybe"}, want: "maybe"},
	} {
		t.Run(name, func(t *testing.T) {
			err := Check(tc.o)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Check: %v, want %q", err, tc.want)
			}
			if _, serr := os.Stat(none); !errors.Is(serr, os.ErrNotExist) {
				t.Fatal("Check wrote to the disk")
			}
			// New answers the same.
			o := tc.o
			o.Profile, o.Logger, o.SANs = "p", slog.New(slog.DiscardHandler), ParseSANs("localhost")
			if o.AutoInit {
				return // it writes
			}
			if o.CADir == have {
				o.CADir = copyCA(t, have)
			}
			if _, nerr := New(o); (nerr == nil) != (err == nil) {
				t.Errorf("New: %v, Check: %v", nerr, err)
			}
		})
	}
}

// copyCA copies the files of a CA: New stores certificates beside them.
func copyCA(t *testing.T, dir string) string {
	t.Helper()
	out := t.TempDir()
	if err := os.CopyFS(out, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	return out
}
