package events

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aldap/internal/config"
)

// TestBus_Configure_KeepsNewest: a new size of the buffer keeps the newest
// records in their order, also after the buffer went round, and the bus
// goes on from there.
func TestBus_Configure_KeepsNewest(t *testing.T) {
	seqs := func(b *Bus) string {
		last := b.Last(100)
		out := make([]string, 0, len(last))
		for _, r := range last {
			out = append(out, string(rune('a'+r.Seq-1)))
		}
		return strings.Join(out, "")
	}
	cfg := config.Default().Events
	cfg.Stdout.Enabled = false
	for _, tc := range []struct {
		name          string
		emitted, size int
		want, after   string
	}{
		{"smaller", 6, 2, "ef", "fg"},
		{"larger", 6, 8, "cdef", "cdefg"},
		{"the same", 6, 4, "cdef", "defg"},
		{"not full", 3, 2, "bc", "cd"},
		{"empty", 0, 2, "", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBus(Options{BufferSize: 4})
			for range tc.emitted {
				b.Emit(Event{Event: BindOK})
			}
			cfg.BufferSize = tc.size
			if err := b.Configure(cfg, ConfigureOptions{}); err != nil {
				t.Fatal(err)
			}
			if got := seqs(b); got != tc.want {
				t.Errorf("after the change: %q, want %q", got, tc.want)
			}
			b.Emit(Event{Event: BindOK})
			if got := seqs(b); got != tc.after {
				t.Errorf("after one more: %q, want %q", got, tc.after)
			}
			if got := b.Count(b.Seq() - 1); got != 1 {
				t.Errorf("%d records after the last but one, want 1", got)
			}
		})
	}
}

// TestBus_AccountHash: the name is given as the records have it, and not
// at all while they keep the names.
func TestBus_AccountHash(t *testing.T) {
	salt := filepath.Join(t.TempDir(), "salt")
	if err := os.WriteFile(salt, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := NewBus(Options{})
	if h, ok := b.AccountHash("alice"); ok || h != "" {
		t.Errorf("without hash_accounts: %q", h)
	}
	cfg := config.Default().Events
	cfg.Stdout.Enabled = false
	cfg.HashAccounts, cfg.SaltFile = true, salt
	if err := b.Configure(cfg, ConfigureOptions{}); err != nil {
		t.Fatal(err)
	}
	r := b.Wrap(Event{Event: BindOK, Account: "alice"})
	if h, ok := b.AccountHash("alice"); !ok || h == "" || h != r.AccountHash || r.Account != "" {
		t.Errorf("hash %q, the record %+v", h, r)
	}
	if _, ok := (*Bus)(nil).AccountHash("alice"); ok {
		t.Error("no bus has a hash")
	}
}

// TestBus_Configure_SaltFile: a file that cannot be the salt is refused
// and the rules of before stay.
func TestBus_Configure_SaltFile(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, make([]byte, maxSaltFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	b := NewBus(Options{})
	cfg := config.Default().Events
	cfg.Stdout.Enabled = false
	cfg.HashAccounts = true
	for file, want := range map[string]string{dir: "not a regular file", large: "larger than", filepath.Join(dir, "missing"): "no such file"} {
		cfg.SaltFile = file
		if err := b.Configure(cfg, ConfigureOptions{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", file, err, want)
		}
		if _, ok := b.AccountHash("alice"); ok {
			t.Errorf("%s: the rules changed", file)
		}
	}
}

// TestCheckFile: the console names only a new file, an empty one or a file
// of events.
func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := file("events.jsonl", `{"schema":"`+SchemaID+`","seq":1}`+"\n")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		good:                         "",
		file("empty", ""):            "",
		filepath.Join(dir, "absent"): "",
		file("other", "root:x:0:0:root:/root:/bin/sh and more of the same kind\n"): "not a file of events",
		file("short", `{"schema"`): "not a file of events",
		link:                       "not a regular file",
		dir:                        "not a regular file",
		filepath.Join(good, "x"):   "events:",
	} {
		err := CheckFile(path)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
}

// TestBus_Configure_FirstSinks: an event sent while the core starts, before
// the sinks are connected, reaches them once; the sinks of a later
// configuration get only what comes after it.
func TestBus_Configure_FirstSinks(t *testing.T) {
	b := NewBus(Options{})
	b.Emit(Event{Event: BreachedListUpdated})
	cfg := config.Default().Events
	none := cfg
	none.Stdout.Enabled = false
	var first, second bytes.Buffer
	for _, step := range []struct {
		cfg config.Events
		out *bytes.Buffer
	}{{none, nil}, {cfg, &first}, {cfg, &second}} {
		if err := b.Configure(step.cfg, ConfigureOptions{Stdout: step.out}); err != nil {
			t.Fatal(err)
		}
		b.Emit(Event{Event: BindOK})
		b.Flush()
	}
	b.Close()
	for _, tc := range []struct {
		name         string
		out          string
		early, binds int
	}{{"the first", first.String(), 1, 2}, {"the next", second.String(), 0, 1}} {
		if n := strings.Count(tc.out, `"event":"`+BreachedListUpdated+`"`); n != tc.early {
			t.Errorf("%s sink: the event of the start %d times, want %d", tc.name, n, tc.early)
		}
		if n := strings.Count(tc.out, `"event":"`+BindOK+`"`); n != tc.binds {
			t.Errorf("%s sink: %d sign-ins, want %d", tc.name, n, tc.binds)
		}
	}
}
