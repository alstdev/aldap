package chain

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestLines: lines are added after what is there; a line whose write broke
// off stays and does not count; a file that is no plain file, is too large
// or lies in no directory is refused.
func TestLines(t *testing.T) {
	t.Parallel()
	const name = "some.list"
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	read := func(create bool) ([]string, *Lines, error) {
		var got []string
		l, err := OpenLines(dir, name, 200, create, func(s string) { got = append(got, s) })
		return got, l, err
	}
	if _, _, err := read(false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	if _, err := OpenLines(filepath.Join(dir, "gone"), name, 200, false, nil); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no directory: %v", err)
	}
	add := func(lines string) {
		t.Helper()
		_, l, err := read(true)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.Add(lines); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(l.Close(), l.Close()); err != nil {
			t.Fatal(err)
		}
	}
	add("one\ntwo\n")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("thr"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got, _, err := read(false); err != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("a broken line: %q %v", got, err)
	}
	add("four\n")
	if got, _, err := read(false); err != nil || !slices.Equal(got, []string{"one", "two", "four"}) {
		t.Errorf("after a broken line: %q %v", got, err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "one\ntwo\nthr !\nfour\n" {
		t.Errorf("the file: %q %v", raw, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode: %v %v", fi, err)
	}
	add(strings.Repeat("x", 200) + "\n")
	if _, _, err := read(true); err == nil {
		t.Error("a file over the limit was read")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := read(true); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a link: %v", err)
	}
	dir = path + ".old"
	if _, _, err := read(false); err == nil {
		t.Error("a file taken for a directory")
	}
}
