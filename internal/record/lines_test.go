package record

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testLine = `{"ts":"2026-07-01T10:00:00Z","base":"dc=aldap","scope":"sub","filter":"(uid=a)"}`

// TestAudit38_CheckFile: only a missing, an empty or a recorded file is
// one a recording may use.
func TestAudit38_CheckFile(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		text string
		want error
	}{
		"empty":         {"", nil},
		"recording":     {testLine + "\n", nil},
		"configuration": {"[server]\nbind_password = \"x\"\n", ErrNotRecording},
		"other JSON":    {`{"ts":"2026-07-01T10:00:00Z","event":"bind_ok"}` + "\n", ErrNotRecording},
		"long line":     {strings.Repeat("a", MaxLine+10), ErrNotRecording},
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(p, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckFile(p); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckFile(filepath.Join(dir, "missing")); err != nil {
		t.Errorf("missing: %v", err)
	}
	if err := CheckFile(dir); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "recording"), link); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(link); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a link: %v", err)
	}
}

// TestAudit38_Lines: only whole lines of a recording leave a file, and
// reading may start anywhere.
func TestAudit38_Lines(t *testing.T) {
	other := strings.ReplaceAll(testLine, "uid=a", "uid=bb")
	file := testLine + "\n" + other + "\n" + "bind_password = \"x\"\n" + strings.Repeat("z", MaxLine+10) + "\n" + testLine + "\n" + `{"ts":"2026-07`
	l, err := NewLines(strings.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	want := testLine + "\n" + other + "\n" + testLine + "\n"
	got, err := io.ReadAll(l)
	if err != nil || string(got) != want || l.Size() != int64(len(want)) {
		t.Fatalf("%v, size %d of %d:\n%s", err, l.Size(), len(want), got)
	}
	for _, from := range []int64{0, 5, int64(len(testLine)) + 1, int64(len(want)) - 3, int64(len(want))} {
		if at, err := l.Seek(from, io.SeekStart); err != nil || at != from {
			t.Fatalf("seek %d: %d %v", from, at, err)
		}
		if got, err := io.ReadAll(l); err != nil || string(got) != want[from:] {
			t.Errorf("from %d: %v %q", from, err, got)
		}
	}
	if at, err := l.Seek(-2, io.SeekEnd); err != nil || at != int64(len(want))-2 {
		t.Errorf("from the end: %d %v", at, err)
	}
	if _, err := l.Seek(-1, io.SeekStart); err == nil {
		t.Error("a place before the start is accepted")
	}
}
