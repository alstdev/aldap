//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// openPTY opens a pseudo-terminal pair with the standard library only:
// the master the test types into and reads the screen from, and the
// terminal the prompt reads.
func openPTY(t *testing.T) (master, tty *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	rc, err := m.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n uint32
	var ioErr error
	if err := rc.Control(func(fd uintptr) {
		var unlock int32
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); e != 0 {
			ioErr = e
			return
		}
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); e != 0 {
			ioErr = e
		}
	}); err != nil || ioErr != nil {
		t.Fatalf("pseudo-terminal: %v %v", err, ioErr)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return m, s
}

// termState reads the settings of a terminal.
func termState(t *testing.T, f *os.File) syscall.Termios {
	t.Helper()
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var tio syscall.Termios
	var ioErr error
	if err := rc.Control(func(fd uintptr) {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&tio))); e != 0 {
			ioErr = e
		}
	}); err != nil || ioErr != nil {
		t.Fatalf("termios: %v %v", err, ioErr)
	}
	return tio
}

// screen collects everything the terminal shows.
type screen struct {
	mu  sync.Mutex
	buf strings.Builder
}

func watchScreen(master *os.File) *screen {
	s := &screen{}
	go func() {
		b := make([]byte, 256)
		for {
			n, err := master.Read(b)
			s.mu.Lock()
			s.buf.Write(b[:n])
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *screen) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// wait waits until the screen shows want.
func (s *screen) wait(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(s.text(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("the screen does not show %q: %q", want, s.text())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestReadSecret_Terminal is TESTING.md 261: on a real terminal the typed
// password is neither shown nor masked, the input can be edited, Ctrl+C,
// Ctrl+D and the end of the context abort, and every way out restores
// the terminal: the echo that the check of the screen relies on works
// again afterwards.
func TestReadSecret_Terminal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		typed  string
		cancel bool
		want   string
		abort  bool
	}{
		{name: "enter", typed: adminTestPassword + "\r", want: adminTestPassword},
		{name: "backspace", typed: adminTestPassword + "x\x7f\r", want: adminTestPassword},
		{name: "ctrl_c", typed: adminTestPassword[:6] + "\x03", abort: true},
		{name: "ctrl_d_empty", typed: "\x04", abort: true},
		{name: "context_end", typed: adminTestPassword[:6], cancel: true, abort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, tty := openPTY(t)
			before := termState(t, tty)
			scr := watchScreen(master)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type result struct {
				line string
				err  error
			}
			done := make(chan result, 1)
			go func() {
				l, err := readSecret(ctx, tty, "Password: ", tty)
				done <- result{l, err}
			}()
			scr.wait(t, "Password: ")
			if _, err := master.WriteString(tc.typed); err != nil {
				t.Fatal(err)
			}
			if tc.cancel {
				time.Sleep(50 * time.Millisecond)
				cancel()
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the prompt did not return")
			}
			var ab abortedError
			switch {
			case tc.abort && !errors.As(r.err, &ab):
				t.Errorf("err %v, want aborted", r.err)
			case !tc.abort && (r.err != nil || r.line != tc.want):
				t.Errorf("line %q, err %v; want %q", r.line, r.err, tc.want)
			}
			if after := termState(t, tty); after != before {
				t.Errorf("the terminal is not restored:\nbefore %+v\nafter  %+v", before, after)
			}
			// The echo works again: the screen shows what is typed now.
			if _, err := master.WriteString("echo-back\r"); err != nil {
				t.Fatal(err)
			}
			scr.wait(t, "echo-back")
			if shown := scr.text(); strings.Contains(shown, adminTestPassword[:6]) || strings.Contains(shown, "*") {
				t.Errorf("the screen shows the input: %q", shown)
			}
		})
	}
}

// TestReadSecret_NotTerminal: a file that is not a terminal is refused
// without reading it.
func TestReadSecret_NotTerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(adminTestPassword + "\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if l, err := readSecret(context.Background(), f, "Password: ", &out); !errors.Is(err, errPasswordRead) || l != "" {
		t.Errorf("line %q, err %v", l, err)
	}
	if out.Len() != 0 {
		t.Errorf("output %q", out.String())
	}
}
