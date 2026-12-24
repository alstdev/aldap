package main

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

// The volumes of the machine that runs the tests do not decide their
// results: a test that needs a full volume sets its own.
func init() {
	diskFreeOf = func(string) (float64, uint64, error) { return 50, 1, nil }
}

// volumes are the free space of the directories of a test.
type volumes struct {
	mu   sync.Mutex
	free map[string]float64
	ids  map[string]uint64
	hang map[string]chan struct{}
}

func (v *volumes) set(dir string, volume uint64, free float64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.free[dir], v.ids[dir] = free, volume
}

func (v *volumes) read(dir string) (free float64, volume uint64, err error) {
	v.mu.Lock()
	hang := v.hang[dir]
	free, ok := v.free[dir]
	volume = v.ids[dir]
	v.mu.Unlock()
	if hang != nil {
		<-hang
	}
	if !ok {
		return 0, 0, errors.New("no such directory")
	}
	return free, volume, nil
}

type eventList struct {
	mu   sync.Mutex
	list []events.Event
}

func (l *eventList) Emit(e events.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, e)
}

func (l *eventList) take() []events.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.list
	l.list = nil
	return out
}

func newVolumes(t *testing.T) (*volumes, *diskWatch, *eventList) {
	t.Helper()
	v := &volumes{free: map[string]float64{}, ids: map[string]uint64{}, hang: map[string]chan struct{}{}}
	sink := &eventList{}
	w := newDiskWatch(sink, slog.New(slog.DiscardHandler))
	w.free = v.read
	return v, w, sink
}

// TestDiskWatch covers TESTING.md 447: an alert and disk_low below the
// limit, disk_ok and no alert at it; directories on one volume give one
// alert; a volume that cannot be read gives none.
func TestDiskWatch(t *testing.T) {
	v, w, sink := newVolumes(t)
	dirs := []watchedDir{{volumeStore, "/s"}, {volumeBackup, "/b"}, {volumeEvents, "/e"}}
	ctx := context.Background()
	names := func() string {
		out := ""
		for _, a := range w.alerts() {
			out += a.Object + " "
		}
		return strings.TrimSpace(out)
	}
	round := func(what, alerts string, sent ...string) {
		t.Helper()
		w.check(ctx, dirs, 10)
		if got := names(); got != alerts {
			t.Errorf("%s: alerts %q, want %q", what, got, alerts)
		}
		list := sink.take()
		got := make([]string, 0, len(list))
		for _, e := range list {
			got = append(got, e.Event+" "+e.Data["volume"].(string)+" "+e.Level)
			if len(e.Data) != 2 {
				t.Errorf("%s: data %v", what, e.Data)
			}
		}
		if !slices.Equal(got, sent) {
			t.Errorf("%s: events %q, want %q", what, got, sent)
		}
	}
	v.set("/s", 1, 40)
	v.set("/b", 1, 40)
	v.set("/e", 2, 10)
	round("enough", "")
	v.set("/e", 2, 9.9)
	round("the events run out", "events", "disk_low events medium")
	round("the same again", "events")
	v.set("/s", 1, 3)
	v.set("/b", 1, 3)
	round("a shared volume", "store events", "disk_low store medium")
	if a := w.alerts()[0]; a.FreePercent == nil || *a.FreePercent != 3 || a.Since.IsZero() {
		t.Errorf("alert = %+v", a)
	}
	v.mu.Lock()
	delete(v.free, "/e")
	v.mu.Unlock()
	round("a volume that cannot be read", "store")
	v.set("/e", 2, 60)
	round("read again", "store", "disk_ok events low")
	v.set("/s", 1, 10)
	v.set("/b", 1, 10)
	round("enough again", "", "disk_ok store low")
}

// TestDiskWatch_Hangs: a volume that does not answer holds up neither the
// other volumes nor the server, and is asked once.
func TestDiskWatch_Hangs(t *testing.T) {
	v, w, _ := newVolumes(t)
	v.set("/s", 1, 3)
	v.set("/b", 2, 3)
	release := make(chan struct{})
	v.hang["/b"] = release
	dirs := []watchedDir{{volumeStore, "/s"}, {volumeBackup, "/b"}}
	// The end of the context stands for the end of the wait.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.check(ctx, dirs, 10); close(done) }()
	waitFor(t, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.busy["/b"] && !w.busy["/s"] })
	if got := w.alerts(); len(got) != 0 {
		t.Errorf("alerts while the round waits: %+v", got)
	}
	cancel()
	<-done
	w.check(context.Background(), dirs, 10)
	if got := w.alerts(); len(got) != 1 || got[0].Object != volumeStore {
		t.Errorf("alerts = %+v, want the store only", got)
	}
	close(release)
	waitFor(t, func() bool { w.mu.Lock(); defer w.mu.Unlock(); return !w.busy["/b"] })
	v.mu.Lock()
	delete(v.hang, "/b")
	v.mu.Unlock()
	w.check(context.Background(), dirs, 10)
	if got := w.alerts(); len(got) != 2 {
		t.Errorf("alerts after the volume answers: %+v", got)
	}
}

func TestWatchedDirs(t *testing.T) {
	cfg := config.Default()
	if got := watchedDirs(cfg); len(got) != 0 {
		t.Errorf("nothing is written: %+v", got)
	}
	cfg.Store.Dir, cfg.Store.Backup.Dir = "/var/lib/aldap", "/copies"
	cfg.Events.File.Enabled, cfg.Events.File.Path = true, "/var/log/aldap/events.jsonl"
	want := []watchedDir{{volumeStore, "/var/lib/aldap"}, {volumeBackup, "/copies"}, {volumeEvents, "/var/log/aldap"}}
	if got := watchedDirs(cfg); !slices.Equal(got, want) {
		t.Errorf("dirs = %+v, want %+v", got, want)
	}
}

// TestDiskFree reads the volume of the machine: a share of it, or no
// answer, never a guess.
func TestDiskFree(t *testing.T) {
	free, _, err := diskFree(t.TempDir())
	if err == nil && (free < 0 || free > 100) {
		t.Errorf("free = %v", free)
	}
	if _, _, err := diskFree(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a directory that does not exist has free space")
	}
}

// TestAlerts_EveryCause: every cause of the list can be found.
func TestAlerts_EveryCause(t *testing.T) {
	for _, cause := range api.AlertCauses {
		if alertCauses[cause] == nil {
			t.Errorf("nothing finds the alert %s", cause)
		}
	}
	if len(alertCauses) != len(api.AlertCauses) {
		t.Errorf("%d causes are found, %d are listed", len(alertCauses), len(api.AlertCauses))
	}
}
