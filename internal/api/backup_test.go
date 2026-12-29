package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// heldVault holds its first copy until free is closed.
type heldVault struct {
	*fakeVault
	started, free chan struct{}
}

func (v *heldVault) StoreBackup(ctx context.Context, w io.Writer) error {
	close(v.started)
	select {
	case <-v.free:
	case <-ctx.Done():
	}
	return v.fakeVault.StoreBackup(ctx, w)
}

// TestStoreBackup_OneAtATime: while one copy is downloaded, another is
// refused; the next one is served after it.
func TestStoreBackup_OneAtATime(t *testing.T) {
	t.Parallel()
	e, fv := newVaultEnv(t)
	fv.backupOK = true
	v := &heldVault{fakeVault: fv, started: make(chan struct{}), free: make(chan struct{})}
	e.s.o.Vault = v
	first := make(chan int, 1)
	go func() { first <- e.do(http.MethodGet, "/v1/store/backup", tokAdmin, "").Code }()
	<-v.started
	if r := e.do(http.MethodGet, "/v1/store/backup", tokAdmin, ""); r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), `"backup_running"`) {
		t.Errorf("a second copy: %d %s", r.Code, r.Body)
	}
	close(v.free)
	if code := <-first; code != http.StatusOK {
		t.Errorf("the first copy: %d", code)
	}
	e.s.o.Vault = fv
	if r := e.do(http.MethodGet, "/v1/store/backup", tokAdmin, ""); r.Code != http.StatusOK || r.Body.String() != "tar-bytes" {
		t.Errorf("a copy after it: %d %s", r.Code, r.Body)
	}
}

// TestStoreBackup_FailsBeforeFirstByte: a copy that could not be made is an
// error, not an empty archive.
func TestStoreBackup_FailsBeforeFirstByte(t *testing.T) {
	t.Parallel()
	e, fv := newVaultEnv(t)
	fv.backupOK = false
	r := e.do(http.MethodGet, "/v1/store/backup", tokAdmin, "")
	if r.Code != http.StatusServiceUnavailable || r.Header().Get("Content-Disposition") != "" || !strings.HasPrefix(r.Header().Get("Content-Type"), "application/json") {
		t.Errorf("%d %v %s", r.Code, r.Header(), r.Body)
	}
	if strings.Contains(r.Body.String(), "disk gone") {
		t.Errorf("the answer tells what the server saw: %s", r.Body)
	}
}

// TestBackupWriter_WholeTime: a client that keeps reading, but slower than
// the whole time of a copy allows, is cut off.
func TestBackupWriter_WholeTime(t *testing.T) {
	t.Parallel()
	got := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := newBackupWriter(w, r, 300*time.Millisecond, func() bool { return true })
		for {
			if _, err := b.Write([]byte("x")); err != nil {
				got <- err
				return
			}
			if err := http.NewResponseController(w).Flush(); err != nil {
				got <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}))
	srv.Config.WriteTimeout = 10 * time.Second
	srv.Start()
	t.Cleanup(srv.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	select {
	case err := <-got:
		if !strings.Contains(err.Error(), "in time") {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the copy has no bound")
	}
}
