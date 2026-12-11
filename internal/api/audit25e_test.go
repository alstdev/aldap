package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// slowBackupVault writes its backup in parts with a pause between them, as
// a large store does over a slow link: each part is written well within the
// server's write timeout, the whole copy is not.
type slowBackupVault struct {
	*fakeVault
	parts int
	size  int
	pause time.Duration
}

func (v *slowBackupVault) StoreBackup(ctx context.Context, w io.Writer) error {
	part := bytes.Repeat([]byte{'x'}, v.size)
	for i := range v.parts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(v.pause):
			}
		}
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}

// TestAudit25e_StoreBackup_LongerThanWriteTimeout: a backup that takes longer
// than the server's write timeout arrives whole while the client keeps
// reading it (finding E-12). The timeout bounds each write, not the copy.
func TestAudit25e_StoreBackup_LongerThanWriteTimeout(t *testing.T) {
	t.Parallel()
	e, fv := newVaultEnv(t)
	v := &slowBackupVault{fakeVault: fv, parts: 5, size: 64 << 10, pause: 200 * time.Millisecond}
	e.s.o.Vault = v
	srv := httptest.NewUnstartedServer(e.api)
	srv.Config.WriteTimeout = 500 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/v1/store/backup", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokAdmin)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("backup request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if want := v.parts * v.size; err != nil || len(body) != want {
		t.Fatalf("a backup longer than the write timeout was cut: %d of %d bytes: %v", len(body), want, err)
	}
}
