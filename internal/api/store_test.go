package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/privacy"
)

// fakeVault records the block calls.
type fakeVault struct {
	mu       sync.Mutex
	status   StoreStatus
	blocks   []Block
	setErr   error
	unlock   error
	lastBy   string
	lastSrc  string
	lastReq  BlockRequest
	removed  []string
	backupOK bool
	// caller is who took the last copy.
	caller  privacy.Actor
	users   []User
	userErr error
	// panelRoles names the accounts with a role in the panel.
	panelRoles map[string]bool
	reset      []string
	revoked    []string
	// apps are the passwords of applications by account.
	apps map[string][]UserAppPassword
	// viewed lists the cards of the own directory viewed.
	viewed []string
	// copyErr refuses a copy at once; copies counts them.
	copyErr error
	copies  int
}

func (f *fakeVault) Users(context.Context) ([]User, error) { return f.users, f.userErr }

func (f *fakeVault) User(_ context.Context, account string) (User, error) {
	if f.userErr != nil {
		return User{}, f.userErr
	}
	for _, u := range f.users {
		if u.Account == account {
			return u, nil
		}
	}
	return User{}, fmt.Errorf("account %q: %w", account, ErrNotFound)
}

func (f *fakeVault) UserLink(ctx context.Context, account, by string) (UserLink, error) {
	u, err := f.User(ctx, account)
	if err != nil {
		return UserLink{}, err
	}
	if f.panelRoles[u.Account] {
		return UserLink{}, fmt.Errorf("%w: account %q has a role in the admin panel", ErrForbidden, account)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	return UserLink{Account: u.Account, Code: "0123-4567-89AB", Purpose: "password", Expires: time.Date(2026, 10, 23, 12, 30, 0, 0, time.UTC)}, nil
}

func (f *fakeVault) UserTOTPLink(ctx context.Context, account, by string) (UserLink, error) {
	u, err := f.User(ctx, account)
	switch {
	case err != nil:
		return UserLink{}, err
	case f.panelRoles[u.Account]:
		return UserLink{}, fmt.Errorf("%w: account %q has a role in the admin panel", ErrForbidden, account)
	case u.TOTP:
		return UserLink{}, fmt.Errorf("%w: 2FA of account %q is connected; reset it first", ErrExists, account)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	return UserLink{Account: u.Account, Code: "0123-4567-89AB", Purpose: "totp", Expires: time.Date(2026, 10, 23, 12, 30, 0, 0, time.UTC)}, nil
}

func (f *fakeVault) UserTOTPLinkRevoke(ctx context.Context, account, by string) error {
	u, err := f.User(ctx, account)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	f.revoked = append(f.revoked, "totp:"+u.Account)
	return nil
}

func (f *fakeVault) UserPasswordRemove(ctx context.Context, account, by string) error {
	u, err := f.User(ctx, account)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	f.reset = append(f.reset, "password:"+u.Account)
	return nil
}

func (f *fakeVault) UserTOTPReset(ctx context.Context, account, by string) error {
	u, err := f.User(ctx, account)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	f.reset = append(f.reset, u.Account)
	return nil
}

func (f *fakeVault) UserAppPasswords(ctx context.Context, account string) ([]UserAppPassword, error) {
	u, err := f.User(ctx, account)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.apps[u.Account], nil
}

// UserRequireChange notes the call in revoked as require:<account>/<kind>/<profile>.
func (f *fakeVault) UserRequireChange(ctx context.Context, account, kind, profile, by string) error {
	u, err := f.User(ctx, account)
	if err != nil {
		return err
	}
	if kind == "" {
		return fmt.Errorf("%w: kind", ErrBadRequest)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	f.revoked = append(f.revoked, "require:"+u.Account+"/"+kind+"/"+profile)
	return nil
}

func (f *fakeVault) UserAppPasswordRevoke(ctx context.Context, account, profile, by string) (int, error) {
	u, err := f.User(ctx, account)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	var kept []UserAppPassword
	for _, a := range f.apps[u.Account] {
		if profile != "" && a.Profile != profile {
			kept = append(kept, a)
		}
	}
	n := len(f.apps[u.Account]) - len(kept)
	if n == 0 && profile != "" {
		return 0, fmt.Errorf("password of %q: %w", profile, ErrNotFound)
	}
	if f.apps == nil {
		f.apps = map[string][]UserAppPassword{}
	}
	f.apps[u.Account] = kept
	return n, nil
}

func (f *fakeVault) UserLinkRevoke(ctx context.Context, account, by string) error {
	u, err := f.User(ctx, account)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = by
	f.revoked = append(f.revoked, u.Account)
	return nil
}

func (f *fakeVault) StoreStatus() StoreStatus { return f.status }

func (f *fakeVault) StoreUnlock(context.Context) (StoreStatus, error) {
	if f.unlock != nil {
		return f.status, f.unlock
	}
	f.status.State, f.status.Reason = StoreUnlocked, ""
	return f.status, nil
}

func (f *fakeVault) StoreBackup(ctx context.Context, w io.Writer) error {
	f.caller = privacy.ActorOf(ctx)
	if !f.backupOK {
		return errors.New("disk gone")
	}
	_, err := io.WriteString(w, "tar-bytes")
	return err
}

func (f *fakeVault) BackupNow(context.Context) (BackupCopy, error) {
	if f.copyErr != nil {
		return BackupCopy{}, f.copyErr
	}
	f.copies++
	return BackupCopy{File: "aldap-store-20261220T090000Z.tar", Taken: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC), Bytes: 4096}, nil
}

func (f *fakeVault) Blocks() ([]Block, error) {
	if f.status.State == StoreLocked {
		return nil, ErrStoreLocked
	}
	return f.blocks, nil
}

func (f *fakeVault) BlockSet(_ context.Context, req BlockRequest, by, source, _ string) (Block, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastReq, f.lastBy, f.lastSrc = req, by, source
	if f.setErr != nil {
		return Block{}, f.setErr
	}
	b := Block{Account: req.Account, Key: "k1", Reason: req.Reason, By: by, Source: source, Created: time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC), Until: req.Until}
	f.blocks = append(f.blocks, b)
	return b, nil
}

func (f *fakeVault) BlockRemove(_ context.Context, account, by, source, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy, f.lastSrc = by, source
	for i, b := range f.blocks {
		if b.Account == account {
			f.blocks = append(f.blocks[:i], f.blocks[i+1:]...)
			f.removed = append(f.removed, account)
			return nil
		}
	}
	if account == "renamed" {
		return fmt.Errorf("%w: k1 (set 2026-12-01)", ErrByKey)
	}
	return fmt.Errorf("block %q: %w", account, ErrNotFound)
}

func newVaultEnv(t *testing.T) (*env, *fakeVault) {
	t.Helper()
	e := newEnv(t, nil)
	v := &fakeVault{status: StoreStatus{Mode: "vault", Configured: true, State: StoreUnlocked, Half2: "file", Schema: 1}, backupOK: true}
	e.s.o.Vault, e.s.o.Logs = v, v
	return e, v
}

func TestBlocks_CreateListDelete(t *testing.T) {
	e, v := newVaultEnv(t)
	w := e.do("POST", "/v1/blocks", tokLocksW, `{"account":" alice ","reason":"left","until":"2026-11-01T00:00:00Z"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	b := decode[Block](t, w)
	if b.Account != "alice" || b.Until == nil || v.lastBy != "t-"+ScopeLocksWrite || v.lastSrc != BlockSourceAPI {
		t.Fatalf("block %+v by %s source %s", b, v.lastBy, v.lastSrc)
	}
	if w := e.do("GET", "/v1/blocks", tokLocksR, ""); w.Code != http.StatusOK || len(decode[[]Block](t, w)) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	// IPC is aldapctl on the host.
	r := httptest.NewRequestWithContext(context.Background(), "DELETE", "/v1/blocks/alice", nil)
	rec := httptest.NewRecorder()
	e.ipc.ServeHTTP(rec, r)
	if rec.Code != http.StatusNoContent || v.lastSrc != BlockSourceCLI || v.lastBy != "ipc" {
		t.Fatalf("delete over IPC: %d by %s source %s", rec.Code, v.lastBy, v.lastSrc)
	}
	if w := e.do("DELETE", "/v1/blocks/alice", tokLocksW, ""); w.Code != http.StatusNotFound {
		t.Fatalf("second delete: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/blocks/renamed", tokLocksW, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"by_key"`) || !strings.Contains(w.Body.String(), "k1 (set") {
		t.Fatalf("a name only a block shows: %d %s", w.Code, w.Body)
	}
	if got := e.records("api_call"); len(got) < 3 {
		t.Fatalf("api_call events: %d", len(got))
	}
}

// TestBlocks_Scope is TESTING.md 62: changing blocks needs locks:write.
func TestBlocks_Scope(t *testing.T) {
	e, v := newVaultEnv(t)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/blocks", `{"account":"alice","reason":"r"}`},
		{"DELETE", "/v1/blocks/alice", ""},
	} {
		if w := e.do(c.method, c.path, tokLocksR, c.body); w.Code != http.StatusForbidden {
			t.Errorf("%s %s with locks:read: %d", c.method, c.path, w.Code)
		}
	}
	if v.lastBy != "" {
		t.Fatalf("a refused request reached the store (by %q)", v.lastBy)
	}
	for _, path := range []string{"/v1/store/unlock", "/v1/store/backup"} {
		method := "POST"
		if path == "/v1/store/backup" {
			method = "GET"
		}
		if w := e.do(method, path, tokLocksW, ""); w.Code != http.StatusForbidden {
			t.Errorf("%s %s without admin: %d", method, path, w.Code)
		}
	}
}

func TestBlocks_Errors(t *testing.T) {
	e, v := newVaultEnv(t)
	for _, c := range []struct {
		body string
		err  error
		code int
		want string
	}{
		{`{"account":"","reason":"r"}`, nil, http.StatusBadRequest, "bad_request"},
		{`{"account":"` + strings.Repeat("a", 513) + `","reason":"r"}`, nil, http.StatusBadRequest, "bad_request"},
		{`{"account":"a","reason":"r","extra":1}`, nil, http.StatusBadRequest, "bad_request"},
		{`{"account":"a","reason":"r"}`, ErrExists, http.StatusConflict, "exists"},
		{`{"account":"a","reason":"r"}`, ErrAmbiguous, http.StatusConflict, "ambiguous"},
		{`{"account":"a","reason":"r"}`, ErrNotFound, http.StatusNotFound, "not_found"},
		{`{"account":"a","reason":"r"}`, ErrUnavailable, http.StatusServiceUnavailable, "unavailable"},
		{`{"account":"a","reason":"r"}`, ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
		{`{"account":"a","reason":""}`, fmt.Errorf("%w: a reason is required", ErrBadRequest), http.StatusBadRequest, "bad_request"},
	} {
		v.setErr = c.err
		w := e.do("POST", "/v1/blocks", tokAdmin, c.body)
		if w.Code != c.code || decode[apiError](t, w).Code != c.want {
			t.Errorf("%s / %v: %d %s", c.body, c.err, w.Code, w.Body.String())
		}
	}
	v.status.State = StoreLocked
	if w := e.do("GET", "/v1/blocks", tokLocksR, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("list while locked: %d", w.Code)
	}
}

func TestStore_StatusUnlockBackup(t *testing.T) {
	// Without a Vault: GET /v1/store answers "none", the others 404.
	plain := newEnv(t, nil)
	if w := plain.do("GET", "/v1/store", tokStatus, ""); w.Code != http.StatusOK || decode[StoreStatus](t, w).State != StoreNone {
		t.Fatalf("no vault: %d %s", w.Code, w.Body.String())
	}
	for _, rt := range []struct{ method, path string }{{"POST", "/v1/store/unlock"}, {"GET", "/v1/store/backup"}, {"POST", "/v1/store/backup"}, {"GET", "/v1/blocks"}, {"DELETE", "/v1/blocks/a"}} {
		if w := plain.do(rt.method, rt.path, tokAdmin, ""); w.Code != http.StatusNotFound || decode[apiError](t, w).Code != "no_store" {
			t.Errorf("%s %s without store: %d", rt.method, rt.path, w.Code)
		}
	}

	e, v := newVaultEnv(t)
	v.status.State, v.status.Reason = StoreLocked, "keyholder_refused"
	st := decode[status](t, e.do("GET", "/v1/status", tokStatus, ""))
	if st.Mode != "vault" || st.Store != StoreLocked {
		t.Fatalf("status = %+v", st)
	}
	v.unlock = fmt.Errorf("%w: keyholder_refused", ErrUnavailable)
	if w := e.do("POST", "/v1/store/unlock", tokAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unlock refused: %d", w.Code)
	}
	v.unlock = nil
	if w := e.do("POST", "/v1/store/unlock", tokAdmin, ""); w.Code != http.StatusOK || decode[StoreStatus](t, w).State != StoreUnlocked {
		t.Fatalf("unlock: %d %s", w.Code, w.Body.String())
	}
	w := e.do("GET", "/v1/store/backup", tokAdmin, "")
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-tar" || w.Body.String() != "tar-bytes" ||
		!strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="aldap-store-`) {
		t.Fatalf("backup: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	if v.caller.By == "" || v.caller.Role != privacy.RoleAPI || v.caller.IP != remoteIP(request("GET", "/", "", "")) {
		t.Errorf("the copy went to %+v", v.caller)
	}
	v.backupOK = false
	if w := e.do("GET", "/v1/store/backup", tokAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed backup: %d %q", w.Code, w.Body.String())
	}
	v.status.Configured = false
	if w := e.do("GET", "/v1/store/backup", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("backup without store: %d", w.Code)
	}

	// A copy at once stays on the server: the answer names it only.
	if w := e.do("POST", "/v1/store/backup", tokStatus, ""); w.Code != http.StatusForbidden {
		t.Fatalf("copy now without admin: %d", w.Code)
	}
	w = e.do("POST", "/v1/store/backup", tokAdmin, "")
	if c := decode[BackupCopy](t, w); w.Code != http.StatusOK || c.File != "aldap-store-20261220T090000Z.tar" || c.Bytes != 4096 || v.copies != 1 {
		t.Fatalf("copy now: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		err  error
		code string
	}{{ErrNoBackupDir, "no_backup_dir"}, {ErrBackupRecent, "backup_recent"}} {
		v.copyErr = tc.err
		if w := e.do("POST", "/v1/store/backup", tokAdmin, ""); w.Code != http.StatusConflict || decode[apiError](t, w).Code != tc.code {
			t.Errorf("copy now refused: %d %s", w.Code, w.Body.String())
		}
	}
}

func (f *fakeVault) UserLog(_ context.Context, account string, offset, limit int) (PrivacyLog, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastBy = fmt.Sprintf("log %s %d %d", account, offset, limit)
	return PrivacyLog{Account: account, Total: 1, Entries: []privacy.LogEntry{{Action: privacy.ActView, Purpose: privacy.PurposeAccount}}}, f.userErr
}

func (f *fakeVault) CardViewed(_ context.Context, dirID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.viewed = append(f.viewed, dirID)
	return f.userErr
}

func (f *fakeVault) DiagnosticsPeople(_ context.Context, recs []events.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, len(recs))
	for i := range recs {
		names[i] = recs[i].Account
	}
	f.viewed = append(f.viewed, "bundle "+strings.Join(names, " "))
	return f.userErr
}

func (f *fakeVault) PrivacyLogState(context.Context) (LogSeals, error) {
	return LogSeals{State: SealNotSet}, f.userErr
}

func (f *fakeVault) VerifyPrivacyLog(context.Context) (LogCheck, error) {
	return LogCheck{OK: true, Entries: 3, Mismatches: []LogMismatch{}}, f.userErr
}
