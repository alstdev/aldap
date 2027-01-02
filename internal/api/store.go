package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"aldap/internal/events"
)

// Errors of a Vault; they select the HTTP status.
var (
	// ErrNoStore: the configuration has no [store].
	ErrNoStore = errors.New("the store is not configured")
	// ErrStoreLocked: the second key half has not been obtained yet.
	ErrStoreLocked = errors.New("the store is locked: the second key half has not been obtained")
	// ErrExists: the account is already blocked.
	ErrExists = errors.New("already exists")
	// ErrAmbiguous: the name matches several directory accounts.
	ErrAmbiguous = errors.New("the name matches several accounts")
	// ErrByKey: nobody blocked has the name now, and blocks show it: the
	// administrator names one of them by its key (SPEC §50.2, rule 7).
	ErrByKey = errors.New("the name alone does not say whose block it is")
	// ErrUnavailable: the directory or the Keyholder could not be reached
	// or refused.
	ErrUnavailable = errors.New("unavailable")
	// ErrServiceRefused: the directory refuses the service account of
	// ALDAP (SPEC §32.4); it is also ErrUnavailable.
	ErrServiceRefused = fmt.Errorf("%w: the directory refuses the service account of Insigno", ErrUnavailable)
	// ErrBadRequest: a field of the request is invalid.
	ErrBadRequest = errors.New("invalid request")
	// ErrForbidden: the caller may not do this to this account, e.g. a
	// password link for an account with a role in the panel without the
	// role admin (SPEC §18.5).
	ErrForbidden = errors.New("forbidden")
	// ErrAdminOnly is ErrForbidden because the caller is below the role
	// admin: the console reports it as admin_denied (SPEC §21.1).
	ErrAdminOnly = fmt.Errorf("%w for this role", ErrForbidden)
	// ErrNotAllowed: the configuration file does not let the console
	// change this (SPEC §32.11); the message names the key that would.
	ErrNotAllowed = errors.New("not allowed by the configuration file")
	// ErrNoBackupDir: a copy at once needs the scheduled copies
	// ([store.backup] dir).
	ErrNoBackupDir = errors.New("scheduled copies are off: set store.backup.dir")
	// ErrBackupRecent: the newest copy is younger than a minute.
	ErrBackupRecent = errors.New("a copy was taken less than a minute ago: wait a minute")
)

// BackupCopy is a copy of the store written into store.backup.dir at
// once (POST /v1/store/backup).
type BackupCopy struct {
	// File is the name of the copy in the directory.
	File  string    `json:"file"`
	Taken time.Time `json:"taken"`
	Bytes int64     `json:"bytes"`
}

// Vault is the store and the ALDAP blocks (SPEC §16, §17.4). It follows
// the running configuration; without [store] its methods return
// ErrNoStore (StoreStatus reports configured = false).
type Vault interface {
	StoreStatus() StoreStatus
	// StoreUnlock asks for the second key half once more.
	StoreUnlock(ctx context.Context) (StoreStatus, error)
	// StoreBackup writes a consistent copy of the store (tar).
	StoreBackup(ctx context.Context, w io.Writer) error
	// BackupNow writes a copy into store.backup.dir at once, next to the
	// scheduled ones (keep applies): ErrNoBackupDir without the
	// directory, ErrBackupRecent within a minute of the newest copy.
	BackupNow(ctx context.Context) (BackupCopy, error)
	Blocks() ([]Block, error)
	// BlockSet and BlockRemove act for role: only config.RoleAdmin touches
	// an account with a role in the console or a block of an administrator
	// (ErrAdminOnly).
	BlockSet(ctx context.Context, req BlockRequest, by, source, role string) (Block, error)
	BlockRemove(ctx context.Context, account, by, source, role string) error
	// Users lists the accounts of the directory copies (server.mode =
	// vault, or proxy with a profile that asks for a 2FA code) with their
	// access state, never a hash or a secret.
	Users(ctx context.Context) ([]User, error)
	// User finds one account by its name, UPN, DN or key.
	User(ctx context.Context, account string) (User, error)
	// UserLink creates the link for setting a password of an account;
	// the code is returned once.
	UserLink(ctx context.Context, account, by string) (UserLink, error)
	// UserLinkRevoke revokes the valid link of an account.
	UserLinkRevoke(ctx context.Context, account, by string) error
	// UserTOTPLink creates the link for connecting 2FA to an account that
	// signs in with the password of the directory (SPEC §35.4); the code
	// is returned once. UserTOTPLinkRevoke revokes the valid one.
	UserTOTPLink(ctx context.Context, account, by string) (UserLink, error)
	UserTOTPLinkRevoke(ctx context.Context, account, by string) error
	// UserTOTPReset disconnects the 2FA of an account.
	UserTOTPReset(ctx context.Context, account, by string) error
	// UserPasswordRemove removes the own password of an account: the
	// person signs in to the user page with the password of the directory
	// again (SPEC §35.7).
	UserPasswordRemove(ctx context.Context, account, by string) error
	// UserAppPasswords lists the passwords of applications of an account
	// (SPEC §31.5), never a password or a hash.
	UserAppPasswords(ctx context.Context, account string) ([]UserAppPassword, error)
	// UserAppPasswordRevoke revokes the password of the application of
	// profile, or every one with profile "", and returns how many.
	UserAppPasswordRevoke(ctx context.Context, account, profile, by string) (int, error)
	// UserRequireChange asks for a new password of kind (main, console,
	// app with profile) of an account before anything else (SPEC §31.9).
	UserRequireChange(ctx context.Context, account, kind, profile, by string) error
	// UserLog returns a page of the log of actions with personal data of
	// an account (SPEC §27.6).
	UserLog(ctx context.Context, account string, offset, limit int) (PrivacyLog, error)
	// CardViewed records a view of the card of a user of the own
	// directory in the log; with an error the card is not shown.
	CardViewed(ctx context.Context, dirID string) error
	// DiagnosticsPeople records an export of a diagnostic file in the log
	// of every person the events recs are about or name; with an error the
	// events are not handed out.
	DiagnosticsPeople(ctx context.Context, recs []events.Record) error
}

// StoreStatus is GET /v1/store: the state of the store, never a key.
type StoreStatus struct {
	// Mode is server.mode (proxy or vault).
	Mode       string `json:"mode"`
	Configured bool   `json:"configured"`
	// State is none, locked or unlocked.
	State string `json:"state"`
	// Reason says why the store is locked (store_locked event reason).
	Reason string `json:"reason,omitempty"`
	// Half2 is where the second key half comes from: file or keyholder.
	Half2  string `json:"half2,omitempty"`
	Schema int    `json:"schema,omitempty"`
	// Blocks counts the ALDAP blocks (readable while locked).
	Blocks int `json:"blocks"`
	// Admins counts the administrator selection ([web.admin] groups).
	Admins int `json:"admins"`
	// Backup is the state of the scheduled copies ([store.backup]);
	// omitted while they are off.
	Backup *StoreBackup `json:"backup,omitempty"`
}

// StoreBackup is the state of the scheduled copies of the store (SPEC
// §16.1), never the directory they are written to.
type StoreBackup struct {
	Every string `json:"every"`
	Keep  int    `json:"keep"`
	// Last is when the last successful copy was taken; omitted while
	// there is none.
	Last *time.Time `json:"last,omitempty"`
	// Stale: the last successful copy is older than twice every (with
	// none, twice every passed since the start).
	Stale bool `json:"stale"`
	// Failed is the store_backup_failed reason of the last run when it
	// failed after the last successful copy.
	Failed string `json:"failed,omitempty"`
	// Ahead counts the copies named with a time after the clock of the
	// server: they count as no copy and are not removed.
	Ahead int `json:"ahead,omitempty"`
}

// Store states.
const (
	StoreNone     = "none"
	StoreLocked   = "locked"
	StoreUnlocked = "unlocked"
)

// Block is one ALDAP block (docs/openapi.yaml Block).
type Block struct {
	Account  string     `json:"account"`
	Key      string     `json:"key"`
	DN       string     `json:"dn,omitempty"`
	Upstream string     `json:"upstream,omitempty"`
	Reason   string     `json:"reason"`
	By       string     `json:"by"`
	Source   string     `json:"source"`
	Created  time.Time  `json:"created"`
	Until    *time.Time `json:"until"`
	// AdminOnly: an administrator set it, so only one lifts it.
	AdminOnly bool `json:"admin_only,omitempty"`
}

// BlockRequest is the body of POST /v1/blocks.
type BlockRequest struct {
	Account string     `json:"account"`
	Reason  string     `json:"reason"`
	Until   *time.Time `json:"until"`
}

// Block sources (event data.source).
const (
	BlockSourceAPI = "api"
	BlockSourceCLI = "cli"
	// BlockSourcePanel: the admin panel.
	BlockSourcePanel = "panel"
)

// vaultError maps the Vault sentinels to HTTP answers.
func vaultError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNoStore):
		writeError(w, http.StatusNotFound, "no_store", err.Error())
	case errors.Is(err, ErrNotVault):
		writeError(w, http.StatusNotFound, "not_vault", err.Error())
	case errors.Is(err, ErrStoreLocked):
		writeError(w, http.StatusServiceUnavailable, "store_locked", err.Error())
	case errors.Is(err, ErrExists):
		writeError(w, http.StatusConflict, "exists", err.Error())
	case errors.Is(err, ErrAmbiguous):
		writeError(w, http.StatusConflict, "ambiguous", err.Error())
	case errors.Is(err, ErrByKey):
		writeError(w, http.StatusConflict, "by_key", err.Error())
	case errors.Is(err, ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
	case errors.Is(err, ErrBadRequest):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, ErrNotAllowed):
		writeError(w, http.StatusForbidden, "not_allowed", err.Error())
	case errors.Is(err, ErrNoBackupDir):
		writeError(w, http.StatusConflict, "no_backup_dir", err.Error())
	case errors.Is(err, ErrBackupRecent):
		writeError(w, http.StatusConflict, "backup_recent", err.Error())
	default:
		backendError(w, err)
	}
}

// roleError answers a refused change of a block or a lock. One an account
// with a role in the console, or what an administrator set, needs the scope
// admin for is reported like the console does.
func (s *Server) roleError(w http.ResponseWriter, r *http.Request, c *call, action, target string, err error) {
	if !errors.Is(err, ErrAdminOnly) {
		vaultError(w, err)
		return
	}
	s.o.Events.Emit(events.Event{Event: events.AdminDenied, Level: events.LevelMedium, ClientIP: c.ip,
		Data: map[string]any{"action": action, "target": target, "by": c.token}})
	s.deny(w, r, c, http.StatusForbidden, DeniedScope, err.Error())
}

func (s *Server) vault(w http.ResponseWriter) (Vault, bool) {
	if s.o.Vault == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.Vault, true
}

// blockSource names who changed a block: the IPC socket is aldapctl on
// the host, a token is an API client.
func blockSource(c *call) (by, source string) {
	if c.kind == kindIPC {
		return c.token, BlockSourceCLI
	}
	return c.token, BlockSourceAPI
}

func (s *Server) handleStore(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Vault == nil {
		writeJSON(w, http.StatusOK, StoreStatus{State: StoreNone})
		return
	}
	writeJSON(w, http.StatusOK, s.o.Vault.StoreStatus())
}

func (s *Server) handleStoreUnlock(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	st, err := v.StoreUnlock(r.Context())
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// handleStoreBackupNow writes a copy into store.backup.dir at once (SPEC
// §16.1, §33.3; aldapctl store backup-now). The copy stays on the server.
func (s *Server) handleStoreBackupNow(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	out, err := v.BackupNow(r.Context())
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleStoreBackup(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	if st := v.StoreStatus(); !st.Configured {
		vaultError(w, ErrNoStore)
		return
	}
	// Each copy takes the size of the store on its disk while it is read.
	if !s.copying.TryLock() {
		writeError(w, http.StatusConflict, "backup_running", "another copy of the store is being downloaded: wait until it ends")
		return
	}
	defer s.copying.Unlock()
	name := "aldap-store-" + s.o.Now().UTC().Format("20060102T150405Z") + ".tar"
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	out := newBackupWriter(w, r, backupTimeout, func() bool { return s.admitted(c) })
	if err := v.StoreBackup(r.Context(), out); err != nil {
		s.log.Error("store backup failed", "err", err)
		if out.wrote {
			return // the client sees a short archive, the log says why
		}
		w.Header().Del("Content-Disposition")
		vaultError(w, fmt.Errorf("%w: the copy of the store failed: the log says why", ErrUnavailable))
	}
}

// backupTimeout bounds the download of one copy of the store.
const backupTimeout = time.Hour

// backupWriter applies the server's write timeout to each write of a backup
// rather than to the whole response: a large store takes longer to copy
// than the timeout, while a client that stops reading is cut off. The
// whole response has a bound of its own, so that a client that reads a
// byte at a time is cut off too.
type backupWriter struct {
	w       io.Writer
	rc      *http.ResponseController
	timeout time.Duration
	until   time.Time
	wrote   bool
	// admitted tells whether the settings in force still admit the call.
	admitted func() bool
}

func newBackupWriter(w http.ResponseWriter, r *http.Request, total time.Duration, admitted func() bool) *backupWriter {
	b := &backupWriter{w: w, until: time.Now().Add(total), admitted: admitted}
	if hs, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok {
		b.timeout = hs.WriteTimeout
	}
	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(b.until); err == nil {
		b.rc = rc
	} // else http.ErrNotSupported: the server's deadline stays; a closed connection fails on the first write
	return b
}

func (b *backupWriter) Write(p []byte) (int, error) {
	now := time.Now()
	if !now.Before(b.until) {
		return 0, errors.New("the copy was not read in time")
	}
	if !b.admitted() {
		if b.rc != nil {
			// The connection breaks off: a short copy does not look whole.
			_ = b.rc.SetWriteDeadline(time.Unix(1, 0)) //nolint:errcheck // nothing more is written either way
		}
		return 0, errors.New("the token of the call was taken away")
	}
	if b.rc != nil {
		next := b.until
		if b.timeout > 0 && now.Add(b.timeout).Before(next) {
			next = now.Add(b.timeout)
		}
		if err := b.rc.SetWriteDeadline(next); err != nil {
			return 0, fmt.Errorf("write deadline: %w", err)
		}
	}
	b.wrote = true
	return b.w.Write(p)
}

func (s *Server) handleBlocks(w http.ResponseWriter, _ *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	out, err := v.Blocks()
	if err != nil {
		vaultError(w, err)
		return
	}
	if out == nil {
		out = []Block{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleBlockCreate(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	var req BlockRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	req.Account = strings.TrimSpace(req.Account)
	if req.Account == "" || len(req.Account) > 512 {
		writeError(w, http.StatusBadRequest, "bad_request", "account is required (at most 512 bytes)")
		return
	}
	by, source := blockSource(c)
	b, err := v.BlockSet(r.Context(), req, by, source, c.role())
	if err != nil {
		s.roleError(w, r, c, "block", req.Account, err)
		return
	}
	writeJSON(w, http.StatusCreated, b)
}

func (s *Server) handleBlockDelete(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	by, source := blockSource(c)
	if err := v.BlockRemove(r.Context(), r.PathValue("account"), by, source, c.role()); err != nil {
		s.roleError(w, r, c, "unblock", r.PathValue("account"), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
