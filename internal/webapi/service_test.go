package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

// actionsOf returns the admin_action events of the action.
func (e *env) actionsOf(action string) []events.Event {
	var out []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == action {
			out = append(out, ev)
		}
	}
	return out
}

// TestService_StoreUnlock is TESTING.md 285: the second key half is
// asked for once more by the role admin with the permission of the
// server only; a half that does not come leaves the store locked, which
// is an answer and not a failure; every attempt is an admin action.
func TestService_StoreUnlock(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	op := e.sessionAs("op", config.RoleOperator)
	if r := e.as(op, http.MethodPost, "store/unlock", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("operator: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodPost, "store/unlock", nil); r.status != http.StatusForbidden || r.code() != "permit_required" || len(p.noted()) != 0 {
		t.Fatalf("without the permission: %d %s %v", r.status, r.body, p.noted())
	}
	if n := len(e.actionsOf(ActionStoreUnlock)); n != 0 {
		t.Fatalf("a refused call was audited %d times", n)
	}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	state := func(want int) api.StoreStatus {
		t.Helper()
		r := e.as(ls[0], http.MethodPost, "store/unlock", nil)
		if r.status != want {
			t.Fatalf("store/unlock: %d %s, want %d", r.status, r.body, want)
		}
		var st api.StoreStatus
		if want == http.StatusOK {
			if err := json.Unmarshal(r.body, &st); err != nil {
				t.Fatal(err)
			}
		}
		return st
	}
	if st := state(http.StatusOK); st.State != api.StoreUnlocked {
		t.Fatalf("opened: %+v", st)
	}
	p.mu.Lock()
	p.locked, p.unlockErr = true, fmt.Errorf("%w: keyholder_unreachable", api.ErrUnavailable)
	p.mu.Unlock()
	if st := state(http.StatusOK); st.State != api.StoreLocked || st.Reason != "keyholder_unreachable" {
		t.Fatalf("still locked: %+v", st)
	}
	p.mu.Lock()
	p.locked, p.unlockErr = false, api.ErrNoStore
	p.mu.Unlock()
	state(http.StatusConflict)
	if got := e.actionsOf(ActionStoreUnlock); len(got) != 3 || got[0].Data["by"] != "admin0" {
		t.Fatalf("admin_action store_unlock: %+v", got)
	}
}

// TestService_BackupNow is TESTING.md 287: a copy at once is for the
// role admin with a fresh code; it names the copy on the server, and the
// refusals say why without a path.
func TestService_BackupNow(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	if r := e.as(e.sessionAs("op", config.RoleOperator), http.MethodPost, "store/backup", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("operator: %d %s", r.status, r.body)
	}
	r := e.as(ls[0], http.MethodPost, "store/backup", nil)
	var cp api.BackupCopy
	if r.status != http.StatusOK || json.Unmarshal(r.body, &cp) != nil || cp.File == "" || strings.Contains(string(r.body), "/") {
		t.Fatalf("copy: %d %s", r.status, r.body)
	}
	if got := e.actionsOf(ActionStoreBackup); len(got) != 1 || got[0].Data["target"] != cp.File {
		t.Fatalf("admin_action store_backup: %+v", got)
	}
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{api.ErrNoBackupDir, http.StatusConflict, "no_backup_dir"},
		{api.ErrBackupRecent, http.StatusConflict, "backup_recent"},
		{fmt.Errorf("%w: the copy of the store failed", api.ErrUnavailable), http.StatusServiceUnavailable, "backup_failed"},
		{api.ErrNoStore, http.StatusConflict, "no_store"},
	} {
		p.mu.Lock()
		p.copyErr = c.err
		p.mu.Unlock()
		if r := e.as(ls[0], http.MethodPost, "store/backup", nil); r.status != c.status || r.code() != c.code {
			t.Errorf("%v: %d %s", c.err, r.status, r.body)
		}
	}
	if n := len(e.actionsOf(ActionStoreBackup)); n != 1 {
		t.Errorf("refused copies were audited: %d", n)
	}
}

// TestService_Reload is TESTING.md 287: reading the configuration file
// again is for the role admin with a fresh code; a file with errors
// leaves the configuration in force, and the answer names no file, line
// or value: the administrator runs aldap check on the server.
func TestService_Reload(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	if r := e.as(ls[0], http.MethodPost, "reload", nil); r.status != http.StatusNoContent {
		t.Fatalf("reload: %d %s", r.status, r.body)
	}
	if got := e.actionsOf(ActionConfigReload); len(got) != 1 {
		t.Fatalf("admin_action config_reload: %+v", got)
	}
	p.mu.Lock()
	p.reloadErr = fmt.Errorf("%w: /etc/aldap/aldap.toml: line 3: token = \"fixture-value\"", api.ErrInvalidConfig)
	p.mu.Unlock()
	r := e.as(ls[0], http.MethodPost, "reload", nil)
	if r.status != http.StatusConflict || r.code() != "invalid_config" || strings.Contains(string(r.body), "/etc/aldap") || strings.Contains(string(r.body), "fixture-value") {
		t.Fatalf("a file with errors: %d %s", r.status, r.body)
	}
	p.mu.Lock()
	p.reloadErr = errors.New("start: listen tcp 192.0.2.1:389: bind: address already in use")
	p.mu.Unlock()
	if r := e.as(ls[0], http.MethodPost, "reload", nil); r.status != http.StatusInternalServerError || strings.Contains(string(r.body), "192.0.2.1") {
		t.Fatalf("a failed start: %d %s", r.status, r.body)
	}
	if n := len(e.actionsOf(ActionConfigReload)); n != 1 {
		t.Errorf("refused reloads were audited: %d", n)
	}
}

// TestService_StoreUnlockEmergency is TESTING.md 285: while the store is
// locked the emergency administrator asks for the key again with the
// permission of the server, and not without it.
func TestService_StoreUnlockEmergency(t *testing.T) {
	e, p, _ := permitEnv(t, 0)
	p.mu.Lock()
	p.locked, p.unlockErr = true, fmt.Errorf("%w: keyholder_unreachable", api.ErrUnavailable)
	p.mu.Unlock()
	rescue := e.login()
	if r := e.as(rescue, http.MethodPost, "store/unlock", nil); r.status != http.StatusForbidden || r.code() != "permit_required" || len(p.noted()) != 0 {
		t.Fatalf("without the permission: %d %s", r.status, r.body)
	}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(rescue), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.locked, p.unlockErr = false, nil
	p.mu.Unlock()
	r := e.as(rescue, http.MethodPost, "store/unlock", nil)
	var st api.StoreStatus
	if r.status != http.StatusOK || json.Unmarshal(r.body, &st) != nil || st.State != api.StoreUnlocked {
		t.Fatalf("with the permission: %d %s", r.status, r.body)
	}
	if got := e.actionsOf(ActionStoreUnlock); len(got) != 1 || got[0].Data["by"] != rescueUser || got[0].Data["role"] != config.RoleAdmin {
		t.Fatalf("admin_action store_unlock: %+v", got)
	}
}
