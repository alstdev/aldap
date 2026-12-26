package main

// This file: names of the own directory an administrator has to look at
// (SPEC §25.2, §21.1): a role group of [web.admin] the directory does not
// have, and names written with letters LDAP reads as others. They are an
// alert and a line of the log, and `aldap check --online` asks the running
// server for them: the store is open in one process only.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
)

// notedNames is how many names the alert lists.
const notedNames = 5

// ownNotes keeps what the directory said last and since when.
type ownNotes struct {
	mu      sync.Mutex
	noGroup map[string]time.Time
	unlike  []string
	since   time.Time // of unlike
}

// noteOwn reads the notes of the loaded directory; new ones go to the log.
func (v *vaultState) noteOwn() {
	if v.own == nil || !v.dir.Loaded() {
		return
	}
	v.own.notes.set(v.dir.Notes(), v.now(), v.logger().Warn)
}

func (n *ownNotes) set(got directory.Notes, now time.Time, warn func(msg string, args ...any)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	noGroup := make(map[string]time.Time, len(got.NoGroup))
	for _, dn := range got.NoGroup {
		at, known := n.noGroup[dn]
		if !known {
			at = now
			warn("a role group of [web.admin] is not in the own directory: nobody has its role", "group", dn)
		}
		noGroup[dn] = at
	}
	n.noGroup = noGroup
	if len(got.Unlike) > 0 && !slices.Equal(got.Unlike, n.unlike) {
		warn("names of the own directory hold letters LDAP reads as others: rename them", "count", len(got.Unlike), "names", got.Unlike[:min(len(got.Unlike), sharedNames)])
		if len(n.unlike) == 0 {
			n.since = now
		}
	}
	n.unlike = got.Unlike
}

func (n *ownNotes) alerts() []api.Alert {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []api.Alert
	for _, dn := range sortedKeys(n.noGroup) {
		out = append(out, api.Alert{Since: n.noGroup[dn], Object: dn, Reason: api.NamesNoRoleGroup})
	}
	if len(n.unlike) > 0 {
		out = append(out, api.Alert{Since: n.since, Object: strings.Join(n.unlike[:min(len(n.unlike), notedNames)], "; "), Reason: api.NamesLookAlike, Accounts: len(n.unlike)})
	}
	return out
}

// nameAlerts are the alerts of the names of the own directory.
func (d *daemon) nameAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || v.own == nil {
		return nil
	}
	return v.own.notes.alerts()
}

// checkOwnNames asks the running server for the notes on the names of its
// own directory.
func checkOwnNames(ctx context.Context, cfg *config.Config, res *checkResult) {
	if cfg.Server.Mode != "standalone" {
		return
	}
	const path = "directory.local"
	alerts, err := runningAlerts(ctx, cfg.Server.IPCSocket)
	if err != nil {
		res.Warnings = append(res.Warnings, config.Issue{Path: path, Msg: "the names of the own directory were not checked, aldap does not answer: " + err.Error()})
		return
	}
	found := false
	for _, a := range alerts {
		if a.Cause != api.AlertNames {
			continue
		}
		msg := fmt.Sprintf("the role group %s of [web.admin] is not in the own directory: nobody has its role; make the group or correct the DN", a.Object)
		if a.Reason == api.NamesLookAlike {
			msg = fmt.Sprintf("names of the own directory hold letters LDAP reads as others (%d): %s; rename them", a.Accounts, a.Object)
		}
		found = true
		res.Warnings = append(res.Warnings, config.Issue{Path: path, Msg: msg})
	}
	res.Online = append(res.Online, onlineCheck{Upstream: path, Check: "names", OK: true, Warn: found, Msg: "every role group exists, no name looks like another"})
}

// runningAlerts reads the alerts of the server that runs behind the socket.
func runningAlerts(ctx context.Context, socket string) ([]api.Alert, error) {
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://aldap/v1/status", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // the answer is read
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var st struct {
		Alerts []api.Alert `json:"alerts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return nil, err
	}
	return st.Alerts, nil
}
