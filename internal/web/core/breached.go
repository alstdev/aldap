package core

// This file: the lists of breached passwords by link (SPEC §31.8). A link
// may carry a token: the core names a list by its position and its host,
// and the settings show a link as https://<host>/….

import (
	"context"
	"net/http"
	"time"
)

// BreachedStatus is the state of the lists of breached passwords.
type BreachedStatus struct {
	// Off: the configuration file turns the comparison off.
	Off bool `json:"off"`
	// Entries is the number of entries in force, every list together
	// without repeats.
	Entries int `json:"entries"`
	// Refresh is the interval of the downloads (a Go duration);
	// MaxEntries > 0 takes the first entries of each list.
	Refresh    string `json:"refresh"`
	MaxEntries int    `json:"max_entries"`
	// File is the list of the configuration file; nil without one.
	File *BreachedFile `json:"file,omitempty"`
	// Sources are the lists by link in their order.
	Sources []BreachedSource `json:"sources"`
	// Updating: a download is running.
	Updating bool `json:"updating"`
	// Stale: a list is older than twice the interval, or never arrived in
	// that time.
	Stale bool `json:"stale"`
}

// BreachedFile is the state of the list of the configuration file.
type BreachedFile struct {
	Entries int   `json:"entries"`
	Size    int64 `json:"size"`
}

// BreachedSource is the state of one list by link: its position (from 1)
// and its host, never the link.
type BreachedSource struct {
	Index       int        `json:"index"`
	Host        string     `json:"host"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	Entries     int        `json:"entries"`
	Size        int64      `json:"size"`
	// Error is the reason of the last failure (address, redirect, tls,
	// status, too_large, format, timeout, network, store); empty after a
	// success.
	Error string `json:"error,omitempty"`
}

// BreachedSettings are the settings of the lists by link. A link is
// given as https://<host>/…; in a change, a line left in that form keeps
// the link in force at the same position.
type BreachedSettings struct {
	// File: the configuration file names a list file; Off: it turns the
	// comparison off, and the lists by link are not used.
	File bool `json:"file"`
	Off  bool `json:"off"`
	// The values of the configuration file.
	ConfiguredURLs       []string `json:"configured_urls"`
	ConfiguredRefreshS   int64    `json:"configured_refresh_s"`
	ConfiguredMaxEntries int      `json:"configured_max_entries"`
	// The values in force.
	URLs       []string `json:"urls"`
	RefreshS   int64    `json:"refresh_s"`
	MaxEntries int      `json:"max_entries"`
	// What a sign-in with a breached password does: warn, must_change or
	// off, of the configuration file and in force. The console stores
	// only warn or off, and never in place of must_change of the file.
	ConfiguredOnSignIn string `json:"configured_on_sign_in"`
	OnSignIn           string `json:"on_sign_in"`
	// Bounds: MaxURLs is 0 for a core that does not describe the lists.
	MaxURLs     int   `json:"max_urls"`
	MinRefreshS int64 `json:"min_refresh_s"`
	MaxRefreshS int64 `json:"max_refresh_s"`
}

// What a sign-in with a password found in the list of breached passwords
// does (BreachedSettings.OnSignIn): warn, ask for a change at once (the
// configuration file only) or nothing.
const (
	OnSignInWarn       = "warn"
	OnSignInMustChange = "must_change"
	OnSignInOff        = "off"
)

// BreachedLinkMaxLen bounds one link, in bytes, as the core does.
const BreachedLinkMaxLen = 2048

// AdminBreached reads the state of the lists of breached passwords.
// ErrConflict (not_vault) without own passwords.
func (c *Client) AdminBreached(ctx context.Context, who Caller) (BreachedStatus, error) {
	var out BreachedStatus
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"breached", nil, &out)
}

// AdminBreachedUpdate starts the download of every list by link now
// («Download now»). ErrNotFound without a link; ErrNotAllowed when the
// console only shows.
func (c *Client) AdminBreachedUpdate(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"breached/update", nil, nil)
}
