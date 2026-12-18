package api

// This file: the lists of breached passwords by link (SPEC §31.8): the
// state of every source and the request to download them now. A link may
// carry a token: only its host is shown.

import (
	"net/http"
	"time"
)

// Breached serves /v1/breached (nil = server.mode is neither vault nor
// standalone: 404 not_vault).
type Breached interface {
	BreachedStatus() BreachedStatus
	// BreachedUpdate starts the download of every list by link; it
	// returns ErrNotFound when there is none.
	BreachedUpdate() error
}

// BreachedStatus is GET /v1/breached.
type BreachedStatus struct {
	// Off: breached_check = "off", no list is compared.
	Off bool `json:"off"`
	// Entries is the number of entries in force, every source together
	// without repeats.
	Entries int `json:"entries"`
	// Refresh and MaxEntries are the settings in force.
	Refresh    string `json:"refresh"`
	MaxEntries int    `json:"max_entries"`
	// File is breached_file, when set.
	File *BreachedFile `json:"file,omitempty"`
	// Sources are the links of breached_urls, in their order.
	Sources []BreachedSource `json:"sources"`
	// Updating: a download is running.
	Updating bool `json:"updating"`
	// Stale: a list by link is older than twice the refresh interval, or
	// never arrived in that time.
	Stale bool `json:"stale"`
}

// BreachedFile is the state of breached_file.
type BreachedFile struct {
	Entries int   `json:"entries"`
	Size    int64 `json:"size"`
}

// BreachedSource is the state of one link: its position and host, never
// the link itself.
type BreachedSource struct {
	Index       int        `json:"index"`
	Host        string     `json:"host"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	Entries     int        `json:"entries"`
	Size        int64      `json:"size"`
	// Error is the reason of the last failure (address, redirect, tls,
	// status, too_large, format, timeout, network, store).
	Error string `json:"error,omitempty"`
}

func (s *Server) handleBreached(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Breached == nil {
		vaultError(w, ErrNotVault)
		return
	}
	writeJSON(w, http.StatusOK, s.o.Breached.BreachedStatus())
}

func (s *Server) handleBreachedUpdate(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Breached == nil {
		vaultError(w, ErrNotVault)
		return
	}
	if err := s.o.Breached.BreachedUpdate(); err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, s.o.Breached.BreachedStatus())
}
