package api

// This file: the recipients of data of people and where they are (SPEC
// §47.5) under /v1/privacy/recipients.

import (
	"net/http"

	"aldap/internal/config"
)

// Recipient is one receiver of data of people.
type Recipient struct {
	config.Recipient
	// Title is the title of an application.
	Title string `json:"title,omitempty"`
	// Key is the key of the configuration that says where the recipient is:
	// of a closed one the key to set.
	Key string `json:"key"`
	// Console: the recipient, or its place, is set in the console, not in the
	// configuration file.
	Console bool `json:"console,omitempty"`
	// Form: the form of the application in the console sets the place.
	// Edit is the key the settings of the console set for it; "" when only
	// the configuration file does.
	Form bool   `json:"form,omitempty"`
	Edit string `json:"edit,omitempty"`
	// Refused counts what a closed recipient was refused since it is closed
	// or since the start.
	Refused uint64 `json:"refused,omitempty"`
}

// Recipients are the recipients of the configuration in force.
type Recipients struct {
	Items []Recipient `json:"items"`
	// Unread: the store is locked, so the recipients set in the console are
	// not among them.
	Unread bool `json:"unread,omitempty"`
}

func (s *Server) handleRecipients(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.privacySection(w)
	if !ok {
		return
	}
	out, err := p.Recipients(r.Context())
	if err != nil {
		privacyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
