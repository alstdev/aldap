package webapi

// This file: the changes of the own entry on the user page in
// server.mode = standalone (SPEC §25.5, §25.6): the own SSH keys, with
// [directory.posix] self_service_keys, and the custom fields marked «the
// user changes it». Each change is confirmed with the current password
// and, when 2FA is connected, a code, behind the sign-in limits.

import (
	"net/http"

	"aldap/internal/directory"
)

// PortalDirectory is the own entry of a user of the own directory.
type PortalDirectory struct {
	// Name is the display name of the entry.
	Name string `json:"name,omitempty"`
	// Version is the version of the entry a change of the fields names.
	Version int64 `json:"version"`
	// Keys reports [directory.posix] self_service_keys: the person adds
	// and removes the own SSH keys. SSHKeys are listed only then.
	Keys    bool               `json:"keys"`
	SSHKeys []directory.SSHKey `json:"ssh_keys,omitempty"`
	// Fields are the custom fields of users the person changes, sorted by
	// name, with their values.
	Fields []PortalField `json:"fields,omitempty"`
}

// PortalField is a custom field the person changes on the user page.
type PortalField struct {
	Name      string           `json:"name"`
	Labels    directory.Labels `json:"labels"`
	Type      string           `json:"type"`
	Multi     bool             `json:"multi"`
	Required  bool             `json:"required"`
	MaxLength int              `json:"max_length,omitempty"`
	Values    []string         `json:"values,omitempty"`
}

// PortalKeyRequest adds an own SSH key: Key is one line of a .pub file.
type PortalKeyRequest struct {
	Key      string `json:"key"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

// PortalKeyRemoveRequest removes the own SSH key with the SHA256
// fingerprint Fingerprint.
type PortalKeyRemoveRequest struct {
	Fingerprint string `json:"fingerprint"`
	Password    string `json:"password"`
	Code        string `json:"code"`
}

// PortalDetailsRequest changes the custom fields the person changes;
// Fields names only such fields, an empty list clears one. Version is the
// version of the entry the page showed.
type PortalDetailsRequest struct {
	Fields   map[string][]string `json:"fields"`
	Version  *int64              `json:"version,omitempty"`
	Password string              `json:"password"`
	Code     string              `json:"code"`
}

func (s *Server) handlePortalKeyAdd(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalKeyRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalKeys(r.Context(), c.sess.key, bounded(req.Password), req.Code, directory.KeyChange{Add: req.Key})
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePortalKeyRemove(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalKeyRemoveRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalKeys(r.Context(), c.sess.key, bounded(req.Password), req.Code, directory.KeyChange{Remove: req.Fingerprint})
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePortalDetails(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalDetailsRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalDetails(r.Context(), c.sess.key, bounded(req.Password), req.Code, req.Fields, req.Version)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}
