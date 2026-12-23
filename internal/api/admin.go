package api

import (
	"net/http"

	"aldap/internal/totp"
)

// EmergencyAdmin is the emergency administrator of the panel as the web
// API holds it (SPEC §19.2).
type EmergencyAdmin interface {
	// EmergencyTOTPSecret returns the name and the 2FA secret in the text
	// form authenticator applications take; ok is false when no emergency
	// administrator is configured.
	EmergencyTOTPSecret() (user, secret string, ok bool)
}

// AdminTOTP is GET /v1/admin/totp: what an authenticator application
// needs to produce the codes of the emergency administrator.
type AdminTOTP struct {
	User   string `json:"user"`
	Secret string `json:"secret"`
	// URI is the otpauth key URI of the same secret.
	URI string `json:"uri"`
}

// handleAdminTOTP serves the 2FA secret of the emergency administrator.
// It is reachable on the IPC socket only (ScopeIPC) and every call emits
// api_call; the answer is never cached.
func (s *Server) handleAdminTOTP(w http.ResponseWriter, _ *http.Request, _ *call) {
	if s.o.Emergency == nil {
		writeError(w, http.StatusNotFound, "not_found", "no emergency administrator is configured")
		return
	}
	user, sec, ok := s.o.Emergency.EmergencyTOTPSecret()
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no emergency administrator is configured")
		return
	}
	writeJSON(w, http.StatusOK, AdminTOTP{User: user, Secret: sec, URI: totp.KeyURI(totp.Issuer, user, sec)})
}
