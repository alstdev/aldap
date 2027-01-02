package api

// This file: the accounts with a name that belonged to another entry of the
// directory (SPEC §50.3). Each waits until an administrator decides whether it
// is the same person; the admin panel and aldapctl serve the same list.

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// HeldNames lists the accounts that wait for a decision about their name and
// takes the decisions: the controller of the admin panel implements it.
type HeldNames interface {
	HeldNames() ([]HeldName, error)
	// DecideNames answers ErrNotWaiting when none of the accounts waits
	// because of the entries named.
	DecideNames(ctx context.Context, d NameDecision, by, source string) (NamesDecided, error)
}

// ErrNotWaiting says that nobody named waits for a decision any more.
var ErrNotWaiting = errors.New("no such account waits for a decision about its name")

// Decisions about a name (NameDecision.As).
const (
	NameSame  = "same"
	NameOther = "other"
)

// maxNames bounds the accounts of one decision.
const maxNames = 200

// HeldName is an account that waits.
type HeldName struct {
	Account  string    `json:"account"`
	Key      string    `json:"key"`
	DN       string    `json:"dn"`
	Upstream string    `json:"upstream"`
	Since    time.Time `json:"since"`
	// Former are the entries that had the name before.
	Former []FormerEntry `json:"former"`
}

// FormerEntry is an entry the name belonged to, with what the store has under
// its key: what the account does not get unless it is the same person.
type FormerEntry struct {
	Key string `json:"key"`
	// Account is the name it had last; "" when nothing is kept of it any more.
	Account string `json:"account,omitempty"`
	// Unasked: the directory did not say whether it still has the entry.
	Unasked bool `json:"unasked"`
	// Blocked tells of a block in force, with its reason and its end.
	Blocked bool       `json:"blocked"`
	Reason  string     `json:"reason,omitempty"`
	Until   *time.Time `json:"until,omitempty"`
	// Inactive tells of a lock for inactivity, of the account or of an
	// application.
	Inactive bool `json:"inactive"`
	// Password and TOTP tell of a password of Insigno and 2FA, kept or
	// deleted by their term: neither passes to another account.
	Password bool `json:"password"`
	TOTP     bool `json:"totp"`
	// Erased: a password or 2FA it had was deleted by its term.
	Erased bool `json:"erased"`
	// Role is the role it had in the admin panel.
	Role string `json:"role,omitempty"`
}

// NameDecision is the body of POST /v1/held-names.
type NameDecision struct {
	// As is same or other.
	As    string     `json:"as"`
	Names []NamePair `json:"names"`
}

// NamePair is an account that waits and the entry it is compared with; with no
// entry it is compared with every one it waits because of.
type NamePair struct {
	Key    string `json:"key"`
	Former string `json:"former,omitempty"`
}

// NamesDecided is the answer of POST /v1/held-names.
type NamesDecided struct {
	As string `json:"as"`
	// Decided are the pairs the decision was made about: one somebody else
	// decided meanwhile is not among them.
	Decided []NameDecided `json:"decided"`
	// Waiting are the accounts of them that still wait because of another entry.
	Waiting []string `json:"waiting"`
	// Links are the accounts that start with a link: the password of Insigno
	// or 2FA of the former entry does not pass to them.
	Links []string `json:"links"`
}

// NameDecided is a pair a decision was made about.
type NameDecided struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	Former  string `json:"former"`
}

// Check reports what is wrong with a decision; "" for a valid one.
func (d *NameDecision) Check() string {
	switch {
	case d.As != NameSame && d.As != NameOther:
		return "as must be same or other"
	case len(d.Names) == 0:
		return "names is empty"
	case len(d.Names) > maxNames:
		return "too many names"
	}
	for _, n := range d.Names {
		if n.Key == "" || len(n.Key) > 128 || len(n.Former) > 128 {
			return "a name has no valid key"
		}
	}
	return ""
}

func (s *Server) heldNames(w http.ResponseWriter) (HeldNames, bool) {
	if s.o.Names == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.Names, true
}

func (s *Server) handleHeldNames(w http.ResponseWriter, _ *http.Request, _ *call) {
	n, ok := s.heldNames(w)
	if !ok {
		return
	}
	out, err := n.HeldNames()
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDecideNames(w http.ResponseWriter, r *http.Request, c *call) {
	n, ok := s.heldNames(w)
	if !ok {
		return
	}
	var req NameDecision
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if text := req.Check(); text != "" {
		writeError(w, http.StatusBadRequest, "bad_request", text)
		return
	}
	by, source := blockSource(c)
	out, err := n.DecideNames(r.Context(), req, by, source)
	if errors.Is(err, ErrNotWaiting) {
		writeError(w, http.StatusNotFound, "not_held", err.Error())
		return
	}
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
