package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aldap/internal/changes"
	"aldap/internal/directory"
)

// ValueLog is the log of values of the core (SPEC §42.3).
type ValueLog interface {
	// ValueChanges returns the newest records q selects, the newest
	// first; ErrNoStore without [store].
	ValueChanges(q changes.Query) (ValueChanges, error)
	// CardChanges returns the newest records of a user of the own
	// directory, before and at most limit of q, the newest first;
	// ErrNoStore without a directory. The reading goes into the log of
	// actions with personal data before the answer.
	CardChanges(ctx context.Context, id string, q changes.Query) (CardChanges, error)
}

// ValueChanges are the values of settings before and after their changes.
type ValueChanges struct {
	// Days is privacy.change_values_days in force; 0: no log is kept.
	Days    int           `json:"days"`
	Entries []ValueChange `json:"entries"`
	// More: older records follow the last; its id is before of the next
	// page.
	More bool `json:"more"`
}

// ValueChange is one record of the log of values.
type ValueChange struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	Key  string    `json:"key"`
	// From and To are the values in force before and after the change as
	// JSON text; empty: none. A link is shown by its host.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Secret: the value of a secret changed; it is not kept.
	Secret bool `json:"secret,omitempty"`
	// Origin is OriginConsole, or OriginFile when the value of the
	// configuration file applies again.
	Origin string `json:"origin,omitempty"`
	// By is the account or the name of the API token; ipc: aldapctl on
	// the server.
	By string `json:"by,omitempty"`
	IP string `json:"ip,omitempty"`
}

// CardChanges are the values of the card of a user of the own directory
// before and after their changes.
type CardChanges struct {
	// Days is privacy.change_values_days in force; 0: no log is kept.
	Days int `json:"days"`
	// UID is the login of the user now.
	UID     string                  `json:"uid"`
	Entries []directory.ValueChange `json:"entries"`
	// More: older records follow the last; its id is before of the next
	// page.
	More bool `json:"more"`
}

// maxChangeKey bounds the key of a selection.
const maxChangeKey = 256

// ParseChangesQuery reads the selection of the log of values: key, limit
// and before; msg is the text of a refusal.
func ParseChangesQuery(v url.Values) (q changes.Query, msg string) {
	q = changes.Query{Field: strings.TrimSpace(v.Get("key")), Before: v.Get("before"), Limit: 100}
	if len(q.Field) > maxChangeKey {
		return q, "key is too long"
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > changes.MaxLimit {
			return q, "limit must be 1–" + strconv.Itoa(changes.MaxLimit)
		}
		q.Limit = n
	}
	return q, ""
}

// ParseCardChangesQuery reads the selection of the log of values of a
// user: limit and before; msg is the text of a refusal.
func ParseCardChangesQuery(v url.Values) (q changes.Query, msg string) {
	q, msg = ParseChangesQuery(url.Values{"limit": v["limit"], "before": v["before"]})
	if msg == "" && !beforeID.MatchString(q.Before) {
		msg = "before is not the id of a record"
	}
	return q, msg
}

// beforeID is the id of a record of a user, or none.
var beforeID = regexp.MustCompile(`^([0-9a-f]{16})?$`)

func (s *Server) handleConfigChanges(w http.ResponseWriter, r *http.Request, _ *call) {
	if s.o.Values == nil {
		writeError(w, http.StatusNotFound, "no_store", ErrNoStore.Error())
		return
	}
	q, msg := ParseChangesQuery(r.URL.Query())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	out, err := s.o.Values.ValueChanges(q)
	switch {
	case errors.Is(err, ErrNoStore):
		writeError(w, http.StatusNotFound, "no_store", ErrNoStore.Error())
	case err != nil:
		vaultError(w, err)
	default:
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) handleDirUserChanges(w http.ResponseWriter, r *http.Request, c *call) {
	if _, ok := s.dir(w, c); !ok {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if s.o.Values == nil {
		writeError(w, http.StatusNotFound, "no_store", ErrNoStore.Error())
		return
	}
	q, msg := ParseCardChangesQuery(r.URL.Query())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	out, err := s.o.Values.CardChanges(r.Context(), id, q)
	switch {
	case errors.Is(err, directory.ErrNotFound), errors.Is(err, directory.ErrUnavailable):
		dirError(w, err)
	case err != nil:
		vaultError(w, err)
	default:
		writeJSON(w, http.StatusOK, out)
	}
}
