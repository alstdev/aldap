package webapi

import (
	"net/http"
	"time"

	"aldap/internal/api"
)

// Actions of Stage 31e: the console does what the CLI does (SPEC §29.9).
const (
	ActionLock          = "lock"
	ActionLockdownOn    = "lockdown_on"
	ActionLockdownOff   = "lockdown_off"
	ActionSyncStart     = "sync_start"
	ActionBaselineLearn = "baseline_learn"
	// ActionAppTest is a search run as a client of an application: it
	// reads the data of people, so it is recorded like an action.
	ActionAppTest = "app_test"
	// ActionConfigView is the view of the configuration in force with
	// the permission of the server (SPEC §33.3).
	ActionConfigView = "config_view"
)

// targetChanges is the target of ActionConfigView for the log of values
// (SPEC §42.3).
const targetChanges = "changes"

// LockRequest locks an address or an account by hand. Duration is a Go
// duration up to api.MaxLockDuration (default api.DefaultLockDuration);
// Reason is optional, at most 512 bytes.
type LockRequest struct {
	Target   string `json:"target"`
	Key      string `json:"key"`
	Duration string `json:"duration,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Guard is the state of the protection of the sign-ins: the protection
// mode (lockdown) and the learning of the usual activity.
type Guard struct {
	// Lockdown is on; Source switched it last (api, panel, or ids
	// when an attack switched it on).
	Lockdown bool   `json:"lockdown"`
	Source   string `json:"source,omitempty"`
	// Anomaly reports the detector of unusual activity on
	// (ids.anomaly.enabled); LearningUntil is the end of its learning,
	// nil when it does not learn.
	Anomaly       bool       `json:"anomaly"`
	LearningUntil *time.Time `json:"learning_until,omitempty"`
	// Approvals: an application asks people to confirm their sign-ins
	// (SPEC §36).
	Approvals bool `json:"approvals,omitempty"`
}

// LockdownRequest switches the lockdown: State is on or off.
type LockdownRequest struct {
	State string `json:"state"`
}

// Indicator is one suspicious address or account of the detectors.
type Indicator struct {
	Target    string    `json:"target"`
	Key       string    `json:"key"`
	Score     float64   `json:"score"`
	Reasons   []string  `json:"reasons"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Locked    bool      `json:"locked"`
}

// LearnRequest starts learning the baseline again: Duration is a Go
// duration up to api.MaxLearn (default api.DefaultLearn). The baseline is
// one for the process, like POST /v1/baseline/{profile}/learn.
type LearnRequest struct {
	Duration string `json:"duration,omitempty"`
}

// Learning is the answer to LearnRequest: the end of the learning.
type Learning struct {
	Until time.Time `json:"until"`
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req LockRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Target != TargetIP && req.Target != TargetAccount {
		writeError(w, http.StatusBadRequest, "bad_request", "target must be ip or account")
		return
	}
	d := api.DefaultLockDuration
	if req.Duration != "" {
		var err error
		if d, err = time.ParseDuration(req.Duration); err != nil || d <= 0 || d > api.MaxLockDuration {
			writeError(w, http.StatusBadRequest, "bad_request", "duration: a positive Go duration up to "+api.MaxLockDuration.String())
			return
		}
	}
	if len(req.Reason) > maxReasonLen {
		writeError(w, http.StatusBadRequest, "bad_request", "reason is too long")
		return
	}
	l, err := p.Lock(req.Target, req.Key, d, req.Reason, c.sess.role)
	if err != nil {
		s.actionFailed(w, c, ActionLock, req.Target+":"+req.Key, err)
		return
	}
	s.action(c, ActionLock, l.Target+":"+l.Key)
	writeJSONStatus(w, http.StatusCreated, l)
}

func (s *Server) handleGuard(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	writeJSON(w, p.Guard())
}

func (s *Server) handleLockdownSet(w http.ResponseWriter, r *http.Request, c *call) {
	var req LockdownRequest
	if !decode(w, r, &req) {
		return
	}
	action := ActionLockdownOn
	switch req.State {
	case "on":
	case "off":
		action = ActionLockdownOff
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "state must be on or off")
		return
	}
	s.change(w, c, action, "", func(p Panel) error { return p.SetLockdown(req.State == "on") })
}

func (s *Server) handleIndicators(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out := p.Indicators()
	if out == nil {
		out = []Indicator{}
	}
	writeJSON(w, out)
}

func (s *Server) handleSyncStart(w http.ResponseWriter, r *http.Request, c *call) {
	profile := c.params["profile"]
	s.change(w, c, ActionSyncStart, profile, func(p Panel) error { return p.SyncProfile(r.Context(), profile) })
}

func (s *Server) handleLearn(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req LearnRequest
	if !decode(w, r, &req) {
		return
	}
	d := api.DefaultLearn
	if req.Duration != "" {
		var err error
		if d, err = time.ParseDuration(req.Duration); err != nil || d <= 0 || d > api.MaxLearn {
			writeError(w, http.StatusBadRequest, "bad_request", "duration: a positive Go duration up to "+api.MaxLearn.String())
			return
		}
	}
	until, err := p.Learn(d)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionBaselineLearn, d.String())
	writeJSON(w, Learning{Until: until.UTC()})
}
