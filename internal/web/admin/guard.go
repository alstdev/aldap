package admin

import (
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Paths of the forms of the protection of the sign-ins.
const (
	pathLock     = "/locks/add"
	pathLockdown = "/locks/mode"
	pathLearn    = "/locks/learn"
	pathSyncNow  = "/apps/sync"
)

// lockFor are the lengths a lock by hand is offered for; the first is
// chosen when the form opens.
var lockFor = []time.Duration{15 * time.Minute, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

// learnFor are the lengths the learning of the usual activity is offered
// for; the first is chosen when the form opens.
var learnFor = []time.Duration{24 * time.Hour, 3 * 24 * time.Hour, 7 * 24 * time.Hour}

// signKeys are the texts of the signs of a suspicious address or account;
// an unknown sign is shown as it is.
var signKeys = map[string]string{
	"bind_fail": "locks.sign.bind_fail", "lock": "locks.sign.lock", "recon": "locks.sign.recon", "anomaly": "locks.sign.anomaly",
	"op_denied": "locks.sign.op_denied", "attack": "locks.sign.attack", "honeytoken": "locks.sign.honeytoken",
}

// guardView is the protection mode and the learning of the usual
// activity.
type guardView struct {
	On    bool
	State ui.Chip
	Text  string
	// Auto: an attack switched the mode on.
	Auto bool
	// Anomaly: the detector of unusual activity is on; Learning is the
	// end of its learning, empty when it does not learn.
	Anomaly  bool
	Learning string
	For      []option
}

// lockForm is the form of a lock by hand.
type lockForm struct {
	Account  bool
	Key      string
	Reason   string
	For      []option
	KeyError string
}

// suspectView is one suspicious address or account.
type suspectView struct {
	Kind   string
	Target string
	Key    string
	Score  int
	Signs  string
	Last   string
	ISO    string
	Locked bool
	// Href opens the form of a lock by hand with the address or the
	// account filled in.
	Href  string
	Label string
}

// durations lists the lengths of a select; chosen is the value sent back.
func durations(cat *ui.Catalog, list []time.Duration, chosen string) []option {
	out := make([]option, 0, len(list))
	found := false
	for _, d := range list {
		o := option{Value: d.String(), Text: cat.Span(d), Selected: d.String() == chosen}
		found = found || o.Selected
		out = append(out, o)
	}
	if !found {
		out[0].Selected = true
	}
	return out
}

// chosenDuration returns the length a form chose from the list.
func chosenDuration(list []time.Duration, v string) (time.Duration, bool) {
	for _, d := range list {
		if d.String() == v {
			return d, true
		}
	}
	return 0, false
}

func guardOf(cat *ui.Catalog, g core.Guard, now time.Time) guardView {
	v := guardView{On: g.Lockdown, Anomaly: g.Anomaly, For: durations(cat, learnFor, "")}
	if g.Lockdown {
		v.State = ui.Chip{Kind: "bad", Text: cat.T("locks.mode.on")}
		v.Text = cat.T("locks.mode.on_text")
		v.Auto = g.Source == "ids"
	} else {
		v.State = ui.Chip{Text: cat.T("locks.mode.off")}
		v.Text = cat.T("locks.mode.off_text")
	}
	if g.LearningUntil != nil {
		v.Learning = cat.T("locks.learn.learning", "time", cat.DayTime(*g.LearningUntil, now))
	}
	return v
}

func suspectOf(cat *ui.Catalog, in core.Indicator, now time.Time) suspectView {
	v := suspectView{Kind: cat.T("locks.kind.address"), Target: in.Target, Key: in.Key, Score: int(math.Round(in.Score)),
		Last: cat.ClockOrDay(in.LastSeen, now), ISO: ui.ISO(in.LastSeen), Locked: in.Locked,
		Href: pathLocks + "?" + url.Values{"target": {in.Target}, "key": {in.Key}}.Encode() + "#lh-h", Label: cat.T("locks.suspects.lock_label", "name", in.Key)}
	if in.Target == core.TargetAccount {
		v.Kind = cat.T("locks.kind.account")
	}
	signs := make([]string, 0, len(in.Reasons))
	for _, r := range in.Reasons {
		if key, ok := signKeys[r]; ok {
			r = cat.T(key)
		}
		signs = append(signs, r)
	}
	v.Signs = strings.Join(signs, ", ")
	return v
}

// lockFormOf fills the form of a lock by hand from the address of the
// page: a suspicious address or account opens it filled in.
func lockFormOf(cat *ui.Catalog, r *http.Request) lockForm {
	q := r.URL.Query()
	f := lockForm{Account: q.Get("target") == core.TargetAccount, For: durations(cat, lockFor, "")}
	if k := q.Get("key"); len(k) <= maxAccountLen {
		f.Key = k
	}
	return f
}

func (h *Handler) lock(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "locks.title")
	if !ok {
		return
	}
	target, key, reason := r.PostForm.Get("target"), strings.TrimSpace(r.PostForm.Get("key")), strings.TrimSpace(r.PostForm.Get("reason"))
	d, known := chosenDuration(lockFor, r.PostForm.Get("for"))
	if (target != core.TargetAccount && target != core.TargetIP) || !known || len(key) > maxAccountLen || len(reason) > maxReasonLen {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	cat := p.Catalog()
	form := lockForm{Account: target == core.TargetAccount, Key: key, Reason: reason, For: durations(cat, lockFor, d.String())}
	protected := false
	refuse := func() {
		switch {
		case protected:
			form.KeyError = cat.T("locks.add.admin_error")
		case form.Account:
			form.KeyError = cat.T("locks.add.account_error")
		default:
			form.KeyError = cat.T("locks.add.ip_error")
		}
		h.locksPage(w, r, p, &form, http.StatusUnprocessableEntity)
	}
	if key == "" {
		refuse()
		return
	}
	switch h.run(w, r, p, pathLocks, func() error {
		_, err := h.core.AdminLock(r.Context(), p.who, target, key, d, reason)
		if form.Account && p.Operator() && !p.Admin() && errors.Is(err, core.ErrForbidden) {
			// The form takes any name; this one has a role in the console.
			protected, err = true, core.ErrInvalid
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathLocks, "locked"))
	case invalid:
		refuse()
	case answered:
	}
}

func (h *Handler) lockdown(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "locks.title")
	if !ok {
		return
	}
	state := r.PostForm.Get("state")
	if state != "on" && state != "off" {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	switch h.run(w, r, p, pathLocks, func() error { return h.core.AdminSetLockdown(r.Context(), p.who, state == "on") }) {
	case done:
		web.Redirect(w, withNotice(pathLocks, "mode-"+state))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) learn(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "locks.title")
	if !ok {
		return
	}
	d, known := chosenDuration(learnFor, r.PostForm.Get("for"))
	if !known {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	switch h.run(w, r, p, pathLocks, func() error {
		_, err := h.core.AdminLearn(r.Context(), p.who, d)
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathLocks, "learning"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

func (h *Handler) syncNow(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "apps.title")
	if !ok {
		return
	}
	// The page of the applications is for the role admin; an operator
	// refreshes a copy on the page of the users.
	back := pathUsers
	if p.Admin() {
		back = pathApps
	}
	profile := r.PostForm.Get("app")
	if !profileOK(profile) {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	switch h.run(w, r, p, back, func() error { return h.core.AdminSync(r.Context(), p.who, profile) }) {
	case done:
		web.Redirect(w, withNotice(back, "sync-started"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// sortSuspects puts the highest score first, then the newest.
func sortSuspects(list []core.Indicator) {
	slices.SortStableFunc(list, func(a, b core.Indicator) int {
		switch {
		case a.Score != b.Score:
			if a.Score > b.Score {
				return -1
			}
			return 1
		case !a.LastSeen.Equal(b.LastSeen):
			return b.LastSeen.Compare(a.LastSeen)
		}
		return strings.Compare(a.Key, b.Key)
	})
}
