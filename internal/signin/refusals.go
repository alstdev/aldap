package signin

// This file: what bounds the records of an hour (SPEC §38.5, §47.6). Anyone
// who reaches an address of the server can be refused as often as they like,
// and every record stays for privacy.signin_history_days. So every class of
// events has a bound of its own: the refusals before anything looks at the
// password take no room of the wrong passwords, and the wrong passwords for
// names nobody has take none of those for the accounts there are. What is
// above a bound is one record of the hour with its count.

import (
	"time"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

const (
	// maxNames is how many names refused before the password is looked at
	// (named) for one reason, in one application and from one address, have
	// a record of their own in an hour. The refusals of the other names are
	// one record without a name.
	maxNames = 100
	// maxRefused bounds the new records of an hour of the refusals before
	// the password is looked at, maxRefusedFrom those from one address,
	// maxLocks those of locks and their removal; the locks of the web
	// sign-in have as many for the console and as many for the user page.
	maxRefused     = 5000
	maxRefusedFrom = 1000
	maxLocks       = 5000
	// maxWrong bounds the wrong passwords of an hour for names no copy of
	// the directory knows, maxWrongFrom those from one address.
	maxWrong     = 10000
	maxWrongFrom = 2000
	// maxWrongKnown bounds the wrong passwords of an hour for the accounts
	// there are, maxWrongOf those for one: an application signs everybody
	// in from its own address, so the address has no bound here.
	maxWrongKnown = 20000
	maxWrongOf    = 200
	// maxJoined bounds the records of successful sign-ins of an hour.
	maxJoined = 100000
	// maxEach bounds the records of an hour of any other kind, maxOutside
	// those of a kind that anyone who reaches an address of the server can
	// cause.
	maxEach    = 5000
	maxOutside = 1000
	// maxActions bounds the records of an hour of a kind that names who
	// acted, such as the actions of administrators; one action of one of
	// them has maxEach, so a long import hides nobody else's.
	maxActions = 20000
	// maxName bounds the bytes of a name in the JSON of a record: a control
	// character takes six.
	maxName = 512
)

// outside are the kinds anyone who reaches an address of the server can
// cause, but for the sign-ins.
var outside = map[string]bool{events.RateLimited: true, events.Tarpit: true, events.OpDenied: true, events.Recon: true, events.Anomaly: true,
	events.Honeytoken: true, events.AttackStart: true, events.AttackSummary: true, events.AttackEnd: true, events.APIDenied: true}

// limited are the reasons the limits refuse a bind for before anything
// looks at the password (SPEC §3.4).
var limited = map[string]bool{ratelimit.ReasonIPLocked: true, ratelimit.ReasonAccountLocked: true, ratelimit.ReasonNegativeCache: true,
	ratelimit.ReasonLockdown: true, ratelimit.ReasonRateLimited: true}

// looked tells of every reason of a refused sign-in whether anything looked
// at the password or the code: true is a try to guess them, or a sign-in
// refused after they were right. A refusal before that can be repeated as
// often as anyone likes, so it takes no room of the wrong passwords. The
// state of an account in the directory counts as a wrong password, as it does
// for the limits: they lock such an account too.
var looked = map[string]map[string]bool{
	events.BindFail: {
		"invalid_password": true, "unknown_account": true, "disabled": true, "locked_in_ad": true, "expired": true, "must_change": true, "not_member": true,
		"password_expired": true, "totp_invalid": true, "totp_neighbor": true, "totp_replayed": true, "approve_timeout": true, "approve_denied": true,
		"approve_busy": true, "approve_paused": true, "approve_canceled": true, "approve_window_closed": true,

		"anonymous": false, "upstream_error": false, "service_refused": false, "blocked_local": false, "no_id": false, "name_held": false, "entry_gone": false, "store_locked": false, "store_error": false,
		"busy": false, "no_local_password": false, "no_app_password": false, "totp_not_enrolled": false, "approve_not_enrolled": false,
	},
	events.WebLoginFail: {
		"invalid_credentials": true, "link_invalid": true, "totp_invalid": true, "totp_neighbor": true, "totp_replayed": true, "step_up_invalid": true,
		"totp_required": true,

		"blocked": false, "unavailable": false, "service_refused": false, "no_session_key": false, "no_access": false, "no_id": false, "name_held": false, "entry_gone": false, "console_role": false,
		"totp_not_enrolled": false, "no_local_password": false, "no_console_password": false,
	},
}

// early reports a sign-in refused before anything looked at the password or
// the code.
func early(r *events.Record) bool {
	if r.Event == events.BindBlocked {
		return true
	}
	yes, known := looked[r.Event][r.Reason]
	return known && !yes
}

// taken counts the new records of a class in the hour: all of them, and
// those of one address or account. It has an entry of its own only for a
// record that was taken, so all addresses together have one bound.
type taken struct {
	n  int
	by map[string]int
	// told: the log says that the class is full.
	told bool
}

// room takes one more record of who unless the class has limit of them, or
// each of who (0: who has no bound of its own).
func (t *taken) room(limit int, who string, each int) bool {
	if t.n >= limit || each > 0 && t.by[who] >= each {
		return false
	}
	t.n++
	if each > 0 {
		if t.by == nil {
			t.by = map[string]int{}
		}
		t.by[who]++
	}
	return true
}

// class is the class of a kind with the counters of the hour; the caller
// holds mu.
func (h *History) class(name string) *taken {
	t := h.taken[name]
	if t == nil {
		t = &taken{}
		h.taken[name] = t
	}
	return t
}

// Classes of the sign-ins; every other kind is a class of its own.
const (
	classJoined  = "joined"
	classRefused = "refused"
	classUnknown = "wrong"
	classKnown   = "wrong_known"
	classLocks   = "locks"
)

// room reports whether the hour takes the new record r and counts it. The
// caller holds mu.
func (h *History) room(r *events.Record) bool {
	class, limit, who, each := r.Event, maxEach, "", 0
	switch res := ResultOf(r.Event); {
	case res == ResultOK:
		class, limit = classJoined, maxJoined
	case early(r):
		class, limit, who, each = classRefused, maxRefused, r.ClientIP, maxRefusedFrom
	case r.Event == events.WebBlocked:
		// A lock, not a refusal; those of the page hide none of the console.
		app, _ := r.Data["app"].(string) //nolint:errcheck // one class for all without it
		class, limit = r.Event+" "+app, maxLocks
	case res == ResultFail:
		if class, limit, who, each = classUnknown, maxWrong, r.ClientIP, maxWrongFrom; r.Key != "" {
			class, limit, who, each = classKnown, maxWrongKnown, r.Key, maxWrongOf
		}
	case res == ResultLock, res == ResultUnlock:
		class, limit = classLocks, maxLocks
	case outside[r.Event]:
		limit = maxOutside
	default:
		if by, _ := r.Data["by"].(string); by != "" { //nolint:errcheck // nobody for another value
			action, _ := r.Data["action"].(string) //nolint:errcheck // a kind with one action
			limit, who, each = maxActions, by+"\x00"+action, maxEach
		}
	}
	t := h.class(class)
	if t.room(limit, who, each) {
		if named(r) {
			t.by[namesKey(r)]++
		}
		return true
	}
	if !t.told {
		t.told = true
		h.log.Warn("events in the store: more of one kind in an hour than it keeps; the others are only counted", "kind", class, "hour", h.hour.Format(time.RFC3339), "limit", limit)
	}
	return false
}

// joins returns what joins r with other records of the hour; empty for a
// record of its own, such as every wrong password. It takes the name out of
// a refusal that joins those of the other names. The caller holds mu.
func (h *History) joins(r *events.Record) string {
	switch res := ResultOf(r.Event); {
	case res == ResultOK:
		return joinKey(r)
	case res == "":
		if r.Data[DataCount] != nil || r.Data[DataLast] != nil {
			return "" // it counts something itself
		}
		return h.again(joinKey(r))
	case !named(r):
		return ""
	}
	key := joinKey(r)
	if _, ok := h.joined[key]; ok || h.class(classRefused).by[namesKey(r)] < maxNames {
		return key
	}
	r.Account, r.AccountHash, r.Key = "", "", ""
	r.Data[DataOthers] = true
	return joinKey(r)
}

// named reports a refusal that joins those like it and has a name of its own:
// one of the limits, or of a web sign-in before the password.
func named(r *events.Record) bool {
	return (r.Event == events.BindBlocked && limited[r.Reason] || r.Event == events.WebLoginFail && early(r)) && r.Data[DataOthers] == nil
}

// namesKey is what the names of maxNames have in common.
func namesKey(r *events.Record) string {
	o := *r
	o.Account, o.AccountHash, o.Key = "", "", ""
	return "names\x00" + joinKey(&o)
}

// again is key when an event with it came in this hour already: the first
// one is a record of its own, which has its link at once, and those like it
// are one more record. The caller holds mu.
func (h *History) again(key string) string {
	if h.seen[key] {
		return key
	}
	return ""
}

// over is the record that counts the events of a kind above its bound, with
// what joins them. It names nobody.
func over(r *events.Record) (*events.Record, string) {
	o := &events.Record{Schema: r.Schema, TS: r.TS, ID: r.ID, Event: r.Event, Level: r.Level, Host: r.Host, Time: r.Time, Data: map[string]any{DataOthers: true}}
	return o, "over\x00" + r.Event
}
