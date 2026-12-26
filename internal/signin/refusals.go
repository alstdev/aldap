package signin

// This file: what bounds the refused sign-ins in the history (SPEC §38.5).
// Anyone who reaches an address of the server can be refused as often as
// they like, and every record stays for privacy.signin_history_days.

import (
	"time"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

const (
	// maxNames is how many names refused by the limits for one reason, in
	// one application and from one address, have a record of their own in an
	// hour. The refusals of the other names are one record without a name.
	maxNames = 100
	// maxRefused bounds the new records of refusals of an hour,
	// maxRefusedFrom those from one address, maxLocks those of locks and
	// their removal. What is above is counted as lost.
	maxRefused     = 5000
	maxRefusedFrom = 1000
	maxLocks       = 5000
	// maxName bounds the bytes of a name in the JSON of a record: a control
	// character takes six.
	maxName = 512
)

// limited are the reasons the limits refuse a bind for before anything
// looks at the password (SPEC §3.4).
var limited = map[string]bool{ratelimit.ReasonIPLocked: true, ratelimit.ReasonAccountLocked: true, ratelimit.ReasonNegativeCache: true,
	ratelimit.ReasonLockdown: true, ratelimit.ReasonRateLimited: true}

// joins returns what joins r with other records of the hour; empty for a
// record of its own, such as every wrong password. It takes the name out of
// a refusal that joins those of the other names. The caller holds mu.
func (h *History) joins(r *events.Record) string {
	switch {
	case ResultOf(r.Event) == ResultOK:
		return joinKey(r)
	case r.Event != events.BindBlocked || !limited[r.Reason]:
		return ""
	}
	named := joinKey(r)
	if _, ok := h.joined[named]; ok {
		return named
	}
	o := *r
	o.Account, o.AccountHash, o.Key = "", "", ""
	names := "names\x00" + joinKey(&o)
	if h.taken[names] < maxNames {
		h.taken[names]++
		return named
	}
	r.Account, r.AccountHash, r.Key = "", "", ""
	r.Data[DataOthers] = true
	return joinKey(r)
}

// room reports whether the hour takes the new record r of a refusal or a
// lock, and counts it. The caller holds mu.
func (h *History) room(r *events.Record) bool {
	switch ResultOf(r.Event) {
	case ResultFail, ResultBlocked:
		from := "from\x00" + r.ClientIP
		if h.taken["refused"] >= maxRefused || h.taken[from] >= maxRefusedFrom {
			if h.taken["full"]++; h.taken["full"] == 1 {
				h.log.Warn("sign-in history: more refused sign-ins in an hour than it keeps; the others are only counted", "hour", h.hour.Format(time.RFC3339), "limit", maxRefused, "limit_per_address", maxRefusedFrom)
			}
			return false
		}
		h.taken["refused"]++
		h.taken[from]++
	case ResultLock, ResultUnlock:
		if h.taken["locks"] >= maxLocks {
			return false
		}
		h.taken["locks"]++
	}
	return true
}
