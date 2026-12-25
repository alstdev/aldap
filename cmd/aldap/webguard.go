package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/ratelimit"
	"aldap/internal/webapi"
)

// lockKeyOf takes the key of a lock in any form of the name, like the
// lock routes of /v1: an IP address in its plain form, an account by the
// key the sign-ins count it under.
func lockKeyOf(target, key string) (string, error) {
	key = strings.TrimSpace(key)
	switch target {
	case ratelimit.TargetIP:
		a, err := netip.ParseAddr(key)
		if err != nil {
			return "", fmt.Errorf("%w: key is not an IP address", api.ErrBadRequest)
		}
		return a.Unmap().String(), nil
	case ratelimit.TargetAccount:
		if len(key) > 512 {
			return "", fmt.Errorf("%w: key is longer than 512 bytes", api.ErrBadRequest)
		}
		if key = ratelimit.AccountKey(key); key == "" {
			return "", fmt.Errorf("%w: key does not name an account", api.ErrBadRequest)
		}
		return key, nil
	}
	return "", fmt.Errorf("%w: target must be ip or account", api.ErrBadRequest)
}

// Lock implements webapi.Panel: a lock by hand, like POST /v1/locks.
func (c *controller) Lock(target, key string, d time.Duration, reason, role string) (webapi.Lock, error) {
	key, err := lockKeyOf(target, key)
	if err != nil {
		return webapi.Lock{}, err
	}
	if target == ratelimit.TargetAccount {
		if err := c.LockAllowed(key, role); err != nil {
			return webapi.Lock{}, err
		}
	}
	lim := c.daemon().state.limiter
	lim.Lock(target, key, time.Now().Add(d), ratelimit.SourcePanel, reason, role == config.RoleAdmin)
	for _, l := range lim.Locks() {
		if l.Target == target && l.Key == key {
			return lockView(l), nil
		}
	}
	// The lock table is full (the limiter logged it).
	return webapi.Lock{}, fmt.Errorf("%w: the lock could not be recorded", api.ErrUnavailable)
}

// Guard implements webapi.Panel.
func (c *controller) Guard() webapi.Guard {
	d := c.daemon()
	var g webapi.Guard
	g.Lockdown, g.Source = d.state.limiter.Lockdown()
	if g.Anomaly = d.cfg.Intrusion.Anomaly.Enabled; g.Anomaly {
		if until, ok := d.state.ids.LearningUntil(); ok {
			until = until.UTC()
			g.LearningUntil = &until
		}
	}
	g.Approvals = d.asksApproval()
	return g
}

// SetLockdown implements webapi.Panel.
func (c *controller) SetLockdown(on bool) error {
	c.daemon().state.limiter.SetLockdown(on, ratelimit.SourcePanel)
	return nil
}

// Indicators implements webapi.Panel: every indicator, like
// GET /v1/indicators without min_score.
func (c *controller) Indicators() []webapi.Indicator {
	st := c.daemon().state
	locked := map[string]bool{}
	for _, l := range st.limiter.Locks() {
		locked[l.Target+":"+l.Key] = true
	}
	list := st.ids.Indicators(0)
	out := make([]webapi.Indicator, 0, len(list))
	for _, in := range list {
		reasons := make([]string, 0, len(in.Hits))
		for k := range in.Hits {
			reasons = append(reasons, k)
		}
		slices.Sort(reasons)
		out = append(out, webapi.Indicator{Target: in.Type, Key: in.Key, Score: in.Score, Reasons: reasons,
			FirstSeen: in.FirstSeen.UTC(), LastSeen: in.LastSeen.UTC(), Locked: locked[in.Type+":"+in.Key]})
	}
	return out
}

// SyncProfile implements webapi.Panel, like POST /v1/profiles/{name}/sync.
func (c *controller) SyncProfile(ctx context.Context, profile string) error {
	return c.Sync(ctx, profile)
}

// Learn implements webapi.Panel: the baseline window is one for the
// process, like POST /v1/baseline/{profile}/learn.
func (c *controller) Learn(d time.Duration) (time.Time, error) {
	e := c.daemon().state.ids
	e.Learn(d)
	until, _ := e.LearningUntil()
	return until.UTC(), nil
}
