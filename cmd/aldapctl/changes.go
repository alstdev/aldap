package main

// This file: the log of values of the settings (SPEC §42.3): the values
// before and after a change made in the console. It is read over the IPC
// socket only, and a secret has no value in it.

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// maxChangesLimit is the largest page of the log.
const maxChangesLimit = 500

// valueChangesView mirrors api.ValueChanges.
type valueChangesView struct {
	Days    int               `json:"days"`
	Entries []valueChangeView `json:"entries"`
	More    bool              `json:"more"`
}

// valueChangeView mirrors api.ValueChange.
type valueChangeView struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Key    string    `json:"key"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	Secret bool      `json:"secret,omitempty"`
	Origin string    `json:"origin,omitempty"`
	By     string    `json:"by,omitempty"`
	IP     string    `json:"ip,omitempty"`
}

func (c *client) ConfigChanges(ctx context.Context, key, before string, limit int) (valueChangesView, error) {
	q := url.Values{}
	if key != "" {
		q.Set("key", key)
	}
	if before != "" {
		q.Set("before", before)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/config/changes"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var v valueChangesView
	return v, c.getJSON(ctx, path, &v)
}

func cmdConfigChanges(s *session, args []string) error {
	if err := ipcOnly(s, "config changes"); err != nil {
		return err
	}
	if s.o.limit < 0 || s.o.limit > maxChangesLimit {
		return usagef("--limit: 1–%d", maxChangesLimit)
	}
	key := ""
	if len(args) > 0 {
		key = args[0]
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.ConfigChanges(s.ctx(), key, s.o.before, s.o.limit)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	out := s.out()
	if v.Days == 0 {
		fmt.Fprintln(out, "the log of values is off: privacy.change_values_days = 0")
	}
	if len(v.Entries) == 0 {
		if v.Days > 0 {
			fmt.Fprintf(out, "no changes in the last %d days\n", v.Days)
		}
		return nil
	}
	tw := table(out)
	fmt.Fprintln(tw, "TIME\tKEY\tBEFORE\tAFTER\tAPPLIES\tBY\tADDRESS")
	for i := range v.Entries {
		e := &v.Entries[i]
		from, to := changedValues(e)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", fmtTime(e.Time), safeField(e.Key), safeField(from), safeField(to),
			safeField(dash(e.Origin)), safeField(dash(e.By)), safeField(dash(e.IP)))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if v.More {
		fmt.Fprintf(s.app.stderr, "older records: --before %s\n", safeField(v.Entries[len(v.Entries)-1].ID))
	}
	return nil
}

// changedValues are the values of a record as they print: a secret has
// none, and equal values mean that the part of a value that is not kept
// changed, such as the path of a link.
func changedValues(e *valueChangeView) (from, to string) {
	switch {
	case e.Secret:
		return "(secret)", "(changed)"
	case e.From == e.To:
		return dash(e.From), "(changed, a part that is not shown)"
	default:
		return dash(e.From), dash(e.To)
	}
}
