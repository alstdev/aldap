package main

// This file: the drafts of the admin console and the values of the
// console over keys of the configuration file (SPEC §33.6, §33.9). They
// are seen and removed over the IPC socket only; the values of secrets
// are never shown.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// draftEntryView mirrors api.DraftEntry.
type draftEntryView struct {
	Key      string `json:"key"`
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	Current  string `json:"current,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Remove   bool   `json:"remove,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Critical bool   `json:"critical,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
	Diverged bool   `json:"diverged,omitempty"`
}

// draftIssue mirrors config.Issue.
type draftIssue struct {
	Path string `json:"path"`
	Msg  string `json:"msg"`
}

// draftView mirrors api.DraftView.
type draftView struct {
	Exists   bool             `json:"exists"`
	Account  string           `json:"account,omitempty"`
	Name     string           `json:"name,omitempty"`
	Changes  int              `json:"changes"`
	Started  *time.Time       `json:"started,omitempty"`
	Changed  *time.Time       `json:"changed,omitempty"`
	Digest   string           `json:"digest,omitempty"`
	Entries  []draftEntryView `json:"entries,omitempty"`
	Errors   []draftIssue     `json:"errors,omitempty"`
	Stale    bool             `json:"stale,omitempty"`
	Critical bool             `json:"critical,omitempty"`
}

// consoleValueView mirrors api.ConsoleValue.
type consoleValueView struct {
	Key     string    `json:"key"`
	Value   string    `json:"value,omitempty"`
	Secret  bool      `json:"secret,omitempty"`
	Changed time.Time `json:"changed"`
	By      string    `json:"by"`
	Applies bool      `json:"applies"`
}

func (c *client) Drafts(ctx context.Context) ([]draftView, error) {
	var v []draftView
	return v, c.getJSON(ctx, "/v1/drafts", &v)
}

func (c *client) Draft(ctx context.Context, account string) (draftView, error) {
	var v draftView
	return v, c.getJSON(ctx, "/v1/drafts/"+url.PathEscape(account), &v)
}

func (c *client) DeleteDraft(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/drafts/"+url.PathEscape(account), nil, nil)
}

func (c *client) ConsoleValues(ctx context.Context) ([]consoleValueView, error) {
	var v []consoleValueView
	return v, c.getJSON(ctx, "/v1/console/values", &v)
}

func (c *client) ResetConsoleValues(ctx context.Context, keys []string, all bool) ([]string, error) {
	body := map[string]any{}
	if all {
		body["all"] = true
	} else {
		body["keys"] = keys
	}
	var v struct {
		Keys []string `json:"keys"`
	}
	return v.Keys, c.sendJSON(ctx, http.MethodPost, "/v1/console/values/reset", body, &v)
}

func cmdDraftList(s *session, _ []string) error {
	if err := ipcOnly(s, "draft list"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.Drafts(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(list)
	}
	out := s.out()
	if len(list) == 0 {
		fmt.Fprintln(out, "no drafts of the admin console")
		return nil
	}
	tw := table(out)
	fmt.Fprintln(tw, "ACCOUNT\tKEY\tCHANGES\tSTARTED\tCHANGED")
	for _, d := range list {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", safeField(d.Name), safeField(d.Account), d.Changes, fmtTimePtr(d.Started), fmtTimePtr(d.Changed))
	}
	return tw.Flush()
}

// fmtTimePtr formats a time that may be missing.
func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return fmtTime(*t)
}

func cmdDraftShow(s *session, args []string) error {
	if err := ipcOnly(s, "draft show"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	d, err := c.Draft(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(d)
	}
	writeDraft(s, d)
	return nil
}

// writeDraft prints a draft: every key with its value in force and the
// value typed; a secret shows only that it is replaced.
func writeDraft(s *session, d draftView) {
	out := s.out()
	fmt.Fprintf(out, "draft of %s (%s): %d changes, started %s, changed %s\n", safeField(d.Name), safeField(d.Account), d.Changes,
		fmtTimePtr(d.Started), fmtTimePtr(d.Changed))
	if d.Stale {
		fmt.Fprintln(out, "the configuration changed since the draft started")
	}
	tw := table(out)
	fmt.Fprintln(tw, "KEY\tIN FORCE\tDRAFT\tNOTES")
	for _, e := range d.Entries {
		cur, val := e.Current, e.Value
		switch {
		case e.Secret:
			cur, val = "(secret)", "(replaced)"
		case e.Remove:
			val = "(value of the file)"
		}
		if cur == "" {
			cur = "-"
		}
		var notes []string
		if e.Critical {
			notes = append(notes, "critical")
		}
		if e.Restart {
			notes = append(notes, "after a restart")
		}
		if e.Diverged {
			notes = append(notes, "changed in force since")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", safeField(e.Key), safeField(cur), safeField(val), joinOr(notes, "-"))
	}
	_ = tw.Flush() //nolint:errcheck // the report goes to the terminal
	for _, i := range d.Errors {
		fmt.Fprintf(out, "error: %s: %s\n", safeField(i.Path), safeField(i.Msg))
	}
}

// joinOr joins items with ", " or returns none for an empty list.
func joinOr(items []string, none string) string {
	if len(items) == 0 {
		return none
	}
	out := items[0]
	for _, i := range items[1:] {
		out += ", " + i
	}
	return out
}

func cmdDraftDelete(s *session, args []string) error {
	if err := ipcOnly(s, "draft delete"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	d, err := c.Draft(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("delete the draft of %s with %d changes", d.Name, d.Changes)); err != nil {
		return err
	}
	if err := c.DeleteDraft(s.ctx(), d.Account); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "draft of %s deleted\n", safeField(d.Name))
	return nil
}

func cmdConsoleValues(s *session, _ []string) error {
	if err := ipcOnly(s, "console values"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.ConsoleValues(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(list)
	}
	out := s.out()
	if len(list) == 0 {
		fmt.Fprintln(out, "no values of the console: the configuration file applies")
		return nil
	}
	tw := table(out)
	fmt.Fprintln(tw, "KEY\tVALUE\tCHANGED\tBY\tAPPLIES")
	for _, v := range list {
		val := v.Value
		if v.Secret {
			val = "(secret)"
		}
		applies := "yes"
		if !v.Applies {
			applies = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", safeField(v.Key), safeField(val), fmtTime(v.Changed), safeField(v.By), applies)
	}
	return tw.Flush()
}

func cmdConsoleReset(s *session, args []string) error {
	if err := ipcOnly(s, "console reset"); err != nil {
		return err
	}
	if s.o.all == (len(args) > 0) {
		return usagef("console reset: give keys or --all, not both")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	what := "return " + joinOr(args, "") + " to the value of the configuration file"
	if s.o.all {
		what = "return every key the console set to the value of the configuration file"
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	keys, err := c.ResetConsoleValues(s.ctx(), args, s.o.all)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		fmt.Fprintln(s.out(), "no values of the console")
		return nil
	}
	for _, k := range keys {
		fmt.Fprintf(s.out(), "%s: the value of the configuration file applies\n", safeField(k))
	}
	return nil
}
