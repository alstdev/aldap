package main

// This file: the answers to the requests of the admin console for a
// permission of the server (SPEC §33.4) and for applying a draft with
// critical changes (SPEC §33.5). They work over the IPC socket only: the
// person on the server types the code seen in the own console and, for a
// request of the kind change, sees the exact difference the core applies.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// serverRequestView mirrors api.ServerRequest.
type serverRequestView struct {
	Code     string      `json:"code,omitempty"`
	Prefix   string      `json:"prefix"`
	Kind     string      `json:"kind"`
	State    string      `json:"state"`
	Account  string      `json:"account"`
	Role     string      `json:"role"`
	ClientIP string      `json:"client_ip"`
	SignedIn time.Time   `json:"signed_in"`
	Created  time.Time   `json:"created"`
	Expires  time.Time   `json:"expires"`
	Until    *time.Time  `json:"until,omitempty"`
	Diff     *changeDiff `json:"diff,omitempty"`
	Applied  []string    `json:"applied,omitempty"`
	Restart  []string    `json:"restart,omitempty"`
}

// changeDiff mirrors api.ChangeDiff.
type changeDiff struct {
	Changes  []changeEntry `json:"changes"`
	Critical int           `json:"critical"`
	Problem  string        `json:"problem,omitempty"`
	Errors   []string      `json:"errors,omitempty"`
}

// changeEntry mirrors api.ChangeEntry.
type changeEntry struct {
	Key      string `json:"key"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Remove   bool   `json:"remove,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Secrets  bool   `json:"secrets,omitempty"`
	Critical bool   `json:"critical,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
	Items    []item `json:"items,omitempty"`
}

// item mirrors config.ItemDiff and itemKey config.ItemKeyDiff.
type item struct {
	Item  string    `json:"item"`
	State string    `json:"state"`
	Keys  []itemKey `json:"keys,omitempty"`
}

type itemKey struct {
	Key    string `json:"key"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Secret string `json:"secret,omitempty"`
}

// Kinds of a request.
const (
	kindSession = "session"
	kindChange  = "change"
)

// problemText explains why a request of the kind change cannot be
// approved.
var problemText = map[string]string{
	"draft_changed": "the draft, or a value in force of one of its keys, changed since the request; the admin console has to ask again",
	"draft_invalid": "the configuration with the draft fails the checks of aldap check",
	"read_only":     "[web.admin] console_read_only is set in the configuration file: no value of the console applies",
	"no_store":      "the store is closed or locked: the draft cannot be read",
}

func (c *client) ServerRequests(ctx context.Context) ([]serverRequestView, error) {
	var v []serverRequestView
	return v, c.getJSON(ctx, "/v1/requests", &v)
}

func (c *client) ServerRequest(ctx context.Context, code string) (serverRequestView, error) {
	var v serverRequestView
	return v, c.getJSON(ctx, "/v1/requests/"+url.PathEscape(code), &v)
}

func (c *client) ApproveRequest(ctx context.Context, code string, d time.Duration) (serverRequestView, error) {
	body := map[string]string{}
	if d > 0 {
		body["for"] = d.String()
	}
	var v serverRequestView
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/requests/"+url.PathEscape(code)+"/approve", body, &v)
}

func (c *client) RejectRequest(ctx context.Context, code string) error {
	return c.sendJSON(ctx, http.MethodPost, "/v1/requests/"+url.PathEscape(code)+"/reject", nil, nil)
}

func (c *client) RevokePermit(ctx context.Context, code string) error {
	return c.sendJSON(ctx, http.MethodPost, "/v1/requests/"+url.PathEscape(code)+"/revoke", nil, nil)
}

func (c *client) RevokeAll(ctx context.Context) (int, error) {
	var v struct {
		Revoked int `json:"revoked"`
	}
	return v.Revoked, c.sendJSON(ctx, http.MethodPost, "/v1/requests/revoke-all", nil, &v)
}

// requestCode checks the form of a code before it goes to the core: the
// core takes the full code only.
func requestCode(cmd, code string) (string, error) {
	c := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
	if len(c) != 8 {
		return "", usagef("%s: give the full code of 8 characters as the admin console shows it", cmd)
	}
	return c, nil
}

// requestNotFound explains a code the core does not know.
func requestNotFound(err error, code string) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return fmt.Errorf("no request with the code %s: it was answered, it expired, its session ended, or the code is mistyped; aldapctl request list shows the requests", code)
	}
	return err
}

func cmdRequestList(s *session, _ []string) error {
	if err := ipcOnly(s, "request list"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.ServerRequests(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(list)
	}
	out := s.out()
	if len(list) == 0 {
		fmt.Fprintln(out, "no requests of the admin console")
		return nil
	}
	tw := table(out)
	fmt.Fprintln(tw, "CODE\tKIND\tSTATE\tACCOUNT\tADDRESS\tCREATED\tUNTIL")
	for _, r := range list {
		until := r.Expires
		if r.Until != nil {
			until = *r.Until
		}
		fmt.Fprintf(tw, "%s…\t%s\t%s\t%s\t%s\t%s\t%s\n", safeField(r.Prefix), safeField(r.Kind), safeField(r.State), safeField(r.Account),
			safeField(r.ClientIP), fmtTime(r.Created), fmtTime(until))
	}
	return tw.Flush()
}

func cmdRequestShow(s *session, args []string) error {
	if err := ipcOnly(s, "request show"); err != nil {
		return err
	}
	code, err := requestCode("request show", args[0])
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	r, err := c.ServerRequest(s.ctx(), code)
	if err != nil {
		return requestNotFound(err, code)
	}
	if s.o.json {
		return s.printJSON(r)
	}
	writeServerRequest(s, r)
	return nil
}

// writeServerRequest prints who asks, from where and for what.
func writeServerRequest(s *session, r serverRequestView) {
	out := s.out()
	fmt.Fprintf(out, "request %s: %s\n", safeField(r.Code), safeField(r.State))
	fmt.Fprintf(out, "account:    %s (%s)\n", safeField(r.Account), safeField(r.Role))
	fmt.Fprintf(out, "address:    %s\n", safeField(r.ClientIP))
	fmt.Fprintf(out, "signed in:  %s\n", fmtTime(r.SignedIn))
	fmt.Fprintf(out, "asked:      %s\n", fmtTime(r.Created))
	switch {
	case r.Until != nil:
		fmt.Fprintf(out, "permission: until %s\n", fmtTime(*r.Until))
	case r.State == "pending":
		fmt.Fprintf(out, "expires:    %s\n", fmtTime(r.Expires))
	}
	switch r.Kind {
	case kindSession:
		fmt.Fprintln(out, "what:       level 3 of the admin console for this session until the permission ends")
		fmt.Fprintln(out, "it can see: the configuration with the origin of every key, the API tokens without their values, the trap accounts")
		fmt.Fprintln(out, "it can do:  change the keys of the configuration that are not critical, start, stop, download and replay recordings, download the diagnostics, unlock the store")
	case kindChange:
		fmt.Fprintln(out, "what:       apply the draft of the account to the configuration")
		writeChangeDiff(s, r.Diff)
	}
}

// writeChangeDiff prints the difference of a request of the kind change
// as the core made it: a secret shows only whether it is set or
// replaced.
func writeChangeDiff(s *session, d *changeDiff) {
	if d == nil {
		return
	}
	out := s.out()
	if len(d.Changes) > 0 {
		fmt.Fprintf(out, "critical:   %d of %d changes\n", d.Critical, len(d.Changes))
		fmt.Fprintln(out, "difference:")
	}
	for _, c := range d.Changes {
		var line string
		items := len(c.Items) > 0
		switch {
		case c.Secret == "set":
			line = "secret, set"
		case c.Secret != "":
			line = "secret, replaced"
		case items:
			line = fmt.Sprintf("a list%s, items that differ: %d", originNote(c.Origin), len(c.Items))
		default:
			line = diffValue(c.From) + originNote(c.Origin) + " -> " + diffValue(c.To)
		}
		if c.Remove {
			line += " (the value of the file)"
		}
		// The marks come first: a value may be long.
		var marks []string
		if c.Critical {
			marks = append(marks, "critical")
		}
		if c.Restart {
			marks = append(marks, "applies after a restart")
		}
		if c.Secrets && !items {
			marks = append(marks, "secrets inside show as ***")
		}
		mark := ""
		if len(marks) > 0 {
			mark = "[" + strings.Join(marks, ", ") + "] "
		}
		fmt.Fprintf(out, "  %s%s: %s\n", mark, safeField(c.Key), line)
		if items {
			writeItems(out, c.Items)
		}
	}
	if d.Problem != "" {
		text, ok := problemText[d.Problem]
		if !ok {
			text = safeField(d.Problem)
		}
		fmt.Fprintf(out, "cannot be approved: %s\n", text)
		for _, e := range d.Errors {
			fmt.Fprintf(out, "  %s\n", safeField(e))
		}
	}
}

// writeItems prints the items of a list that differ, each on its own line
// and each key of a table under it.
func writeItems(out io.Writer, items []item) {
	for _, it := range items {
		fmt.Fprintf(out, "    %s: %s\n", safeField(it.State), safeField(it.Item))
		for _, k := range it.Keys {
			line := diffValue(k.From) + " -> " + diffValue(k.To)
			switch {
			case k.Secret != "":
				line = "secret, " + safeField(k.Secret)
			case it.State == "added":
				line = diffValue(k.To)
			case it.State == "removed":
				line = diffValue(k.From)
			}
			fmt.Fprintf(out, "      %s: %s\n", safeField(k.Key), line)
		}
	}
}

// diffValue prints the JSON text of a value; "" is a value not set.
func diffValue(text string) string {
	if text == "" {
		return "(not set)"
	}
	return safeField(text)
}

// originNote names where a value in force comes from.
func originNote(origin string) string {
	if origin == "" {
		origin = "default"
	}
	return " (" + safeField(origin) + ")"
}

func cmdRequestApprove(s *session, args []string) error {
	if err := ipcOnly(s, "request approve"); err != nil {
		return err
	}
	code, err := requestCode("request approve", args[0])
	if err != nil {
		return err
	}
	if s.o.forDur < 0 || (s.o.forDur > 0 && s.o.forDur < time.Minute) {
		return usagef("request approve: --for is at least 1m and at most [web.admin] permit_max")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	// The person sees what they approve before they confirm it.
	r, err := c.ServerRequest(s.ctx(), code)
	if err != nil {
		return requestNotFound(err, code)
	}
	writeServerRequest(s, r)
	what := "approve request "
	if r.Kind == kindChange {
		switch {
		case s.o.forDur != 0:
			return usagef("request approve: --for applies to a request of the kind session")
		case r.State != "pending":
			return fmt.Errorf("request %s is %s: it cannot be approved", code, safeField(r.State))
		case r.Diff == nil || r.Diff.Problem != "":
			return fmt.Errorf("request %s cannot be approved; the admin console has to ask again once the draft can apply", code)
		}
		what = "apply the difference above: request "
	}
	if err := s.confirm(what + code + " of " + safeField(r.Account) + " from " + safeField(r.ClientIP)); err != nil {
		return err
	}
	r, err = c.ApproveRequest(s.ctx(), code, s.o.forDur)
	if err != nil {
		return requestNotFound(err, code)
	}
	out := s.out()
	switch {
	case r.Until != nil:
		fmt.Fprintf(out, "approved: the permission of %s lasts until %s or the end of the session\n", safeField(r.Account), fmtTime(*r.Until))
	case r.Kind == kindChange:
		fmt.Fprintf(out, "applied: %d keys of the draft of %s\n", len(r.Applied), safeField(r.Account))
		if len(r.Restart) > 0 {
			fmt.Fprintf(out, "after a restart of the core: %s\n", strings.Join(safeFields(r.Restart), ", "))
		}
	}
	return nil
}

// safeFields applies safeField to each item.
func safeFields(items []string) []string {
	out := make([]string, len(items))
	for i, v := range items {
		out[i] = safeField(v)
	}
	return out
}

func cmdRequestReject(s *session, args []string) error {
	if err := ipcOnly(s, "request reject"); err != nil {
		return err
	}
	code, err := requestCode("request reject", args[0])
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("reject request " + code); err != nil {
		return err
	}
	if err := c.RejectRequest(s.ctx(), code); err != nil {
		return requestNotFound(err, code)
	}
	fmt.Fprintf(s.out(), "request %s rejected\n", code)
	return nil
}

func cmdRequestRevoke(s *session, args []string) error {
	if err := ipcOnly(s, "request revoke"); err != nil {
		return err
	}
	if s.o.all == (len(args) == 1) {
		return usagef("request revoke: give a code or --all, not both")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if s.o.all {
		if err := s.confirm("end every permission of the server and every request without an answer"); err != nil {
			return err
		}
		n, err := c.RevokeAll(s.ctx())
		if err != nil {
			return err
		}
		fmt.Fprintf(s.out(), "%d permissions and requests ended\n", n)
		return nil
	}
	code, err := requestCode("request revoke", args[0])
	if err != nil {
		return err
	}
	if err := s.confirm("end the permission of request " + code); err != nil {
		return err
	}
	if err := c.RevokePermit(s.ctx(), code); err != nil {
		return requestNotFound(err, code)
	}
	fmt.Fprintf(s.out(), "permission of request %s ended\n", code)
	return nil
}
