package main

// This file: the answers to the requests of the admin console for a
// permission of the server (SPEC §33.4). They work over the IPC socket
// only: the person on the server types the code seen in the own console.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// serverRequestView mirrors api.ServerRequest.
type serverRequestView struct {
	Code     string     `json:"code,omitempty"`
	Prefix   string     `json:"prefix"`
	Kind     string     `json:"kind"`
	State    string     `json:"state"`
	Account  string     `json:"account"`
	Role     string     `json:"role"`
	ClientIP string     `json:"client_ip"`
	SignedIn time.Time  `json:"signed_in"`
	Created  time.Time  `json:"created"`
	Expires  time.Time  `json:"expires"`
	Until    *time.Time `json:"until,omitempty"`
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
	if r.Kind == "session" {
		fmt.Fprintln(out, "what:       level 3 of the admin console for this session: the configuration with the origin of every key, the API tokens, the trap accounts")
	}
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
	if err := s.confirm("approve request " + code + " of " + r.Account + " from " + r.ClientIP); err != nil {
		return err
	}
	r, err = c.ApproveRequest(s.ctx(), code, s.o.forDur)
	if err != nil {
		return requestNotFound(err, code)
	}
	if r.Until != nil {
		fmt.Fprintf(s.out(), "approved: the permission of %s lasts until %s or the end of the session\n", safeField(r.Account), fmtTime(*r.Until))
	}
	return nil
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
