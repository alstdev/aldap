package main

// This file: the requests of people to confirm their own sign-ins (SPEC
// §36.3). An administrator sees the ones that wait and cancels them; only
// the person approves one, so there is no such command.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// approvalView mirrors api.Approval.
type approvalView struct {
	ID        string    `json:"id"`
	Account   string    `json:"account"`
	Profile   string    `json:"profile"`
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
}

func (c *client) Approvals(ctx context.Context) ([]approvalView, error) {
	var v []approvalView
	return v, c.getJSON(ctx, "/v1/approvals", &v)
}

func (c *client) CancelApproval(ctx context.Context, id string) error {
	return c.sendJSON(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(id)+"/cancel", nil, nil)
}

func cmdApprovalList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.Approvals(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(s.out(), "no requests to confirm a sign-in wait")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "ID\tACCOUNT\tAPPLICATION\tADDRESS\tREQUESTED\tREMAINING")
	for _, a := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", safeField(a.ID), safeField(a.Account), safeField(a.Profile), safeField(a.ClientIP),
			fmtTime(a.Requested), fmtDur(a.Expires.Sub(s.app.now())))
	}
	return tw.Flush()
}

func cmdApprovalCancel(s *session, args []string) error {
	id := args[0]
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("cancel the request " + id + " and refuse the sign-in"); err != nil {
		return err
	}
	if err := c.CancelApproval(s.ctx(), id); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusNotFound && ae.Code != "no_store" {
			return fmt.Errorf("no request %s waits: it was answered, its term ended, or the id is mistyped; aldapctl approval list shows the requests", id)
		}
		return err
	}
	fmt.Fprintf(s.out(), "request %s canceled: the sign-in is refused\n", id)
	return nil
}
