package main

// This file: the recipients of data of people and where they are (SPEC
// §47.5): the page «Recipients of data» of the console on the server.

import (
	"context"
	"fmt"
	"strings"

	"aldap/internal/country"
)

// recipientView mirrors api.Recipient.
type recipientView struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Location string `json:"data_location"`
	Basis    string `json:"transfer_basis,omitempty"`
	Problem  string `json:"problem,omitempty"`
	Title    string `json:"title,omitempty"`
	Key      string `json:"key"`
	Console  bool   `json:"console,omitempty"`
	Form     bool   `json:"form,omitempty"`
	Edit     string `json:"edit,omitempty"`
	Refused  uint64 `json:"refused,omitempty"`
}

// recipientsView mirrors api.Recipients.
type recipientsView struct {
	Items  []recipientView `json:"items"`
	Unread bool            `json:"unread,omitempty"`
}

func (c *client) Recipients(ctx context.Context) (recipientsView, error) {
	var v recipientsView
	return v, c.getJSON(ctx, "/v1/privacy/recipients", &v)
}

// recipientKinds name the kinds of recipients.
var recipientKinds = map[string]string{"app": "application", "events": "receiver of events", "token": "API token", "hosting": "hosting provider"}

// recipientProblems say why a recipient gets no data.
var recipientProblems = map[string]string{
	"no_place":        "no place is set",
	"unknown_place":   "the place is not the code of a country",
	"refused_country": "data of people does not go to this country",
	"no_basis":        "the country needs a ground of the transfer",
}

// placeWords says where a recipient is.
func placeWords(r *recipientView) string {
	switch r.Location {
	case "":
		return "-"
	case "own":
		return "own servers"
	}
	out := safeField(r.Location)
	if country.Known(r.Location) {
		out += " " + country.Name("en", r.Location)
	}
	if r.Basis != "" {
		out += " (" + safeField(r.Basis) + ")"
	}
	return out
}

// howToOpen says how to set what a closed recipient lacks.
func howToOpen(r *recipientView) string {
	if r.Form {
		flag := "--data-location"
		if r.Problem == "no_basis" {
			flag = "--transfer-basis"
		}
		return "aldapctl app set " + safeField(r.Name) + " " + flag
	}
	if r.Edit != "" {
		return safeField(r.Key) + " (the admin panel: settings)"
	}
	return safeField(r.Key) + " (the configuration file)"
}

// cmdPrivacyRecipients lists who gets data of people, first those that get
// none.
func cmdPrivacyRecipients(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Recipients(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	closed := 0
	t := table(s.out())
	putln(t, "STATE\tKIND\tNAME\tPLACE\tREFUSED\tTO DO")
	for _, open := range []bool{false, true} {
		for i := range v.Items {
			r := &v.Items[i]
			if (r.Problem == "") != open {
				continue
			}
			state, todo := "gets data", ""
			if !open {
				closed++
				state, todo = "CLOSED", recipientProblems[r.Problem]+": "+howToOpen(r)
			}
			putf(t, "%s\t%s\t%s\t%s\t%d\t%s\n", state, recipientKinds[r.Kind], dash(safeField(r.Name)), placeWords(r), r.Refused, dash(todo))
		}
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	if v.Unread {
		putln(s.out(), "the store is locked: the recipients set in the admin panel are not listed")
	}
	if closed > 0 {
		putf(s.out(), "closed: %d; a closed recipient gets no data until its place is set\n", closed)
	}
	return nil
}

// recipientsText is alertText of the closed recipients.
func recipientsText(a *alertView) string {
	names := make([]string, 0, len(a.Names))
	for _, n := range a.Names {
		names = append(names, safeField(n))
	}
	return fmt.Sprintf("%d recipients of data get none, their settings do not say where they keep it (%s): aldapctl privacy recipients", a.Accounts, strings.Join(names, ", "))
}
