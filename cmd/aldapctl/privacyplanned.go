package main

// This file: aldapctl privacy planned, postpone and confirm: the planned
// deletion of the data of people (SPEC §27.5), the same actions as the
// console.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type plannedItem struct {
	ID        string    `json:"id"`
	Account   string    `json:"account"`
	Name      string    `json:"name"`
	DirID     string    `json:"dir_id"`
	Cause     string    `json:"cause"`
	Since     time.Time `json:"since"`
	Step      string    `json:"step"`
	Days      int       `json:"days"`
	Rule      string    `json:"rule"`
	Due       time.Time `json:"due"`
	At        time.Time `json:"at"`
	Waits     bool      `json:"waits,omitempty"`
	Postponed *struct {
		Until  time.Time `json:"until"`
		Reason string    `json:"reason"`
		By     string    `json:"by"`
	} `json:"postponed"`
}

type plannedView struct {
	Items []plannedItem `json:"items"`
	Held  *struct {
		Count int           `json:"count"`
		Token string        `json:"token"`
		At    time.Time     `json:"at"`
		Items []plannedItem `json:"items"`
	} `json:"held"`
	Next        time.Time `json:"next"`
	PostponeMax int       `json:"postpone_max_days"`
	MassGuard   int       `json:"mass_guard"`
}

type heldResult struct {
	Secrets    int `json:"secrets"`
	Anonymised int `json:"anonymised"`
	Skipped    int `json:"skipped"`
}

func (c *client) PlannedDeletion(ctx context.Context) (plannedView, error) {
	var v plannedView
	return v, c.getJSON(ctx, "/v1/privacy/planned", &v)
}

func (c *client) PostponeDeletion(ctx context.Context, id string, days int, reason string) (plannedItem, error) {
	var v plannedItem
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/planned/"+url.PathEscape(id)+"/postpone",
		map[string]any{"days": days, "reason": reason}, &v)
}

func (c *client) ConfirmHeld(ctx context.Context, token string) (heldResult, error) {
	var v heldResult
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/planned/held/confirm", map[string]string{"token": token}, &v)
}

// stepWords are the steps with the words of the console.
var stepWords = map[string]string{
	"secrets":   "delete the password, the authenticator app and the links",
	"anonymise": "anonymise the record",
}

// why tells why a step comes, with the words of the console.
func why(p *plannedItem) string {
	var b strings.Builder
	if p.Cause == "marked" {
		b.WriteString("marked for deletion " + p.Since.Local().Format(time.DateOnly))
	} else {
		b.WriteString("access closed " + p.Since.Local().Format(time.DateOnly))
	}
	if p.Rule == "anonymise_after_days" {
		fmt.Fprintf(&b, "; anonymised after %d days", p.Days)
	} else {
		fmt.Fprintf(&b, "; grace period %d days", p.Days)
	}
	if p.Waits {
		b.WriteString("; waits: the directory does not tell whether the account is gone")
	}
	if p.Postponed != nil {
		fmt.Fprintf(&b, "; postponed by %s: %s", p.Postponed.By, oneLine(p.Postponed.Reason))
	}
	return b.String()
}

// userOf is the user of a step: the account and the name, or the key of
// an account no copy names.
func userOf(p *plannedItem) string {
	if p.Account == "" {
		return "(account " + p.ID + ")"
	}
	return strings.TrimSpace(p.Account + " " + paren(p.Name))
}

func writePlanned(w io.Writer, items []plannedItem) {
	t := table(w)
	putln(t, "WHEN\tUSER\tWHAT\tWHY")
	for i := range items {
		p := &items[i]
		putf(t, "%s\t%s\t%s\t%s\n", p.At.Local().Format("2006-01-02 15:04"), userOf(p), stepWords[p.Step], why(p))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
}

// cmdPrivacyPlanned prints what is deleted or anonymised in the next 7
// days, and a held pass.
func cmdPrivacyPlanned(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.PlannedDeletion(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	if v.Held != nil {
		putf(s.out(), "deletion held: %d accounts at once, more than privacy.mass_guard (%d); check the list and run «aldapctl privacy confirm»\n\n",
			v.Held.Count, v.MassGuard)
	}
	if len(v.Items) == 0 {
		putln(s.out(), "nothing is deleted or anonymised in the next 7 days")
		return nil
	}
	writePlanned(s.out(), v.Items)
	putln(s.out(), "\nA notice comes 24 hours before a deletion. Backups and logs outside Insigno are not cleaned.")
	return nil
}

// plannedOf finds the step of a user, by user name or by the id the JSON
// output gives.
func plannedOf(v plannedView, user string) (plannedItem, bool) {
	all := v.Items
	if v.Held != nil {
		all = append(all, v.Held.Items...)
	}
	for _, p := range all {
		if p.ID == user || (p.Account != "" && strings.EqualFold(p.Account, user)) {
			return p, true
		}
	}
	return plannedItem{}, false
}

// cmdPrivacyPostpone puts off the next step of a user.
func cmdPrivacyPostpone(s *session, args []string) error {
	if s.o.days < 1 || strings.TrimSpace(s.o.reason) == "" {
		return usagef("privacy postpone: give --days (from 1 to privacy.postpone_max_days) and --reason")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.PlannedDeletion(s.ctx())
	if err != nil {
		return err
	}
	p, ok := plannedOf(v, args[0])
	if !ok {
		return fmt.Errorf("%s is not in the planned deletion of the next 7 days (aldapctl privacy planned)", args[0])
	}
	if s.o.days > v.PostponeMax {
		return usagef("--days %d: at most %d at a time; it can be postponed again", s.o.days, v.PostponeMax)
	}
	if err := s.confirm(fmt.Sprintf("postpone «%s» of %s by %d days", stepWords[p.Step], userOf(&p), s.o.days)); err != nil {
		return err
	}
	out, err := c.PostponeDeletion(s.ctx(), p.ID, s.o.days, s.o.reason)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(out)
	}
	putf(s.out(), "postponed: %s, at %s\n", stepWords[out.Step], out.At.Local().Format("2006-01-02 15:04"))
	return nil
}

// cmdPrivacyConfirm runs a held pass after the list is confirmed on a
// terminal: --yes does not answer it, like any mass action (SPEC §25.9).
func cmdPrivacyConfirm(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.PlannedDeletion(s.ctx())
	if err != nil {
		return err
	}
	if v.Held == nil {
		putln(s.out(), "no deletion is held")
		return nil
	}
	action := "run the held deletion of " + strconv.Itoa(v.Held.Count) + " accounts"
	if !s.app.interactive {
		return abortedError{action + ": confirm the list on a terminal or through the API"}
	}
	writePlanned(s.app.stderr, v.Held.Items)
	no := s.o.yes
	s.o.yes = false
	err = s.confirm(action)
	s.o.yes = no
	if err != nil {
		return err
	}
	res, err := c.ConfirmHeld(s.ctx(), v.Held.Token)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(res)
	}
	putf(s.out(), "secrets deleted: %d, anonymised: %d, waiting: %d\n", res.Secrets, res.Anonymised, res.Skipped)
	return nil
}
