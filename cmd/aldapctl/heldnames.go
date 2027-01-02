package main

// This file: the accounts with a name that belonged to another entry of the
// directory and the decision about them (SPEC §50.3).

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// heldName mirrors api.HeldName.
type heldName struct {
	Account  string        `json:"account"`
	Key      string        `json:"key"`
	DN       string        `json:"dn"`
	Upstream string        `json:"upstream"`
	Since    time.Time     `json:"since"`
	Former   []formerEntry `json:"former"`
}

// formerEntry mirrors api.FormerEntry.
type formerEntry struct {
	Key      string     `json:"key"`
	Account  string     `json:"account,omitempty"`
	Unasked  bool       `json:"unasked"`
	Blocked  bool       `json:"blocked"`
	Reason   string     `json:"reason,omitempty"`
	Until    *time.Time `json:"until,omitempty"`
	Inactive bool       `json:"inactive"`
	Password bool       `json:"password"`
	TOTP     bool       `json:"totp"`
	Erased   bool       `json:"erased"`
	Role     string     `json:"role,omitempty"`
}

// namePair mirrors api.NamePair.
type namePair struct {
	Key    string `json:"key"`
	Former string `json:"former,omitempty"`
}

// namesDecided mirrors api.NamesDecided.
type namesDecided struct {
	As      string        `json:"as"`
	Decided []nameDecided `json:"decided"`
	Waiting []string      `json:"waiting"`
	Links   []string      `json:"links"`
}

// nameDecided mirrors api.NameDecided.
type nameDecided struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	Former  string `json:"former"`
}

func (c *client) HeldNames(ctx context.Context) ([]heldName, error) {
	var v []heldName
	return v, c.getJSON(ctx, "/v1/held-names", &v)
}

// DecideNames decides whether accounts that wait are the same persons (as
// "same") or others ("other").
func (c *client) DecideNames(ctx context.Context, as string, names []namePair) (namesDecided, error) {
	in := struct {
		As    string     `json:"as"`
		Names []namePair `json:"names"`
	}{as, names}
	var v namesDecided
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/held-names", in, &v)
}

// kept says what the store has of a former entry.
func (f formerEntry) kept() string {
	var out []string
	if f.Blocked {
		text := "blocked"
		if f.Until != nil {
			text += " until " + fmtTime(*f.Until)
		}
		if f.Reason != "" {
			text += " (" + f.Reason + ")"
		}
		out = append(out, text)
	}
	if f.Inactive {
		out = append(out, "locked for inactivity")
	}
	if f.Password {
		out = append(out, "Insigno password")
	}
	if f.TOTP {
		out = append(out, "2FA")
	}
	if f.Erased && !f.Password && !f.TOTP {
		out = append(out, "Insigno password or 2FA, deleted when its term ended")
	}
	if f.Role != "" {
		out = append(out, "role "+f.Role)
	}
	return dash(strings.Join(out, "; "))
}

// writeHeldNames prints the accounts that wait, a line for each entry that had
// the name before.
func writeHeldNames(s *session, list []heldName) error {
	tw := table(s.out())
	putln(tw, "ACCOUNT\tKEY\tDN\tSINCE\tEARLIER ACCOUNT\tEARLIER KEY\tDIRECTORY SAYS\tKEPT OF IT")
	for _, n := range list {
		for _, f := range n.Former {
			putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.Account, n.Key, n.DN, fmtTime(n.Since), dash(f.Account), f.Key,
				yesNo(f.Unasked, "no answer yet", "gone"), f.kept())
		}
	}
	return tw.Flush()
}

func cmdUserHeld(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.HeldNames(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(list)
	}
	if len(list) == 0 {
		putln(s.out(), "no account waits for a decision about its name")
		return nil
	}
	return writeHeldNames(s, list)
}

// cmdUserAdmit shows the accounts named as they wait, asks for a confirmation
// and decides about exactly the entries shown.
func cmdUserAdmit(s *session, args []string) error {
	if s.o.as != "same" && s.o.as != "other" {
		return usagef("user admit: --as same (the same person) or --as other (another person) is required")
	}
	if s.o.former != "" && len(args) > 1 {
		return usagef("user admit: --former goes with one account")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.HeldNames(s.ctx())
	if err != nil {
		return err
	}
	chosen, err := chooseHeld(list, args, s.o.former)
	if err != nil {
		return err
	}
	if err := writeHeldNames(s, chosen); err != nil {
		return err
	}
	action := "decide that this is another person: nothing of the earlier account passes"
	if s.o.as == "same" {
		action = "decide that this is the same person: a block and a lock for inactivity of the earlier account apply, an Insigno password and 2FA do not pass"
	}
	if err := s.confirm(action); err != nil {
		return err
	}
	for len(chosen) > 0 {
		n := fitHeld(chosen)
		if err := decideHeld(s, c, chosen[:n]); err != nil {
			return err
		}
		chosen = chosen[n:]
	}
	return nil
}

// maxPairs is how many pairs the API takes at once (maxNames of package api).
const maxPairs = 200

// fitHeld is how many of the accounts, at least one, go into one request with
// every entry they wait because of.
func fitHeld(chosen []heldName) int {
	pairs := 0
	for i := range chosen {
		if pairs += len(chosen[i].Former); pairs > maxPairs && i > 0 {
			return i
		}
	}
	return len(chosen)
}

// decideHeld decides about the accounts shown with one request and says what
// came of each.
func decideHeld(s *session, c *client, chosen []heldName) error {
	var pairs []namePair
	for _, n := range chosen {
		for _, f := range n.Former {
			pairs = append(pairs, namePair{Key: n.Key, Former: f.Key})
		}
	}
	out, err := c.DecideNames(s.ctx(), s.o.as, pairs)
	if err != nil {
		return err
	}
	for _, n := range chosen {
		if !slices.ContainsFunc(out.Decided, func(d nameDecided) bool { return d.Key == n.Key }) {
			putf(s.out(), "%s: nothing was done, it no longer waits because of these entries\n", n.Account)
			continue
		}
		text := "may sign in unless it is blocked"
		switch {
		case slices.Contains(out.Waiting, n.Key):
			text = "still waits because of another entry; see user held"
		case slices.Contains(out.Links, n.Key):
			text = "starts with a link; see user link and user totp-link"
		}
		putf(s.out(), "%s: %s person, %s\n", n.Account, yesNo(out.As == "same", "the same", "another"), text)
	}
	return nil
}

// chooseHeld returns the accounts the arguments name, each once. With the key of
// one former entry, only that entry is decided about.
func chooseHeld(list []heldName, args []string, former string) ([]heldName, error) {
	var chosen []heldName
	for _, arg := range args {
		n, err := findHeld(list, arg)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(chosen, func(h heldName) bool { return h.Key == n.Key }) {
			continue
		}
		if former != "" {
			i := slices.IndexFunc(n.Former, func(f formerEntry) bool { return f.Key == former })
			if i < 0 {
				return nil, usagef("user admit: %s does not wait because of the key %s; see user held", n.Account, former)
			}
			n.Former = n.Former[i : i+1]
		}
		chosen = append(chosen, n)
	}
	return chosen, nil
}

// findHeld returns the account that waits by its name or key.
func findHeld(list []heldName, arg string) (heldName, error) {
	var found []heldName
	for _, n := range list {
		if n.Key == arg {
			return n, nil
		}
		if strings.EqualFold(n.Account, arg) || strings.EqualFold(n.DN, arg) {
			found = append(found, n)
		}
	}
	switch len(found) {
	case 0:
		return heldName{}, usagef("user admit: %s does not wait for a decision; see user held", arg)
	case 1:
		return found[0], nil
	}
	return heldName{}, usagef("user admit: %s accounts named %s wait; name one by its key, see user held", strconv.Itoa(len(found)), arg)
}
