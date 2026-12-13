package main

// This file: marking users and groups of the own directory for deletion,
// restoring them and the mass actions over users (SPEC §25.9, §29.3):
// dir user delete|restore|disable and dir group delete|restore.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"aldap/internal/directory"
)

// The ?deleted= values of the lists: entries not marked for deletion,
// only marked ones, or both.
const (
	liveEntries   = "false"
	markedEntries = "true"
	anyEntries    = "any"
)

// bulkPath is the mass action route; maxBulkArgs is the most users one
// mass action takes.
const (
	bulkPath    = "/v1/dir/users/bulk"
	maxBulkArgs = directory.MaxBulk
)

// bulkConfirmAnswer mirrors the answer of a mass action over more
// accounts than privacy.mass_guard: the accounts it would change and the
// confirmation to send back with the same list.
type bulkConfirmAnswer struct {
	Count   int             `json:"count"`
	Items   []directory.Ref `json:"items"`
	Confirm string          `json:"confirm"`
}

// dirBulk sends a mass action; an answer asking for a confirmation comes
// back as the second value with a nil error.
func (c *client) dirBulk(s *session, in directory.BulkInput) (directory.BulkResult, *bulkConfirmAnswer, error) {
	var res directory.BulkResult
	body, err := json.Marshal(in)
	if err != nil {
		return res, nil, fmt.Errorf("encode %s: %w", bulkPath, err)
	}
	b, err := c.request(s.ctx(), http.MethodPost, bulkPath, "application/json", body)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == "confirm" {
		var ca bulkConfirmAnswer
		if err := decodeInto(bulkPath, b, &ca); err != nil {
			return res, nil, err
		}
		return res, &ca, nil
	}
	if err != nil {
		return res, nil, err
	}
	return res, nil, decodeInto(bulkPath, b, &res)
}

// confirmList asks to confirm a mass action over the accounts listed; the
// prompt is always on a terminal: --yes does not answer it (SPEC §25.9).
func (s *session) confirmList(action string, items []directory.Ref) error {
	if !s.app.interactive {
		return abortedError{action + ": more accounts than privacy.mass_guard; confirm the list on a terminal or through the API"}
	}
	fmt.Fprintf(s.app.stderr, "%s changes %d accounts, more than privacy.mass_guard:\n", upperFirst(action), len(items))
	for _, r := range items {
		fmt.Fprintf(s.app.stderr, "  %s\n", r.DN)
	}
	no := s.o.yes
	s.o.yes = false
	err := s.confirm(action + " of these " + strconv.Itoa(len(items)) + " accounts")
	s.o.yes = no
	return err
}

func cmdDirUserDelete(s *session, args []string) error {
	if len(args) > 1 {
		return s.dirBulk(directory.BulkDelete, args)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntryIn(s.ctx(), c, args[0], liveEntries, directory.KindUser)
	if err != nil {
		return err
	}
	u, err := c.DirUser(s.ctx(), id)
	if err != nil {
		return err
	}
	if err := s.confirm("mark user " + u.DN + " for deletion"); err != nil {
		return err
	}
	// The version read above: a user changed since is not marked.
	path := "/v1/dir/users/" + url.PathEscape(id) + "?version=" + strconv.FormatInt(u.Version, 10)
	if err := c.sendJSON(s.ctx(), http.MethodDelete, path, nil, &u); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "marked %s for deletion; aldapctl dir user restore %s brings it back\n", u.DN, u.UID)
	return nil
}

func cmdDirUserDisable(s *session, args []string) error {
	return s.dirBulk(directory.BulkDisable, args)
}

// dirBulk runs a mass action over the users refs name.
func (s *session) dirBulk(action string, refs []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, r := range refs {
		id, err := resolveEntryIn(s.ctx(), c, r, liveEntries, directory.KindUser)
		if err != nil {
			return err
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	what := "disable"
	if action == directory.BulkDelete {
		what = "mark for deletion"
	}
	if err := s.confirm(fmt.Sprintf("%s %d users", what, len(ids))); err != nil {
		return err
	}
	in := directory.BulkInput{Action: action, IDs: ids}
	res, ca, err := c.dirBulk(s, in)
	if err != nil {
		return err
	}
	if ca != nil {
		if err := s.confirmList(what, ca.Items); err != nil {
			return err
		}
		in.Confirm = ca.Confirm
		if res, ca, err = c.dirBulk(s, in); err != nil {
			return err
		}
		if ca != nil {
			return errors.New("the accounts changed after the list was shown; nothing was changed: run the command again")
		}
	}
	done := "disabled"
	if action == directory.BulkDelete {
		done = "marked for deletion"
	}
	for _, r := range res.Changed {
		fmt.Fprintf(s.out(), "%s %s\n", done, r.DN)
	}
	for _, r := range res.Unchanged {
		fmt.Fprintf(s.out(), "unchanged %s\n", r.DN)
	}
	fmt.Fprintf(s.out(), "%d %s, %d unchanged\n", len(res.Changed), done, len(res.Unchanged))
	return nil
}

func cmdDirUserRestore(s *session, args []string) error {
	var u directory.User
	if err := s.dirRestore("/v1/dir/users", directory.KindUser, args[0], &u); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "restored %s (version %d)\n", u.DN, u.Version)
	return nil
}

func cmdDirGroupDelete(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntryIn(s.ctx(), c, args[0], liveEntries, directory.KindGroup)
	if err != nil {
		return err
	}
	g, err := c.DirGroup(s.ctx(), id)
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("mark group %s with %d members for deletion", g.DN, len(g.Members))); err != nil {
		return err
	}
	path := "/v1/dir/groups/" + url.PathEscape(id) + "?version=" + strconv.FormatInt(g.Version, 10)
	if err := c.sendJSON(s.ctx(), http.MethodDelete, path, nil, &g); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "marked %s for deletion; aldapctl dir group restore %s brings it back\n", g.DN, g.CN)
	return nil
}

func cmdDirGroupRestore(s *session, args []string) error {
	var g directory.Group
	if err := s.dirRestore("/v1/dir/groups", directory.KindGroup, args[0], &g); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "restored %s with %d members (version %d)\n", g.DN, len(g.Members), g.Version)
	return nil
}

// dirRestore restores the marked entry ref of kind under path into out.
func (s *session) dirRestore(path, kind, ref string, out any) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	id, err := resolveEntryIn(s.ctx(), c, ref, markedEntries, kind)
	if err != nil {
		return err
	}
	if err := s.confirm("restore " + kind + " " + ref); err != nil {
		return err
	}
	return c.sendJSON(s.ctx(), http.MethodPost, path+"/"+url.PathEscape(id)+"/restore", nil, out)
}
