package main

// This file: the accounts of the directory copies: user list, user show,
// user link, user totp-link, user totp-reset and the passwords of
// applications; the administrators of the admin console
// (docs/aldapctl.md).

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// userView mirrors api.User.
type userView struct {
	Account     string        `json:"account"`
	Key         string        `json:"key"`
	DN          string        `json:"dn"`
	UPN         string        `json:"upn,omitempty"`
	Profiles    []string      `json:"profiles"`
	Access      string        `json:"access"`
	Expires     *time.Time    `json:"expires,omitempty"`
	Blocked     bool          `json:"blocked"`
	Held        bool          `json:"held"`
	OwnPassword bool          `json:"own_password"`
	TOTP        bool          `json:"totp"`
	Link        *userLinkInfo `json:"link,omitempty"`
	// TOTPLink is the valid link for connecting 2FA.
	TOTPLink *userLinkInfo `json:"totp_link,omitempty"`
}

// userLinkInfo mirrors api.UserLinkInfo.
type userLinkInfo struct {
	Purpose string    `json:"purpose"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// userLink mirrors api.UserLink.
type userLink struct {
	Account string    `json:"account"`
	Code    string    `json:"code"`
	Purpose string    `json:"purpose"`
	Expires time.Time `json:"expires"`
	// URL is the link as a full address, when the daemon knows the
	// address of the user page.
	URL string `json:"url"`
}

func (c *client) Users(ctx context.Context) ([]userView, error) {
	var v []userView
	return v, c.getJSON(ctx, "/v1/users", &v)
}

func (c *client) User(ctx context.Context, account string) (userView, error) {
	var v userView
	return v, c.getJSON(ctx, "/v1/users/"+url.PathEscape(account), &v)
}

func (c *client) UserLink(ctx context.Context, account string) (userLink, error) {
	var v userLink
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(account)+"/link", nil, &v)
}

func (c *client) UserTOTPReset(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(account)+"/totp", nil, nil)
}

// UserPasswordRemove removes the own password of an account.
func (c *client) UserPasswordRemove(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(account)+"/password", nil, nil)
}

func (c *client) UserLinkRevoke(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(account)+"/link", nil, nil)
}

// UserTOTPLink creates the link for connecting 2FA to an account that
// signs in with the password of the directory.
func (c *client) UserTOTPLink(ctx context.Context, account string) (userLink, error) {
	var v userLink
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/users/"+url.PathEscape(account)+"/totp-link", nil, &v)
}

func (c *client) UserTOTPLinkRevoke(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/users/"+url.PathEscape(account)+"/totp-link", nil, nil)
}

// appPasswordView mirrors api.UserAppPassword: never the password or its
// hash.
type appPasswordView struct {
	Profile string `json:"profile"`
	Title   string `json:"title"`
	// Kind is generated or own.
	Kind string    `json:"kind"`
	Set  time.Time `json:"set"`
	// Last is the last sign-in with it; nil before the first.
	Last *time.Time `json:"last,omitempty"`
	// Unused: the profile no longer takes passwords of applications (or
	// is gone); the record stays until it is revoked.
	Unused bool `json:"unused"`
}

func appPasswordsPath(account string) string {
	return "/v1/users/" + url.PathEscape(account) + "/app-passwords"
}

func (c *client) UserAppPasswords(ctx context.Context, account string) ([]appPasswordView, error) {
	var v []appPasswordView
	return v, c.getJSON(ctx, appPasswordsPath(account), &v)
}

// UserAppPasswordRevoke revokes the password of the application of one
// profile.
func (c *client) UserAppPasswordRevoke(ctx context.Context, account, profile string) error {
	return c.sendJSON(ctx, http.MethodDelete, appPasswordsPath(account)+"/"+url.PathEscape(profile), nil, nil)
}

// UserAppPasswordsRevoke revokes every password of applications of the
// account and returns how many there were.
func (c *client) UserAppPasswordsRevoke(ctx context.Context, account string) (int, error) {
	var v struct {
		Revoked int `json:"revoked"`
	}
	err := c.sendJSON(ctx, http.MethodDelete, appPasswordsPath(account), nil, &v)
	return v.Revoked, err
}

// mark renders a boolean column.
func mark(b bool) string { return yesNo(b, "yes", "no") }

func cmdUserList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	users, err := c.Users(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(users)
	}
	if len(users) == 0 {
		putln(s.out(), "no accounts: no profile has a copy of the directory yet")
		return nil
	}
	tw := table(s.out())
	putln(tw, "ACCOUNT\tACCESS\tBLOCKED\tINSIGNO PASSWORD\t2FA\tLINK UNTIL\tPROFILES")
	for _, u := range users {
		link := "-"
		if u.Link != nil {
			link = fmtTime(u.Link.Expires)
		}
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", u.Account, u.Access, mark(u.Blocked), mark(u.OwnPassword), mark(u.TOTP), link, strings.Join(u.Profiles, ","))
	}
	return tw.Flush()
}

func cmdUserShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	u, err := c.User(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(u)
	}
	tw := table(s.out())
	for _, r := range userRows(u) {
		putf(tw, "%s\t%s\n", r[0], r[1])
	}
	return tw.Flush()
}

// userRows are the lines of `user show`: a name and its value.
func userRows(u userView) [][2]string {
	rows := [][2]string{
		{"account", u.Account},
		{"upn", dash(u.UPN)},
		{"dn", u.DN},
		{"key", u.Key},
		{"profiles", dash(strings.Join(u.Profiles, ", "))},
		{"access", u.Access},
	}
	if u.Expires != nil {
		rows = append(rows, [2]string{"expires", fmtTime(*u.Expires)})
	}
	rows = append(rows, [2]string{"blocked here", mark(u.Blocked)}, [2]string{"waits for a decision", mark(u.Held)}, [2]string{"Insigno password", mark(u.OwnPassword)}, [2]string{"2FA", mark(u.TOTP)})
	return append(rows, [2]string{"link", linkRow(u.Link)}, [2]string{"2FA link", linkRow(u.TOTPLink)})
}

// linkRow describes a valid link of an account; "-" without one.
func linkRow(l *userLinkInfo) string {
	if l == nil {
		return "-"
	}
	return fmt.Sprintf("valid until %s, created by %s", fmtTime(l.Expires), dash(l.By))
}

func cmdUserLink(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("create a link for setting the password of " + args[0] + " (a link the account already has stops working)"); err != nil {
		return err
	}
	l, err := c.UserLink(s.ctx(), args[0])
	if err != nil {
		return err
	}
	return s.printLink(l)
}

// printLink writes a new link of the user page.
func (s *session) printLink(l userLink) error {
	// The code is printed once and kept nowhere: not in the store, not in
	// the events, not in the logs.
	putf(s.out(), "code for %s: %s\n", l.Account, l.Code)
	if l.URL != "" {
		putf(s.out(), "link: %s\n", l.URL)
	}
	putf(s.out(), "valid until %s, for one use; it is not shown again\n", fmtTime(l.Expires))
	return nil
}

func cmdUserLinkRevoke(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("revoke the link code of " + args[0]); err != nil {
		return err
	}
	if err := c.UserLinkRevoke(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "link code of %s revoked\n", args[0])
	return nil
}

func cmdUserTOTPLink(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("create a link for connecting the 2FA of " + args[0] + " (such a link the account already has stops working)"); err != nil {
		return err
	}
	l, err := c.UserTOTPLink(s.ctx(), args[0])
	if err != nil {
		return err
	}
	return s.printLink(l)
}

func cmdUserTOTPLinkRevoke(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("revoke the link code for connecting the 2FA of " + args[0]); err != nil {
		return err
	}
	if err := c.UserTOTPLinkRevoke(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "link code for connecting the 2FA of %s revoked\n", args[0])
	return nil
}

func cmdUserTOTPReset(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("disconnect the 2FA of " + args[0]); err != nil {
		return err
	}
	if err := c.UserTOTPReset(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "2FA of %s disconnected\n", args[0])
	return nil
}

// cmdUserPasswordRemove removes the own password of an account: the person
// signs in to the user page with the password of the directory again (SPEC
// §35.7). The removed password cannot be restored.
func cmdUserPasswordRemove(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("remove the Insigno password of " + args[0] + " (it cannot be restored)"); err != nil {
		return err
	}
	if err := c.UserPasswordRemove(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "Insigno password of %s removed\n", args[0])
	return nil
}

// lastSignIn renders the last sign-in with a password of an application;
// "-" before the first.
func lastSignIn(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return fmtTime(*t)
}

func cmdUserAppPasswords(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	list, err := c.UserAppPasswords(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		if list == nil {
			list = []appPasswordView{}
		}
		return s.printJSON(list)
	}
	if len(list) == 0 {
		putf(s.out(), "%s has no passwords of applications\n", args[0])
		return nil
	}
	tw := table(s.out())
	putln(tw, "PROFILE\tAPPLICATION\tKIND\tSET\tLAST SIGN-IN\tUNUSED")
	unused := false
	for _, p := range list {
		unused = unused || p.Unused
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Profile, dash(p.Title), p.Kind, fmtTime(p.Set), lastSignIn(p.Last), mark(p.Unused))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if unused {
		// UNUSED is not "never signed in" (that is LAST SIGN-IN "-").
		putln(s.out(), "unused: the application no longer takes a password of its own; the record stays until it is revoked")
	}
	return nil
}

// cmdUserAppPasswordRevoke revokes one password of an application, or
// all of them with --all. One of the two is required, so a forgotten
// profile never revokes every password.
func cmdUserAppPasswordRevoke(s *session, args []string) error {
	account, all := args[0], s.o.all
	if all == (len(args) == 2) {
		return usagef("user app-password-revoke: give a profile or --all, one of them")
	}
	if !all && strings.TrimSpace(args[1]) == "" {
		return usagef("user app-password-revoke: the profile is empty")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if all {
		if err := s.confirm("revoke the passwords of all applications of " + account); err != nil {
			return err
		}
		n, err := c.UserAppPasswordsRevoke(s.ctx(), account)
		if err != nil {
			return err
		}
		putf(s.out(), "passwords of the applications of %s revoked: %d\n", account, n)
		return nil
	}
	profile := args[1]
	if err := s.confirm("revoke the password of the application " + profile + " of " + account); err != nil {
		return err
	}
	if err := c.UserAppPasswordRevoke(s.ctx(), account, profile); err != nil {
		return err
	}
	putf(s.out(), "password of the application %s of %s revoked\n", profile, account)
	return nil
}

// adminView mirrors api.Admin.
type adminView struct {
	Account                string        `json:"account"`
	Key                    string        `json:"key"`
	Role                   string        `json:"role"`
	Access                 string        `json:"access"`
	Blocked                bool          `json:"blocked"`
	TOTP                   bool          `json:"totp"`
	TOTPOrigin             string        `json:"totp_origin,omitempty"`
	ConsolePassword        *time.Time    `json:"console_password,omitempty"`
	ConsolePasswordApplies bool          `json:"console_password_applies"`
	Link                   *userLinkInfo `json:"link,omitempty"`
	LastConsole            *time.Time    `json:"last_console,omitempty"`
}

// lostAdminView is an account that lost its role (GET /v1/admins/lost).
type lostAdminView struct {
	Account string     `json:"account"`
	Key     string     `json:"key"`
	Role    string     `json:"role"`
	Group   string     `json:"group,omitempty"`
	Waiting bool       `json:"waiting"`
	State   string     `json:"state,omitempty"`
	Since   time.Time  `json:"since"`
	Checked *time.Time `json:"checked,omitempty"`
	Deletes *time.Time `json:"deletes,omitempty"`
}

func (c *client) LostAdmins(ctx context.Context) ([]lostAdminView, error) {
	var v []lostAdminView
	return v, c.getJSON(ctx, "/v1/admins/lost", &v)
}

func (c *client) Admins(ctx context.Context) ([]adminView, error) {
	var v []adminView
	return v, c.getJSON(ctx, "/v1/admins", &v)
}

// adminTOTP renders how the 2FA of an administrator is connected: only
// "link" opens the console.
func adminTOTP(a adminView) string {
	switch {
	case !a.TOTP:
		return "no"
	case a.TOTPOrigin == "":
		return "yes"
	}
	return a.TOTPOrigin
}

// adminConsolePassword renders the console password of an administrator;
// "-" where the console asks for the password of the directory.
func adminConsolePassword(a adminView) string {
	switch {
	case !a.ConsolePasswordApplies:
		return "-"
	case a.ConsolePassword == nil:
		return "no"
	}
	return "set " + fmtTime(*a.ConsolePassword)
}

func cmdAdmins(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	admins, err := c.Admins(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(admins)
	}
	if len(admins) == 0 {
		putln(s.out(), "no administrators: [web.admin] has no role group or no group has members")
		return nil
	}
	tw := table(s.out())
	putln(tw, "ACCOUNT\tROLE\tACCESS\tBLOCKED\tADMIN PANEL PASSWORD\t2FA\tLINK UNTIL\tLAST SIGN-IN")
	for _, a := range admins {
		link, last := "-", "-"
		if a.Link != nil {
			link = fmtTime(a.Link.Expires)
		}
		if a.LastConsole != nil {
			last = fmtTime(*a.LastConsole)
		}
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.Account, a.Role, a.Access, mark(a.Blocked), adminConsolePassword(a), adminTOTP(a), link, last)
	}
	return tw.Flush()
}

// ConfirmLost confirms that the accounts with the keys lost their role; it
// returns the names of those that waited for it.
func (c *client) ConfirmLost(ctx context.Context, keys []string) ([]string, error) {
	in := struct {
		Keys []string `json:"keys"`
	}{keys}
	var v struct {
		Confirmed []string `json:"confirmed"`
	}
	err := c.sendJSON(ctx, http.MethodPost, "/v1/admins/lost", in, &v)
	return v.Confirmed, err
}

// lostState renders what the directory tells of a lost account.
func lostState(l lostAdminView) string {
	if l.Waiting {
		return "waits for a confirmation"
	}
	switch l.State {
	case "":
		return "not checked yet"
	case "active":
		return "left the group"
	}
	return l.State
}

func cmdAdminsLost(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	lost, err := c.LostAdmins(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(lost)
	}
	if len(lost) == 0 {
		putln(s.out(), "no account lost its role while keeping data here")
		return nil
	}
	return writeLost(s, lost)
}

// writeLost prints the accounts that lost their role.
func writeLost(s *session, lost []lostAdminView) error {
	tw := table(s.out())
	putln(tw, "ACCOUNT\tROLE\tGROUP\tSTATE\tSINCE\tDATA DELETED")
	for _, l := range lost {
		group, deletes := l.Group, "-"
		if group == "" {
			group = "-"
		}
		if l.Deletes != nil {
			deletes = fmtTime(*l.Deletes)
		}
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", l.Account, l.Role, group, lostState(l), fmtTime(l.Since), deletes)
	}
	return tw.Flush()
}

// cmdAdminsConfirmLoss confirms the loss of a role that waits since the role
// groups were not read in full.
func cmdAdminsConfirmLoss(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	lost, err := c.LostAdmins(s.ctx())
	if err != nil {
		return err
	}
	var chosen []lostAdminView
	var keys []string
	for _, arg := range args {
		var found []lostAdminView
		for _, l := range lost {
			if l.Waiting && (l.Key == arg || strings.EqualFold(l.Account, arg)) {
				found = append(found, l)
			}
		}
		switch {
		case len(found) == 0:
			return usagef("admins confirm-loss: %s does not wait for a confirmation; see admins lost", arg)
		case len(found) > 1:
			return usagef("admins confirm-loss: %d accounts named %s wait; name one by its key, see admins lost --json", len(found), arg)
		case !slices.Contains(keys, found[0].Key):
			chosen, keys = append(chosen, found[0]), append(keys, found[0].Key)
		}
	}
	if err := writeLost(s, chosen); err != nil {
		return err
	}
	if err := s.confirm("confirm that these accounts lost the role: their admin panel password and link are deleted"); err != nil {
		return err
	}
	done, err := c.ConfirmLost(s.ctx(), keys)
	if err != nil {
		return err
	}
	putf(s.out(), "confirmed: %s\n", strings.Join(done, ", "))
	return nil
}
