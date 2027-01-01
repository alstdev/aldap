package main

// This file: the applications of the console (SPEC §32.11) and the links
// of administrators for signing in to the console (SPEC §32.1) — the
// actions of the console on the host (SPEC §33.2). The core makes the
// checks of the console and applies the permissions of the configuration
// file; the technical password and the code of a link are printed once.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// appRequest mirrors api.AppRequest.
type appRequest struct {
	Name         string   `json:"name,omitempty"`
	Title        string   `json:"title"`
	Listen       string   `json:"listen"`
	Base         string   `json:"base"`
	Group        string   `json:"group"`
	Filter       string   `json:"filter"`
	Attrs        []string `json:"attrs"`
	SecondFactor bool     `json:"second_factor"`
	BindDN       string   `json:"bind_dn"`
	// Where the application keeps the data of people (SPEC §47.5).
	DataLocation  string `json:"data_location,omitempty"`
	TransferBasis string `json:"transfer_basis,omitempty"`
}

// appPatch mirrors api.AppPatch: nil keeps a value.
type appPatch struct {
	Title              *string   `json:"title,omitempty"`
	Listen             *string   `json:"listen,omitempty"`
	Base               *string   `json:"base,omitempty"`
	Group              *string   `json:"group,omitempty"`
	Filter             *string   `json:"filter,omitempty"`
	Attrs              *[]string `json:"attrs,omitempty"`
	SecondFactor       *bool     `json:"second_factor,omitempty"`
	BindDN             *string   `json:"bind_dn,omitempty"`
	Password           *string   `json:"password,omitempty"`
	AppPassword        *string   `json:"app_password,omitempty"`
	AppPasswordMaxAgeS *int64    `json:"app_password_max_age_s,omitempty"`
	InactiveAfter      *string   `json:"inactive_after,omitempty"`
	InactiveWarning    *string   `json:"inactive_warning,omitempty"`
	InactiveRestore    *string   `json:"inactive_restore,omitempty"`
	DataLocation       *string   `json:"data_location,omitempty"`
	TransferBasis      *string   `json:"transfer_basis,omitempty"`
	Reset              bool      `json:"reset,omitempty"`
}

// appSecret mirrors api.AppPassword.
type appSecret struct {
	Name     string `json:"name"`
	BindDN   string `json:"bind_dn"`
	Password string `json:"password"`
}

// appExport mirrors api.AppExport.
type appExport struct {
	Name string `json:"name"`
	TOML string `json:"toml"`
}

func appPath(name string) string { return "/v1/profiles/" + url.PathEscape(name) }

func (c *client) AppAdd(ctx context.Context, req appRequest) (appSecret, error) {
	var v appSecret
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/profiles", req, &v)
}

func (c *client) AppSet(ctx context.Context, name string, req appPatch) error {
	return c.sendJSON(ctx, http.MethodPatch, appPath(name), req, nil)
}

func (c *client) AppPassword(ctx context.Context, name string) (appSecret, error) {
	var v appSecret
	return v, c.sendJSON(ctx, http.MethodPost, appPath(name)+"/password", nil, &v)
}

func (c *client) AppDelete(ctx context.Context, name string) error {
	return c.sendJSON(ctx, http.MethodDelete, appPath(name), nil, nil)
}

func (c *client) AppExport(ctx context.Context, name string) (appExport, error) {
	var v appExport
	return v, c.getJSON(ctx, appPath(name)+"/toml", &v)
}

func (c *client) AdminLink(ctx context.Context, account string) (userLink, error) {
	var v userLink
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/admins/"+url.PathEscape(account)+"/link", nil, &v)
}

func (c *client) AdminLinkRevoke(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/admins/"+url.PathEscape(account)+"/link", nil, nil)
}

// attrsList splits --attrs.
func attrsList(s string) []string {
	out := []string{}
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// onOff reads --second-factor.
func onOff(v string) (bool, error) {
	switch v {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, usagef("--second-factor: on or off")
}

// printSecret prints a technical password: on standard output only, once.
func (s *session) printSecret(v appSecret, what string) {
	out := s.out()
	putf(out, "%s of %s\n", what, safeField(v.Name))
	putf(out, "technical login:    %s\n", safeField(v.BindDN))
	putf(out, "technical password: %s\n", safeField(v.Password))
	putf(out, "it is not shown again; a new one: aldapctl app password %s\n", safeField(v.Name))
}

func cmdAppAdd(s *session, args []string) error {
	var missing []string
	for _, f := range []string{"title", "listen", "base", "attrs", "bind-dn"} {
		if !s.isSet(f) {
			missing = append(missing, "--"+f)
		}
	}
	if len(missing) > 0 {
		return usagef("app add: %s required", strings.Join(missing, ", "))
	}
	req := appRequest{Name: args[0], Title: s.o.title, Listen: s.o.listen, Base: s.o.base, Group: s.o.group, Filter: s.o.filter,
		Attrs: attrsList(s.o.attrs), BindDN: s.o.bindDN, DataLocation: s.o.dataLocation, TransferBasis: s.o.transferBasis}
	if s.isSet("second-factor") {
		on, err := onOff(s.o.secondFactor)
		if err != nil {
			return err
		}
		req.SecondFactor = on
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("create the application " + args[0] + " of the admin panel"); err != nil {
		return err
	}
	v, err := c.AppAdd(s.ctx(), req)
	if err != nil {
		return err
	}
	s.printSecret(v, "application created: the technical login")
	return nil
}

// appValueFlags are the flags of app set, in the order of the help.
var appValueFlags = []string{"title", "listen", "base", "group", "filter", "attrs", "second-factor", "bind-dn", "password-mode", "app-password-mode", "app-password-max-age", "inactive-after", "inactive-warning", "inactive-restore", "data-location", "transfer-basis"}

func cmdAppSet(s *session, args []string) error {
	var req appPatch
	str := func(flag string, v string) *string {
		if !s.isSet(flag) {
			return nil
		}
		return &v
	}
	req.Title, req.Listen, req.Base, req.Group = str("title", s.o.title), str("listen", s.o.listen), str("base", s.o.base), str("group", s.o.group)
	req.Filter, req.BindDN = str("filter", s.o.filter), str("bind-dn", s.o.bindDN)
	req.Password, req.AppPassword = str("password-mode", s.o.passwordMode), str("app-password-mode", s.o.appPasswordMode)
	req.InactiveAfter, req.InactiveWarning = str("inactive-after", s.o.inactiveAfter), str("inactive-warning", s.o.inactiveWarning)
	req.InactiveRestore = str("inactive-restore", s.o.inactiveRestore)
	req.DataLocation, req.TransferBasis = str("data-location", s.o.dataLocation), str("transfer-basis", s.o.transferBasis)
	if r := req.InactiveRestore; r != nil && *r != "self" && *r != "admin" {
		return usagef("--inactive-restore: self or admin")
	}
	if s.isSet("attrs") {
		a := attrsList(s.o.attrs)
		req.Attrs = &a
	}
	if s.isSet("second-factor") {
		on, err := onOff(s.o.secondFactor)
		if err != nil {
			return err
		}
		req.SecondFactor = &on
	}
	if s.isSet("app-password-max-age") {
		if s.o.appPasswordMaxAge < 0 {
			return usagef("--app-password-max-age: 0 (no limit) or a duration, e.g. 2160h")
		}
		sec := int64(s.o.appPasswordMaxAge / time.Second)
		req.AppPasswordMaxAgeS = &sec
	}
	req.Reset = s.o.reset
	if req == (appPatch{}) {
		return usagef("app set: give a value to change (--%s) or --reset", strings.Join(appValueFlags, ", --"))
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	what := "change the application " + args[0]
	if req.Reset {
		what = "return the values the admin panel set over the application " + args[0] + " to the configuration file and apply the values given"
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	if err := c.AppSet(s.ctx(), args[0], req); err != nil {
		return err
	}
	putf(s.out(), "application %s changed\n", args[0])
	return nil
}

func cmdAppPassword(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("reissue the technical password of " + args[0] + " (the old one stops at once)"); err != nil {
		return err
	}
	v, err := c.AppPassword(s.ctx(), args[0])
	if err != nil {
		return err
	}
	s.printSecret(v, "new technical password: the technical login")
	return nil
}

func cmdAppDelete(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("delete the application " + args[0] + " of the admin panel with its technical password"); err != nil {
		return err
	}
	if err := c.AppDelete(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "application %s deleted\n", args[0])
	return nil
}

func cmdAppExport(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.AppExport(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.out != "" {
		if err := s.writeOut([]byte(v.TOML)); err != nil {
			return err
		}
		putf(s.app.stderr, "aldapctl: the table of %s written to %s\n", args[0], s.o.out)
		return nil
	}
	return s.writeText([]byte(v.TOML))
}

// ipcOnly refuses --url for a call the core serves on the IPC socket only.
func ipcOnly(s *session, cmd string) error {
	if s.o.conn.url != "" {
		return usagef("%s: works over the IPC socket only; run it on the host of aldap without --url", cmd)
	}
	return nil
}

func cmdAdminLink(s *session, args []string) error {
	if err := ipcOnly(s, "admin link"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("create a link for signing in to the admin panel for " + args[0] + " (a link the account already has stops working)"); err != nil {
		return err
	}
	l, err := c.AdminLink(s.ctx(), args[0])
	if err != nil {
		return notFoundAs(err, "admin link: "+args[0]+" has no role in the admin panel")
	}
	// The code is printed once and kept nowhere.
	out := s.out()
	putf(out, "code for %s: %s\n", safeField(l.Account), safeField(l.Code))
	putf(out, "valid until %s, for one use; it is not shown again\n", fmtTime(l.Expires))
	putf(out, "give it to %s: open <address of the admin panel>/connect#%s,\n", safeField(l.Account), safeField(l.Code))
	putf(out, "or open /connect of the admin panel and enter the user name %s and the code\n", safeField(l.Account))
	return nil
}

func cmdAdminLinkRevoke(s *session, args []string) error {
	if err := ipcOnly(s, "admin link-revoke"); err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("revoke the link of " + args[0] + " for signing in to the admin panel"); err != nil {
		return err
	}
	if err := c.AdminLinkRevoke(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "admin panel link of %s revoked\n", args[0])
	return nil
}

// notFoundAs replaces a 404 of the API with msg.
func notFoundAs(err error, msg string) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound && ae.Code == "not_found" {
		return errors.New(msg)
	}
	return err
}
