package main

// This file: the applications (SPEC §32.9): profile show, profile users
// and app logins. The same data as the pages of the admin console; the
// technical password is never shown.

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// appView mirrors api.ProfileView.
type appView struct {
	profileView
	Title     string       `json:"title,omitempty"`
	Settings  []appSetting `json:"settings"`
	Selection appSelection `json:"selection"`
	Fields    []appField   `json:"fields"`
	TechLogin *techLogin   `json:"tech_login,omitempty"`
	People    *int         `json:"people,omitempty"`

	RepeatedCodes *repeatedCodes `json:"repeated_codes,omitempty"`
}

// repeatedCodes mirrors api.RepeatedCodes.
type repeatedCodes struct {
	Refusals int       `json:"refusals"`
	People   int       `json:"people"`
	Last     time.Time `json:"last"`
}

// appSetting mirrors api.Setting.
type appSetting struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Origin string `json:"origin"`
}

// appSearch mirrors vdir.SelectionSearch.
type appSearch struct {
	Base   string `json:"base"`
	Filter string `json:"filter,omitempty"`
}

// appSelection mirrors api.Selection.
type appSelection struct {
	Searches         []appSearch `json:"searches"`
	Sources          []appSearch `json:"sources"`
	Groups           []string    `json:"groups,omitempty"`
	AnyGroups        []string    `json:"any_groups,omitempty"`
	Nested           bool        `json:"nested,omitempty"`
	Conditions       []string    `json:"conditions,omitempty"`
	Exclude          string      `json:"exclude,omitempty"`
	DisabledExcluded bool        `json:"disabled_excluded"`
}

// appField mirrors api.FieldRule.
type appField struct {
	Name     string `json:"name"`
	From     string `json:"from,omitempty"`
	Computed bool   `json:"computed,omitempty"`
	Mask     string `json:"mask,omitempty"`
}

// techLogin mirrors api.TechLogin.
type techLogin struct {
	Profile   string     `json:"profile"`
	Title     string     `json:"title,omitempty"`
	DN        string     `json:"dn"`
	Origin    string     `json:"origin"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	Failures  int        `json:"failures_day"`
	Addresses []struct {
		Address  string    `json:"address"`
		Failures int       `json:"failures"`
		Last     time.Time `json:"last"`
	} `json:"failures_by_address,omitempty"`
	Since time.Time `json:"since"`
}

// peoplePage mirrors api.PeoplePage.
type peoplePage struct {
	People  []person `json:"people"`
	Total   int      `json:"total"`
	Page    int      `json:"page"`
	PerPage int      `json:"per_page"`
}

// person mirrors api.Person.
type person struct {
	Account string        `json:"account"`
	Key     string        `json:"key"`
	DN      string        `json:"dn"`
	UPN     string        `json:"upn,omitempty"`
	Access  string        `json:"access"`
	Blocked bool          `json:"blocked"`
	NoTOTP  bool          `json:"no_totp,omitempty"`
	Via     string        `json:"via"`
	ViaDN   string        `json:"via_dn,omitempty"`
	Fields  []personField `json:"fields,omitempty"`
}

// personField mirrors api.UserField.
type personField struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

func (c *client) ProfileShow(ctx context.Context, name string) (appView, error) {
	var v appView
	return v, c.getJSON(ctx, "/v1/profiles/"+url.PathEscape(name), &v)
}

func (c *client) ProfileUsers(ctx context.Context, name, q string, page int) (peoplePage, error) {
	v := url.Values{}
	if q != "" {
		v.Set("q", q)
	}
	if page > 0 {
		v.Set("page", strconv.Itoa(page))
	}
	path := "/v1/profiles/" + url.PathEscape(name) + "/users"
	if len(v) > 0 {
		path += "?" + v.Encode()
	}
	var out peoplePage
	return out, c.getJSON(ctx, path, &out)
}

func (c *client) AppLogins(ctx context.Context) ([]techLogin, error) {
	var v []techLogin
	return v, c.getJSON(ctx, "/v1/apps/logins", &v)
}

func cmdProfileShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.ProfileShow(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	tw := table(s.out())
	for _, r := range appRows(v) {
		fmt.Fprintf(tw, "%s\t%s\n", r[0], r[1])
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if len(v.Fields) > 0 {
		fmt.Fprintln(s.out())
		tw = table(s.out())
		fmt.Fprintln(tw, "FIELD\tFROM\tCOMPUTED\tMASK")
		for _, f := range v.Fields {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Name, dash(f.From), mark(f.Computed), dash(f.Mask))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	fmt.Fprintln(s.out())
	tw = table(s.out())
	fmt.Fprintln(tw, "KEY\tVALUE\tFROM")
	for _, k := range v.Settings {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", k.Key, k.Value, k.Origin)
	}
	return tw.Flush()
}

// appRows are the lines of `profile show` before the fields and the keys:
// a name and its value.
func appRows(v appView) [][2]string {
	people := "- (no copy of the directory)"
	if v.People != nil {
		people = strconv.Itoa(*v.People)
	}
	rows := [][2]string{
		{"name", v.Name},
		{"title", dash(v.Title)},
		{"mode", v.Mode},
		{"listen", dash(strings.Join(v.Listen, ", "))},
		{"cache", v.Cache},
		{"virtual base", v.VirtualBase},
		{"people", people},
	}
	rows = append(rows, selectionRows(v.Selection)...)
	if t := v.TechLogin; t != nil {
		rows = append(rows, [2]string{"technical login", t.DN}, [2]string{"login from", t.Origin},
			[2]string{"last login", lastLogin(t)}, [2]string{"refused, last day", strconv.Itoa(t.Failures)})
		for _, a := range t.Addresses {
			rows = append(rows, [2]string{"refused from " + a.Address, fmt.Sprintf("%d, the last %s", a.Failures, fmtTime(a.Last))})
		}
	} else {
		rows = append(rows, [2]string{"technical login", "-"})
	}
	if x := v.RepeatedCodes; x != nil {
		rows = append(rows, [2]string{"used 2FA codes", fmt.Sprintf("%d refused right after a sign-in from the same address, people: %d, last %s; an application that signs in again with a saved password needs a profile without second_factor",
			x.Refusals, x.People, fmtTime(x.Last))})
	}
	return rows
}

// selectionRows tell who an application includes: each search of a sync
// with its resulting filter, then the parts of the filter.
func selectionRows(sel appSelection) [][2]string {
	var rows [][2]string
	for _, q := range sel.Searches {
		rows = append(rows, [2]string{"search", q.Base}, [2]string{"filter", dash(q.Filter)})
	}
	if len(sel.Groups) > 0 {
		rows = append(rows, [2]string{"in every group", strings.Join(sel.Groups, "; ")})
	}
	if len(sel.AnyGroups) > 0 {
		rows = append(rows, [2]string{"in one of the groups", strings.Join(sel.AnyGroups, "; ")})
	}
	if len(sel.Groups)+len(sel.AnyGroups) > 0 {
		rows = append(rows, [2]string{"nested groups", mark(sel.Nested)})
	}
	if len(sel.Conditions) > 0 {
		rows = append(rows, [2]string{"conditions", strings.Join(sel.Conditions, " ")})
	}
	if sel.Exclude != "" {
		rows = append(rows, [2]string{"excluded", sel.Exclude})
	}
	return append(rows, [2]string{"disabled accounts", yesNo(sel.DisabledExcluded, "left out", "included")})
}

// lastLogin is the last successful sign-in of a technical login, or the
// start of the record when there was none.
func lastLogin(t *techLogin) string {
	if t.LastLogin != nil {
		return fmtTime(*t.LastLogin)
	}
	return "none since " + fmtTime(t.Since)
}

func cmdProfileUsers(s *session, args []string) error {
	if s.o.page < 0 {
		return usageError{"--page must be 1 or more"}
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	p, err := c.ProfileUsers(s.ctx(), args[0], s.o.search, s.o.page)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(p)
	}
	if len(p.People) == 0 {
		if s.o.search != "" || p.Total > 0 {
			fmt.Fprintln(s.out(), "nobody on this page matches")
		} else {
			fmt.Fprintln(s.out(), "nobody: the copy of the directory has no people of this application")
		}
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "ACCOUNT\tACCESS\tBLOCKED\tWITHOUT 2FA\tINCLUDED BY\tFIELDS")
	for _, u := range p.People {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", u.Account, u.Access, mark(u.Blocked), mark(u.NoTOTP), viaText(u.Via, u.ViaDN), fieldsText(u.Fields))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	first := (p.Page-1)*p.PerPage + 1
	pages := (p.Total + p.PerPage - 1) / max(p.PerPage, 1)
	fmt.Fprintf(s.out(), "%d–%d of %d, page %d of %d\n", first, first+len(p.People)-1, p.Total, p.Page, pages)
	return nil
}

// viaText tells how a person is included: the kind and what it names.
func viaText(via, dn string) string {
	if dn == "" {
		return via
	}
	return via + " " + dn
}

// fieldsText lists the fields of user_fields a person has.
func fieldsText(fs []personField) string {
	parts := make([]string, 0, len(fs))
	for _, f := range fs {
		if len(f.Values) > 0 {
			parts = append(parts, f.Name+"="+strings.Join(f.Values, "; "))
		}
	}
	return dash(strings.Join(parts, ", "))
}

func cmdAppLogins(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ls, err := c.AppLogins(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(ls)
	}
	if len(ls) == 0 {
		fmt.Fprintln(s.out(), "no application has a technical login")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "APPLICATION\tDN\tFROM\tLAST LOGIN\tREFUSED, LAST DAY")
	for _, l := range ls {
		name := l.Profile
		if l.Title != "" {
			name += " (" + l.Title + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", name, l.DN, l.Origin, lastLogin(&l), l.Failures)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, l := range ls {
		for _, a := range l.Addresses {
			fmt.Fprintf(s.out(), "%s: %d refused from %s, the last %s\n", l.Profile, a.Failures, a.Address, fmtTime(a.Last))
		}
	}
	fmt.Fprintf(s.out(), "recorded since %s; the password is never shown\n", fmtTime(ls[0].Since))
	return nil
}

// cmdAppTransition sets the last day of the transition period of an
// application, as the console does: the day ends at 23:59:59 local time.
func cmdAppTransition(s *session, args []string) error {
	profile := args[0]
	var until *time.Time
	what := "return the end of the transition period of " + profile + " to transition_until of the configuration"
	if args[1] != "reset" {
		day, err := time.ParseInLocation(dayLayout, args[1], time.Local)
		if err != nil {
			return usagef("app transition: give a day as YYYY-MM-DD, or reset")
		}
		end := day.AddDate(0, 0, 1).Add(-time.Second)
		until = &end
		what = "end the transition period of " + profile + " with " + day.Format(dayLayout)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	if err := c.SetTransition(s.ctx(), profile, until); err != nil {
		return err
	}
	if until == nil {
		fmt.Fprintf(s.out(), "the end of the transition period of %s is transition_until again\n", profile)
		return nil
	}
	fmt.Fprintf(s.out(), "the transition period of %s ends %s\n", profile, until.Format("2006-01-02 15:04:05 MST"))
	return nil
}
