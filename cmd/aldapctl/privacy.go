package main

// This file: aldapctl privacy, the personal data section (SPEC §27) of
// server.mode = vault or standalone: the same actions as the page
// «Personal data» of the administrator console.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxTextsFile bounds the file with the texts of the notice.
const maxTextsFile = 1 << 20

// privacyLang is a text in both languages.
type privacyLang struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// privacyTexts are the texts of the administrator in the notice.
type privacyTexts struct {
	Intro  privacyLang `json:"intro"`
	Where  privacyLang `json:"where"`
	Abroad privacyLang `json:"abroad"`
}

type noticeVersion struct {
	N         int       `json:"n"`
	Published time.Time `json:"published"`
	By        string    `json:"by"`
}

// noticeView is GET /v1/privacy/notice without the documents.
type noticeView struct {
	Draft   privacyTexts   `json:"draft"`
	Current *noticeVersion `json:"current"`
	Next    int            `json:"next"`
	Stale   bool           `json:"stale"`
	Reasons []string       `json:"reasons"`
	// NoController: nothing is published until a controller is named.
	NoController bool            `json:"no_controller"`
	Read         int             `json:"read"`
	People       int             `json:"people"`
	Channels     []string        `json:"channels"`
	Versions     []noticeVersion `json:"versions"`
	URL          string          `json:"url"`
}

type privacyTermsView struct {
	ControllerName string         `json:"controller_name"`
	Contact        string         `json:"contact"`
	Days           map[string]int `json:"days"`
}

type privacyStored struct {
	ControllerName *string        `json:"controller_name,omitempty"`
	Contact        *string        `json:"contact,omitempty"`
	Days           map[string]int `json:"days,omitempty"`
}

type privacyRange struct {
	Key string `json:"key"`
	Min int    `json:"min"`
	Max int    `json:"max"`
}

type privacySettingsView struct {
	Configured privacyTermsView `json:"configured"`
	Stored     privacyStored    `json:"stored"`
	Effective  privacyTermsView `json:"effective"`
	Ranges     []privacyRange   `json:"ranges"`
}

func (c *client) PrivacyNotice(ctx context.Context) (json.RawMessage, noticeView, error) {
	b, err := c.request(ctx, http.MethodGet, "/v1/privacy/notice", "", nil)
	if err != nil {
		return nil, noticeView{}, err
	}
	var v noticeView
	return b, v, decodeInto("/v1/privacy/notice", b, &v)
}

func (c *client) PrivacyDraft(ctx context.Context, t privacyTexts) error {
	return c.sendJSON(ctx, http.MethodPut, "/v1/privacy/notice", t, nil)
}

func (c *client) PrivacyPublish(ctx context.Context, n int) (noticeVersion, error) {
	var v noticeVersion
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/notice/publish", map[string]int{"version": n}, &v)
}

func (c *client) PrivacyAcks(ctx context.Context, version int, user string) ([]byte, error) {
	q := url.Values{}
	if version > 0 {
		q.Set("version", strconv.Itoa(version))
	}
	if user != "" {
		q.Set("account", user)
	}
	return c.request(ctx, http.MethodGet, "/v1/privacy/acknowledgements?"+q.Encode(), "", nil)
}

func (c *client) PrivacySettings(ctx context.Context) (privacySettingsView, error) {
	var v privacySettingsView
	return v, c.getJSON(ctx, "/v1/privacy/settings", &v)
}

func (c *client) SetPrivacySettings(ctx context.Context, o privacyStored) (privacySettingsView, error) {
	var v privacySettingsView
	return v, c.sendJSON(ctx, http.MethodPut, "/v1/privacy/settings", o, &v)
}

func cmdPrivacyNotice(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	raw, v, err := c.PrivacyNotice(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		_, err := s.out().Write(append(raw, '\n'))
		return err
	}
	writeNotice(s.out(), v)
	return nil
}

func writeNotice(w io.Writer, v noticeView) {
	if v.NoController {
		fmt.Fprintln(w, "data controller: not named; set privacy.controller_name or the name of the organization before publishing")
	}
	if v.Current == nil {
		fmt.Fprintln(w, "version in force: none published; the user page asks nobody to read a notice")
	} else {
		fmt.Fprintf(w, "version in force: %d of %s by %s\n", v.Current.N, fmtTime(v.Current.Published), dash(v.Current.By))
		people := "?"
		if v.People >= 0 {
			people = strconv.Itoa(v.People)
		}
		fmt.Fprintf(w, "read by: %d of %s people\n", v.Read, people)
		if v.Stale {
			fmt.Fprintf(w, "out of date: %s; publish version %d\n", strings.Join(v.Reasons, ", "), v.Next)
		} else {
			fmt.Fprintln(w, "up to date")
		}
	}
	if v.URL != "" {
		fmt.Fprintf(w, "address without sign-in: %s\n", v.URL)
	}
	if len(v.Channels) > 0 {
		fmt.Fprintf(w, "notification channels (say in «abroad» whether their services are abroad): %s\n", strings.Join(v.Channels, ", "))
	}
	if len(v.Versions) > 0 {
		t := table(w)
		fmt.Fprintln(t, "VERSION\tPUBLISHED\tBY")
		for _, x := range v.Versions {
			fmt.Fprintf(t, "%d\t%s\t%s\n", x.N, fmtTime(x.Published), dash(x.By))
		}
		_ = t.Flush() //nolint:errcheck // terminal output
	}
}

// cmdPrivacyDraft keeps the texts of the administrator from a JSON file:
// {"intro": {"en": "", "uk": ""}, "where": {...}, "abroad": {...}}.
func cmdPrivacyDraft(s *session, _ []string) error {
	if s.o.texts == "" {
		return usagef("privacy notice draft: --texts FILE is required")
	}
	fi, err := os.Stat(s.o.texts)
	if err != nil {
		return err
	}
	if fi.Size() > maxTextsFile {
		return fmt.Errorf("%s: larger than 1 MiB", s.o.texts)
	}
	b, err := os.ReadFile(s.o.texts)
	if err != nil {
		return err
	}
	var t privacyTexts
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return fmt.Errorf("%s: %w", s.o.texts, err)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("save the draft of the data processing notice"); err != nil {
		return err
	}
	if err := c.PrivacyDraft(s.ctx(), t); err != nil {
		return err
	}
	fmt.Fprintln(s.out(), "draft saved; people see it once it is published (aldapctl privacy notice publish)")
	return nil
}

func cmdPrivacyPublish(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	_, v, err := c.PrivacyNotice(s.ctx())
	if err != nil {
		return err
	}
	if v.NoController {
		return errors.New("the notice names no data controller: set privacy.controller_name or the name of the organization first")
	}
	if v.Current != nil && !v.Stale {
		return fmt.Errorf("the notice did not change since version %d: nothing to publish", v.Current.N)
	}
	if err := s.confirm(fmt.Sprintf("publish version %d of the data processing notice (everyone reads it at the next sign-in to the user page)", v.Next)); err != nil {
		return err
	}
	p, err := c.PrivacyPublish(s.ctx(), v.Next)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "version %d published\n", p.N)
	return nil
}

// cmdPrivacyAcks exports the records of acknowledgement as CSV.
func cmdPrivacyAcks(s *session, _ []string) error {
	if (s.o.noticeVersion > 0) == (s.o.user != "") {
		return usagef("privacy acknowledgements: give --version N or --user NAME, one of them")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.PrivacyAcks(s.ctx(), s.o.noticeVersion, s.o.user)
	if err != nil {
		return err
	}
	if s.o.out != "" {
		if err := s.writeOut(b); err != nil {
			return err
		}
		fmt.Fprintf(s.app.stderr, "wrote %s\n", s.o.out)
		return nil
	}
	_, err = s.out().Write(b)
	return err
}

func cmdPrivacySettings(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.PrivacySettings(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	writePrivacySettings(s.out(), v)
	return nil
}

func writePrivacySettings(w io.Writer, v privacySettingsView) {
	t := table(w)
	fmt.Fprintln(t, "KEY\tIN FORCE\tFROM\tRANGE")
	from := func(stored bool) string { return yesNo(stored, "store", "configuration") }
	fmt.Fprintf(t, "controller_name\t%s\t%s\t-\n", dash(v.Effective.ControllerName), from(v.Stored.ControllerName != nil))
	fmt.Fprintf(t, "contact\t%s\t%s\t-\n", dash(v.Effective.Contact), from(v.Stored.Contact != nil))
	for _, r := range v.Ranges {
		_, stored := v.Stored.Days[r.Key]
		fmt.Fprintf(t, "%s\t%d\t%s\t%d-%d\n", r.Key, v.Effective.Days[r.Key], from(stored), r.Min, r.Max)
	}
	_ = t.Flush() //nolint:errcheck // terminal output
}

// cmdPrivacySettingsSet changes the values of [privacy] kept in the
// store: --set KEY=VALUE, an empty value goes back to the configuration.
func cmdPrivacySettingsSet(s *session, _ []string) error {
	if len(s.o.setList) == 0 {
		return usagef("privacy settings set: give at least one --set KEY=VALUE")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	cur, err := c.PrivacySettings(s.ctx())
	if err != nil {
		return err
	}
	want := cur.Stored
	want.Days = map[string]int{}
	for k, v := range cur.Stored.Days {
		want.Days[k] = v
	}
	var keys []string
	for _, kv := range s.o.setList {
		key, value, ok := strings.Cut(kv, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return usagef("--set %q: expected KEY=VALUE", kv)
		}
		keys = append(keys, key)
		switch {
		case key == "controller_name" || key == "contact":
			var p *string
			if value != "" {
				p = &value
			}
			if key == "contact" {
				want.Contact = p
			} else {
				want.ControllerName = p
			}
		case slices.ContainsFunc(cur.Ranges, func(r privacyRange) bool { return r.Key == key }):
			if value == "" {
				delete(want.Days, key)
				continue
			}
			n, err := strconv.Atoi(value)
			if err != nil {
				return usagef("--set %s: a whole number is expected", key)
			}
			want.Days[key] = n
		default:
			return usagef("--set %s: not a setting of [privacy]", key)
		}
	}
	if err := s.confirm("change " + strings.Join(keys, ", ") + " of [privacy] in the store"); err != nil {
		return err
	}
	v, err := c.SetPrivacySettings(s.ctx(), want)
	if err != nil {
		return err
	}
	writePrivacySettings(s.out(), v)
	return nil
}
