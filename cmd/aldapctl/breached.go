package main

// This file: aldapctl breached, the lists of breached passwords by link
// (/v1/breached, SPEC §31.8), and their keys of aldapctl settings. A link
// may carry a token: the API names a list by its position and its host,
// and the settings show a link as https://<host>/….

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/vault"
)

// breachedView mirrors api.BreachedStatus.
type breachedView struct {
	Off        bool   `json:"off"`
	Entries    int    `json:"entries"`
	Refresh    string `json:"refresh"`
	MaxEntries int    `json:"max_entries"`
	File       *struct {
		Entries int   `json:"entries"`
		Size    int64 `json:"size"`
	} `json:"file,omitempty"`
	Sources  []breachedSourceView `json:"sources"`
	Updating bool                 `json:"updating"`
	Stale    bool                 `json:"stale"`
}

// breachedSourceView mirrors api.BreachedSource: never the link.
type breachedSourceView struct {
	Index       int        `json:"index"`
	Host        string     `json:"host"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	Entries     int        `json:"entries"`
	Size        int64      `json:"size"`
	Error       string     `json:"error,omitempty"`
}

// breachedSettingsView mirrors api.BreachedSettings.
type breachedSettingsView struct {
	File                 bool     `json:"file"`
	Off                  bool     `json:"off"`
	ConfiguredURLs       []string `json:"configured_urls"`
	ConfiguredRefreshS   int64    `json:"configured_refresh_s"`
	ConfiguredMaxEntries int      `json:"configured_max_entries"`
	URLs                 []string `json:"urls"`
	RefreshS             int64    `json:"refresh_s"`
	MaxEntries           int      `json:"max_entries"`
	ConfiguredOnSignIn   string   `json:"configured_on_sign_in"`
	OnSignIn             string   `json:"on_sign_in"`
	MaxURLs              int      `json:"max_urls"`
	MinRefreshS          int64    `json:"min_refresh_s"`
	MaxRefreshS          int64    `json:"max_refresh_s"`
}

func (c *client) Breached(ctx context.Context) (breachedView, error) {
	var v breachedView
	return v, c.getJSON(ctx, "/v1/breached", &v)
}

func (c *client) BreachedUpdate(ctx context.Context) (breachedView, error) {
	var v breachedView
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/breached/update", nil, &v)
}

// sizeText writes a size in bytes, KiB or MiB.
func sizeText(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func writeBreached(w io.Writer, v breachedView) {
	if v.Off {
		fmt.Fprintln(w, "lists of breached passwords: off (vault.policy.breached_check = \"off\")")
		return
	}
	if len(v.Sources) == 0 {
		fmt.Fprintln(w, "no lists by link")
	} else {
		t := table(w)
		fmt.Fprintln(t, "INDEX\tHOST\tLAST SUCCESS\tENTRIES\tSIZE\tERROR")
		for _, s := range v.Sources {
			last, entries, size := "never", "-", "-"
			if s.LastSuccess != nil {
				last, entries, size = fmtTime(*s.LastSuccess), strconv.Itoa(s.Entries), sizeText(s.Size)
			}
			fmt.Fprintf(t, "%d\t%s\t%s\t%s\t%s\t%s\n", s.Index, s.Host, last, entries, size, dash(s.Error))
		}
		_ = t.Flush() //nolint:errcheck // terminal output
	}
	if f := v.File; f != nil {
		fmt.Fprintf(w, "list of the configuration file: %d entries, %s\n", f.Entries, sizeText(f.Size))
	}
	most := "all"
	if v.MaxEntries > 0 {
		most = "the first " + strconv.Itoa(v.MaxEntries)
	}
	fmt.Fprintf(w, "in force: %d different entries  refresh every %s  entries of each list: %s\n", v.Entries, dash(v.Refresh), most)
	if v.Updating {
		fmt.Fprintln(w, "a download is running")
	}
	if v.Stale {
		fmt.Fprintln(w, "WARNING: a list by link is older than twice the refresh interval or has not arrived; see ERROR and the events breached_list_failed")
	}
}

func cmdBreachedStatus(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Breached(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	writeBreached(s.out(), v)
	return nil
}

func cmdBreachedUpdate(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("download every list of breached passwords by link now"); err != nil {
		return err
	}
	v, err := c.BreachedUpdate(s.ctx())
	if err != nil {
		return err
	}
	fmt.Fprintln(s.out(), "download started (see aldapctl breached status)")
	writeBreached(s.out(), v)
	return nil
}

// Keys of the lists by link in aldapctl settings.
const (
	setBreached        = setPolicy + "breached_"
	setOnSignIn        = setPolicy + "breached_on_sign_in"
	setBreachedURLs    = setPolicy + "breached_urls"
	setBreachedRefresh = setPolicy + "breached_refresh"
	setBreachedMax     = setPolicy + "breached_max_entries"
	// breachedNone is the value of breached_urls for no link: only the
	// list of the configuration file.
	breachedNone = "none"
	// shortSuffix ends a link the API shows shortened.
	shortSuffix = "…"
)

// breachedOn reports settings that describe the lists by link and do not
// turn the comparison off.
func (v settingsView) breachedOn() bool {
	return v.Policy != nil && v.Policy.Breached.MaxURLs > 0 && !v.Policy.Breached.Off
}

// breachedRows are the keys of the lists by link.
func (v settingsView) breachedRows() []settingRow {
	if !v.breachedOn() {
		return nil
	}
	b, st := v.Policy.Breached, v.Policy.Stored
	links := breachedNone
	if len(b.URLs) > 0 {
		links = strings.Join(b.URLs, ",")
	}
	return []settingRow{
		{key: setBreachedURLs, value: links, stored: st.BreachedURLs != nil, rng: fmt.Sprintf("0-%d links", b.MaxURLs)},
		{key: setBreachedRefresh, value: ttlText(b.RefreshS), stored: st.BreachedRefresh != nil, rng: ttlText(b.MinRefreshS) + "-" + ttlText(b.MaxRefreshS)},
		{key: setBreachedMax, value: strconv.Itoa(b.MaxEntries), stored: st.BreachedMaxEntries != nil, rng: "0 = all"},
	}
}

// What a sign-in with a breached password does (breached_on_sign_in);
// the store keeps only warn or off.
const (
	onSignInWarn       = "warn"
	onSignInOff        = "off"
	onSignInMustChange = "must_change"
)

// onSignInOn reports settings that say what a sign-in with a breached
// password does and do not turn the comparison off.
func (v settingsView) onSignInOn() bool {
	return v.Policy != nil && v.Policy.Breached.OnSignIn != "" && !v.Policy.Breached.Off
}

// onSignInRows is the key of a sign-in with a breached password; while
// the file asks for a change at once the store cannot change it.
func (v settingsView) onSignInRows() []settingRow {
	if !v.onSignInOn() {
		return nil
	}
	b, st := v.Policy.Breached, v.Policy.Stored
	row := settingRow{key: setOnSignIn, value: b.OnSignIn, stored: st.BreachedOnSignIn != nil && b.ConfiguredOnSignIn != onSignInMustChange,
		rng: onSignInWarn + ", " + onSignInOff + "; " + onSignInMustChange + " only in the configuration"}
	if b.ConfiguredOnSignIn == onSignInMustChange {
		row.rng = onSignInMustChange + " in the configuration: not changed here"
	}
	return []settingRow{row}
}

// applyOnSignIn sets what a sign-in with a breached password does: warn
// or off; an empty value goes back to the configuration. must_change is
// set only in the configuration file, and the server refuses a change
// while the file sets it.
func (v settingsView) applyOnSignIn(r *settingsRequest, key, value string) error {
	if !v.onSignInOn() {
		return usagef("--set %s: the comparison with the lists of breached passwords is off or not kept here", key)
	}
	if value != "" && value != onSignInWarn && value != onSignInOff {
		return usagef("--set %s: warn or off (must_change is set only in the configuration file)", key)
	}
	if r.Policy == nil {
		r.Policy = &vault.PolicyOverride{}
	}
	r.Policy.BreachedOnSignIn = nil
	if value != "" {
		r.Policy.BreachedOnSignIn = &value
	}
	return nil
}

// breachedLinks collects the values of --set vault.policy.breached_urls:
// one link per value, in their order; an empty value (back to the
// configuration) or "none" (no link) stands alone.
type breachedLinks struct {
	reset bool
	lines []string
}

func (l *breachedLinks) given() bool { return l.reset || len(l.lines) > 0 }

// into puts the links given into the request.
func (l *breachedLinks) into(r *settingsRequest, v settingsView) error {
	if !l.given() {
		return nil
	}
	links, err := l.links(v)
	if err != nil {
		return err
	}
	r.Policy.BreachedURLs = links
	return nil
}

func (l *breachedLinks) add(value string) error {
	value = strings.TrimSpace(value)
	alone := value == "" || value == breachedNone
	if l.reset || alone && len(l.lines) > 0 || slices.Equal(l.lines, []string{breachedNone}) {
		return usagef("--set %s: an empty value or %s stands alone", setBreachedURLs, breachedNone)
	}
	if value == "" {
		l.reset = true
		return nil
	}
	l.lines = append(l.lines, value)
	return nil
}

// links checks the links against the settings and gives the value to
// send: a shortened link keeps the link in force at the same position,
// as in the console; the links of the file as shown go back to the file.
func (l *breachedLinks) links(v settingsView) (*[]string, error) {
	if l.reset {
		return nil, nil
	}
	lines := l.lines
	if slices.Equal(lines, []string{breachedNone}) {
		lines = []string{}
	}
	b := v.Policy.Breached
	if len(lines) > b.MaxURLs {
		return nil, usagef("--set %s: at most %d links", setBreachedURLs, b.MaxURLs)
	}
	if len(lines) > 0 && slices.Equal(lines, b.ConfiguredURLs) {
		return nil, nil
	}
	// The API puts the link of a shortened line back from the stored
	// links, or else from the configuration file.
	base := b.ConfiguredURLs
	if st := v.Policy.Stored.BreachedURLs; st != nil {
		base = *st
	}
	for i, line := range lines {
		if strings.HasSuffix(line, shortSuffix) && (i >= len(base) || base[i] != line) {
			return nil, usagef("--set %s: link %d is shortened and is not the link in force at that position; give the full link", setBreachedURLs, i+1)
		}
	}
	return &lines, nil
}

// applyBreached sets a key of the lists by link: a link per value, the
// interval as a duration, the number of entries.
func (v settingsView) applyBreached(r *settingsRequest, links *breachedLinks, key, value string) error {
	if !v.breachedOn() {
		return usagef("--set %s: the lists of breached passwords by link are off or not kept here", key)
	}
	if r.Policy == nil {
		r.Policy = &vault.PolicyOverride{}
	}
	switch key {
	case setBreachedURLs:
		return links.add(value)
	case setBreachedRefresh:
		r.Policy.BreachedRefresh = nil
		if value == "" {
			return nil
		}
		d, err := time.ParseDuration(value)
		if err != nil {
			return usagef("--set %s: a duration such as 168h is expected", key)
		}
		n := int64(d / time.Second)
		r.Policy.BreachedRefresh = &n
	case setBreachedMax:
		r.Policy.BreachedMaxEntries = nil
		if value == "" {
			return nil
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return usagef("--set %s: a whole number is expected (0 = all)", key)
		}
		r.Policy.BreachedMaxEntries = &n
	default:
		return usagef("--set %s: not a key of aldapctl settings", key)
	}
	return nil
}
