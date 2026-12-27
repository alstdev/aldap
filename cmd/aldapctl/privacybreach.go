package main

// This file: aldapctl privacy breaches, breach, register and compliance:
// the journal of data breaches (SPEC §27.10), the register of processing
// (SPEC §27.7) and the compliance page (SPEC §27.8), the same actions as
// the console.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// breachCountdown is the 72-hour countdown of a data breach.
const breachCountdown = 72 * time.Hour

// foundLayout is the layout of --found in local time.
const foundLayout = "2006-01-02 15:04"

type breach struct {
	ID        string     `json:"id"`
	What      string     `json:"what"`
	Found     time.Time  `json:"found"`
	Data      string     `json:"data"`
	Whose     string     `json:"whose"`
	People    int        `json:"people"`
	Effects   string     `json:"effects"`
	Measures  string     `json:"measures"`
	Authority string     `json:"authority"`
	Subjects  string     `json:"subjects"`
	Why       string     `json:"why"`
	Created   time.Time  `json:"created"`
	CreatedBy string     `json:"created_by"`
	Updated   *time.Time `json:"updated"`
	UpdatedBy string     `json:"updated_by"`
	Closed    *time.Time `json:"closed"`
	ClosedBy  string     `json:"closed_by"`
	Summary   string     `json:"summary"`
}

type breachList struct {
	Items []breach `json:"items"`
}

type complianceItem struct {
	ID        string         `json:"id"`
	State     string         `json:"state"`
	Missing   []string       `json:"missing"`
	Published bool           `json:"published"`
	Reasons   []string       `json:"reasons"`
	Terms     map[string]int `json:"terms"`
	Exported  *time.Time     `json:"exported"`
	Requests  []struct {
		Term  string `json:"term"`
		Count int    `json:"count"`
		Date  string `json:"date"`
		Late  bool   `json:"late"`
	} `json:"requests"`
	Marked *struct {
		At time.Time `json:"at"`
		By string    `json:"by"`
	} `json:"marked"`
	Scheduled  bool       `json:"scheduled"`
	LastBackup *time.Time `json:"last_backup"`
	Overdue    int        `json:"overdue"`
	// Closed counts the recipients that get nothing, Unread the people who
	// have not read the notice in force.
	Closed int `json:"closed"`
	Unread int `json:"unread"`
}

type complianceView struct {
	Items []complianceItem `json:"items"`
}

// decisions are the decisions on notifying with the words of the console.
var decisions = map[string]string{
	"undecided":    "not decided yet",
	"notified":     "notified",
	"not_notified": "not notified",
}

// breachFlags are the flags of the facts of a breach, by the JSON names.
var breachFlags = []struct{ flag, field string }{
	{"what", "what"}, {"found", "found"}, {"data", "data"}, {"whose", "whose"}, {"people", "people"},
	{"effects", "effects"}, {"measures", "measures"}, {"authority", "authority"}, {"subjects", "subjects"}, {"why", "why"},
}

func (c *client) Breaches(ctx context.Context) (breachList, error) {
	var v breachList
	return v, c.getJSON(ctx, "/v1/privacy/breaches", &v)
}

func (c *client) Breach(ctx context.Context, id string) (breach, error) {
	var v breach
	return v, c.getJSON(ctx, "/v1/privacy/breaches/"+url.PathEscape(id), &v)
}

func (c *client) CreateBreach(ctx context.Context, in map[string]any) (breach, error) {
	var v breach
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/breaches", in, &v)
}

func (c *client) PatchBreach(ctx context.Context, id string, in map[string]any) (breach, error) {
	var v breach
	return v, c.sendJSON(ctx, http.MethodPatch, "/v1/privacy/breaches/"+url.PathEscape(id), in, &v)
}

func (c *client) Register(ctx context.Context, lang string) ([]byte, error) {
	return c.request(ctx, http.MethodGet, "/v1/privacy/register?lang="+url.QueryEscape(lang), "", nil)
}

func (c *client) Compliance(ctx context.Context) (complianceView, error) {
	var v complianceView
	return v, c.getJSON(ctx, "/v1/privacy/compliance", &v)
}

func (c *client) MarkBackup(ctx context.Context) error {
	return c.sendJSON(ctx, http.MethodPost, "/v1/privacy/compliance/backup", struct{}{}, nil)
}

// breachState is the state of a breach in words at now.
func breachState(b *breach, now time.Time) string {
	if b.Closed != nil {
		return "closed " + b.Closed.Local().Format(time.DateOnly)
	}
	left := b.Found.Add(breachCountdown).Sub(now)
	if left <= 0 {
		return "open, the 72-hour countdown ended"
	}
	return fmt.Sprintf("open, %d h left of 72", int(left.Hours()))
}

// cmdPrivacyBreaches lists the journal of data breaches.
func cmdPrivacyBreaches(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Breaches(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	now := time.Now()
	t := table(s.out())
	putln(t, "ID\tLEARNED\tPEOPLE\tSTATE\tWHAT HAPPENED")
	for i := range v.Items {
		b := &v.Items[i]
		putf(t, "%s\t%s\t%d\t%s\t%s\n", b.ID, b.Found.Local().Format(foundLayout), b.People, breachState(b, now), shorten(b.What))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	if len(v.Items) == 0 {
		putln(s.out(), "no data breaches recorded")
	}
	return nil
}

// shortLen is the most characters of a text shown in a table or a question.
const shortLen = 60

// shorten keeps the first line of a text, at most shortLen characters.
func shorten(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	if r := []rune(s); len(r) > shortLen {
		return string(r[:shortLen-1]) + "…"
	}
	return s
}

// cmdPrivacyBreach shows one data breach.
func cmdPrivacyBreach(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.Breach(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(b)
	}
	writeBreach(s.out(), &b, time.Now())
	return nil
}

func writeBreach(w io.Writer, b *breach, now time.Time) {
	t := table(w)
	row := func(k, v string) {
		if v != "" {
			putf(t, "%s\t%s\n", k, strings.ReplaceAll(v, "\n", " "))
		}
	}
	row("id", b.ID)
	row("state", breachState(b, now))
	row("what happened", b.What)
	row("learned", b.Found.Local().Format(foundLayout))
	if b.Closed == nil {
		row("countdown ends", b.Found.Add(breachCountdown).Local().Format(foundLayout))
	}
	row("data", b.Data)
	row("whose data", b.Whose)
	row("people", fmt.Sprint(b.People))
	row("effects", b.Effects)
	row("measures", b.Measures)
	row("authority", decisions[b.Authority])
	row("people notified", decisions[b.Subjects])
	row("why", b.Why)
	row("recorded by", b.CreatedBy)
	row("changed by", b.UpdatedBy)
	row("closed by", b.ClosedBy)
	row("summary", b.Summary)
	_ = t.Flush() //nolint:errcheck // terminal output
}

// breachInput collects the flags of the facts given on the command line.
func breachInput(s *session) (map[string]any, error) {
	in := map[string]any{}
	for _, f := range breachFlags {
		if !s.isSet(f.flag) {
			continue
		}
		switch f.flag {
		case "people":
			in[f.field] = s.o.people
		case "found":
			t, err := time.ParseInLocation(foundLayout, s.o.found, time.Local)
			if err != nil {
				return nil, usagef("--found %q: give the local time as YYYY-MM-DD HH:MM", s.o.found)
			}
			in[f.field] = t
		case "authority", "subjects":
			v := s.o.authority
			if f.flag == "subjects" {
				v = s.o.subjects
			}
			if _, ok := decisions[v]; !ok {
				return nil, usagef("--%s %q: undecided, notified or not_notified", f.flag, v)
			}
			in[f.field] = v
		default:
			in[f.field] = *s.breachText(f.flag)
		}
	}
	return in, nil
}

// breachText is the value of a text flag of a breach.
func (s *session) breachText(flag string) *string {
	switch flag {
	case "what":
		return &s.o.what
	case "data":
		return &s.o.data
	case "whose":
		return &s.o.whose
	case "effects":
		return &s.o.effects
	case "measures":
		return &s.o.measures
	}
	return &s.o.why
}

// cmdPrivacyBreachAdd records a data breach.
func cmdPrivacyBreachAdd(s *session, _ []string) error {
	in, err := breachInput(s)
	if err != nil {
		return err
	}
	if strings.TrimSpace(s.o.what) == "" {
		return usagef("privacy breach add: give --what (what happened)")
	}
	if _, ok := in["found"]; !ok {
		in["found"] = time.Now()
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("record the data breach «" + shorten(s.o.what) + "» (the notification channels are told)"); err != nil {
		return err
	}
	b, err := c.CreateBreach(s.ctx(), in)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(b)
	}
	putf(s.out(), "breach %s recorded; the 72-hour countdown ends %s\n", b.ID, b.Found.Add(breachCountdown).Local().Format(foundLayout))
	return nil
}

// cmdPrivacyBreachSet changes the facts given of a data breach.
func cmdPrivacyBreachSet(s *session, args []string) error {
	in, err := breachInput(s)
	if err != nil {
		return err
	}
	if len(in) == 0 {
		return usagef("privacy breach set: give at least one of --what, --found, --data, --whose, --people, --effects, --measures, --authority, --subjects, --why")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.Breach(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if err := s.confirm("change the data breach «" + shorten(b.What) + "»"); err != nil {
		return err
	}
	b, err = c.PatchBreach(s.ctx(), args[0], in)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(b)
	}
	putf(s.out(), "breach %s changed\n", b.ID)
	return nil
}

// cmdPrivacyBreachClose closes a data breach with a summary.
func cmdPrivacyBreachClose(s *session, args []string) error {
	if strings.TrimSpace(s.o.summary) == "" {
		return usagef("privacy breach close: give --summary (what was done and changed so that it does not happen again)")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.Breach(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if err := s.confirm("close the data breach «" + shorten(b.What) + "»"); err != nil {
		return err
	}
	b, err = c.PatchBreach(s.ctx(), args[0], map[string]any{"summary": s.o.summary})
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(b)
	}
	putf(s.out(), "breach %s closed\n", b.ID)
	return nil
}

// cmdPrivacyRegister exports the register of processing as Markdown.
func cmdPrivacyRegister(s *session, _ []string) error {
	if s.o.lang != "en" && s.o.lang != "uk" {
		return usagef("privacy register: give --lang en or uk, the language of the register")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.Register(s.ctx(), s.o.lang)
	if err != nil {
		return err
	}
	return s.writeDocument(b)
}

// complianceTitles are the items of the compliance page in words.
var complianceTitles = map[string]string{
	"controller":    "name and address of the controller and the contact for personal data questions",
	"notice":        "the notice is published and up to date",
	"terms":         "retention terms are set",
	"breached_list": "the check of passwords against a list of breaches is on",
	"register":      "the register of processing was exported after the last change of settings",
	"requests":      "requests whose term runs out",
	"backup":        "the store is backed up (scheduled copies, or a mark of the administrator)",
	"breaches":      "no open breach whose 72-hour countdown has ended",
	"recipients":    "every recipient of data has a place",
	"notice_read":   "everyone has read the notice in force",
	"security_logs": "the events are kept for a year and copied to another system",
}

// logGaps are the reasons of the item security_logs in words.
var logGaps = map[string]string{
	"short_term":  "privacy.signin_history_days is less than 365: the events of an earlier incident may be gone",
	"no_receiver": "neither [events.syslog] nor [[events.webhook]] gets the events: who takes over the server can change its logs",
}

// complianceStates are the states in words.
var complianceStates = map[string]string{"done": "done", "action": "action needed", "unmarked": "not marked"}

// requestsNote counts the requests by the term that runs out.
func requestsNote(it *complianceItem) string {
	out := make([]string, 0, len(it.Requests))
	for _, r := range it.Requests {
		verb := "consider"
		if r.Term == "fulfill" {
			verb = "fulfill"
		}
		when := "by " + r.Date
		if r.Late {
			when = "the term passed " + r.Date
		}
		out = append(out, fmt.Sprintf("%d to %s, %s", r.Count, verb, when))
	}
	return strings.Join(out, "; ")
}

// complianceNote explains an item in one line; empty when nothing to add.
func complianceNote(it *complianceItem) string {
	switch it.ID {
	case "controller":
		if len(it.Missing) > 0 {
			return "not set: " + strings.Join(it.Missing, ", ") + "; see «privacy settings»"
		}
	case "notice":
		switch {
		case !it.Published:
			return "no version is published; see «privacy notice»"
		case len(it.Reasons) > 0:
			return "changed since the version in force: " + strings.Join(it.Reasons, ", ") + "; publish a new version"
		}
	case "terms":
		return fmt.Sprintf("grace_days %d, anonymise_after_days %d, copy_available_days %d, breach_log_days %d, signin_history_days %d, change_values_days %d",
			it.Terms["grace_days"], it.Terms["anonymise_after_days"], it.Terms["copy_available_days"], it.Terms["breach_log_days"], it.Terms["signin_history_days"], it.Terms["change_values_days"])
	case "breached_list":
		if it.State != "done" {
			return "vault.policy.breached_check = \"off\" in the configuration"
		}
	case "register":
		if it.Exported == nil {
			return "never exported; see «privacy register»"
		}
		return "last exported " + it.Exported.Local().Format(time.DateOnly)
	case "requests":
		return requestsNote(it)
	case "backup":
		return backupNote(it)
	case "breaches":
		if it.Overdue > 0 {
			return fmt.Sprintf("%d open; see «privacy breaches»", it.Overdue)
		}
	case "recipients", "notice_read":
		return peopleNote(it)
	case "security_logs":
		var out []string
		for _, rs := range it.Reasons {
			out = append(out, logGaps[rs])
		}
		return strings.Join(out, "; ")
	}
	return ""
}

// peopleNote explains the items of the recipients and of the readers.
func peopleNote(it *complianceItem) string {
	switch {
	case it.ID == "recipients" && it.Closed > 0:
		return fmt.Sprintf("%d without a place get nothing; see «privacy recipients»", it.Closed)
	case it.ID == "notice_read" && !it.Published:
		return "no version is published; see «privacy notice»"
	case it.ID == "notice_read" && it.Unread > 0:
		return fmt.Sprintf("%d have not read it; see «privacy notice unread»", it.Unread)
	}
	return ""
}

// backupNote explains the item of the backup: the scheduled copies, or
// the mark of the administrator.
func backupNote(it *complianceItem) string {
	if it.Scheduled {
		last := "none yet"
		if it.LastBackup != nil {
			last = it.LastBackup.Local().Format(time.DateTime)
		}
		if it.State == "action" {
			return "scheduled copies are failing; the last successful one: " + last + "; check the directory of copies"
		}
		return "scheduled copies; the last one: " + last
	}
	if it.Marked != nil {
		return "marked " + it.Marked.At.Local().Format(time.DateOnly) + " by " + it.Marked.By
	}
	return "the application cannot see this: «privacy compliance mark-backup» once you made sure"
}

// cmdPrivacyCompliance shows the compliance page.
func cmdPrivacyCompliance(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Compliance(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	t := table(s.out())
	putln(t, "#\tITEM\tSTATE\tNOTE")
	for i := range v.Items {
		it := &v.Items[i]
		putf(t, "%d\t%s\t%s\t%s\n", i+1, complianceTitles[it.ID], complianceStates[it.State], dash(complianceNote(it)))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	putln(s.out(), "gaps are warnings: nothing is blocked by them")
	return nil
}

// cmdPrivacyBackupMark records that the store is backed up.
func cmdPrivacyBackupMark(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("mark that the store is backed up (the application cannot check it)"); err != nil {
		return err
	}
	if err := c.MarkBackup(s.ctx()); err != nil {
		return err
	}
	putln(s.out(), "marked: the store is backed up")
	return nil
}
