package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/term"
	"aldap/internal/upstream"
)

// session is one command with its options and the lazily built client.
type session struct {
	app *app
	o   *opts
	set []string
	c   *client
	// base is the context of the invocation (canceled by Ctrl+C).
	base context.Context
}

func (s *session) client() (*client, error) {
	if s.c != nil {
		return s.c, nil
	}
	co := s.o.conn
	if co.url == "" && co.socket == "" {
		co.socket = config.DefaultIPCSocket()
	}
	co.warn = func(msg string) { putf(s.app.stderr, "aldapctl: warning: %s\n", msg) }
	c, err := newClient(co)
	if err != nil {
		if errors.Is(err, errNoToken) || errors.Is(err, errSocketAndURL) {
			return nil, usageError{err.Error()}
		}
		return nil, err
	}
	s.c = c
	return c, nil
}

// ctx is the invocation context; each API call has its own timeout.
func (s *session) ctx() context.Context { return s.base }

// confirm asks y/n on a terminal; without one the command needs --yes.
// What it asks holds names from the core and the directory: characters
// that are not printed never reach the terminal.
func (s *session) confirm(action string) error {
	action = printable(action)
	if s.o.yes {
		return nil
	}
	if !s.app.interactive {
		return abortedError{action + ": not confirmed; pass --yes to run without a prompt"}
	}
	putf(s.app.stderr, "%s? [y/N] ", upperFirst(action))
	line, err := s.app.in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read confirmation: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return nil
	}
	return abortedError{action + ": aborted"}
}

// isSet reports whether the flag was given on the command line.
func (s *session) isSet(name string) bool { return slices.Contains(s.set, name) }

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (s *session) out() io.Writer { return s.app.stdout }

func (s *session) printJSON(v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return s.writeJSON(b.Bytes())
}

// writeJSON writes a JSON text of the server.
func (s *session) writeJSON(b []byte) error {
	_, err := s.out().Write(term.CleanJSON(b))
	return err
}

// writeText writes a text of the server as it is, for a file or another
// program; on a screen only what a screen may show.
func (s *session) writeText(b []byte) error {
	if s.app.screen {
		b = []byte(term.CleanText(string(b)))
	}
	_, err := s.out().Write(b)
	return err
}

func table(w io.Writer) *tabwriter.Writer { return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0) }

// fmtTime renders an API time in UTC; the zero time is "-".
func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// fmtDur renders a duration rounded to seconds (or ms below a second).
func fmtDur(d time.Duration) string {
	switch {
	case d <= 0:
		return "0s"
	case d < time.Second:
		return d.Round(time.Millisecond).String()
	}
	return d.Round(time.Second).String()
}

func fmtMS(ms float64) string { return fmt.Sprintf("%.1fms", ms) }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func yesNo(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

// targetOf decides ip or account for a lock key.
func targetOf(key string, account bool) string {
	if account {
		return "account"
	}
	if _, err := netip.ParseAddr(key); err == nil {
		return "ip"
	}
	return "account"
}

func cmdStatus(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	st, err := c.Status(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(st)
	}
	writeStatus(s.out(), st)
	return nil
}

func writeStatus(w io.Writer, st statusView) {
	putf(w, "aldap %s (%s)  uptime %s\n", dash(st.Version), dash(st.GoVersion), fmtDur(time.Duration(st.UptimeS)*time.Second))
	putf(w, "lockdown %s  learning %s  locks %d  attacks %d  events seq %d\n",
		yesNo(st.Lockdown, "ON", "off"), yesNo(st.Learning, "yes", "no"), st.LocksActive, st.AttacksActive, st.EventsSeq)
	for _, a := range st.Alerts {
		putf(w, "ALERT %s, since %s\n", alertText(a), fmtTime(a.Since))
	}
	profiles := slices.Clone(st.Profiles)
	sort.Strings(profiles)
	putf(w, "profiles: %s\n", dash(strings.Join(profiles, ", ")))
	for _, r := range st.Replicas {
		switch {
		case !r.Synced:
			putf(w, "copy of %s: not synced yet", r.Profile)
		default:
			putf(w, "copy of %s: %d accounts, age %s", r.Profile, r.Entries, fmtDur(time.Duration(r.AgeS)*time.Second))
			if r.Source == "disk" {
				fmt.Fprint(w, " (read from disk at start)")
			}
		}
		if r.Held {
			putf(w, "; a snapshot waits for review: aldapctl sync review %s", r.Profile)
		}
		putln(w, "")
	}
	for _, c := range st.WebContainers {
		putf(w, "web container %s (%s): outgoing connections %s\n", c.Name, c.App, egressText(c.Egress))
	}
	if len(st.Upstreams) == 0 {
		return
	}
	putln(w, "")
	tw := table(w)
	putln(tw, "UPSTREAM\tSERVER\tSTATE\tFAILS\tP50\tP95\tCAUSE\tLAST ERROR")
	for _, name := range sortedKeys(st.Upstreams) {
		for _, u := range st.Upstreams[name] {
			putf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", name, u.URL, u.State, u.ConsecutiveFailures, fmtMS(u.LatencyP50MS), fmtMS(u.LatencyP95MS),
				causeText(u.Cause, u.Suspended), dash(u.LastError))
		}
	}
	_ = tw.Flush() //nolint:errcheck // stdout
}

// egressText describes the limit of a web container; a state this version
// does not know is shown by its name.
func egressText(state string) string {
	switch state {
	case "tcp_udp":
		return "limited to the port of the core"
	case "tcp":
		return "limited to the port of the core over TCP, not limited over UDP"
	case "none":
		return "NOT LIMITED; its log tells why"
	}
	return dash(safeField(state))
}

// alertText describes an alert; a cause this version does not know is
// shown by its name.
func alertText(a alertView) string {
	object := safeField(a.Object)
	switch a.Cause {
	case alertDirectory:
		if a.Reason != "" {
			return fmt.Sprintf("directory %s: the service account is refused", object)
		}
		return fmt.Sprintf("directory %s: no server can be used", object)
	case alertStoreLocked:
		return fmt.Sprintf("the store is locked (%s)", dash(safeField(a.Reason)))
	case alertBackup:
		return backupText(a.Reason)
	case alertLockdown:
		return "the protection mode (lockdown) is on"
	case alertAttack:
		return fmt.Sprintf("attack: %s, accounts %d, addresses %d", object, a.Accounts, a.Addresses)
	case alertHeld:
		return fmt.Sprintf("a snapshot of %s waits for review: aldapctl sync review %s", object, object)
	case alertSeal:
		return sealText(a.Reason, a.Object)
	case alertEnded:
		return endedText(a.Reason)
	case alertRecipients:
		return recipientsText(&a)
	case alertBreached:
		return "no list of breached passwords yet, so new passwords are accepted without this check: aldapctl breached status"
	case alertTechnical:
		return fmt.Sprintf("application %s: %d wrong passwords of its technical login from its address %s, which stays open: check the password set in the application; if it is right, somebody types the name into its sign-in form", object, a.Failures, safeField(a.Address))
	case alertProxy:
		return fmt.Sprintf("web container %s: the address of a proxy, %s, arrives instead of the addresses of people, who share one limit of failed sign-ins: let the proxy send X-Forwarded-For, or take the address out of trusted_proxies", object, safeField(a.Address))
	case alertRecords:
		return recordsText(a, object)
	case alertNames:
		if a.Reason == namesLookAlike {
			return fmt.Sprintf("names of the own directory hold letters LDAP reads as others, %d in all: %s; rename them with ordinary letters", a.Accounts, object)
		}
		return fmt.Sprintf("the own directory has no group %s, a role group of [web.admin]: nobody has its role; create the group or correct the DN", object)
	case alertTerms:
		return termsText(a, object)
	case alertDisk:
		if a.FreePercent != nil {
			return fmt.Sprintf("disk space is running out: volume %s, %d%% free", object, *a.FreePercent)
		}
	}
	return strings.TrimSpace(safeField(a.Cause) + " " + object)
}

// backupText is alertText of the scheduled copies of the store.
func backupText(reason string) string {
	switch reason {
	case backupStale:
		return "the scheduled copies of the store are late"
	case backupAhead:
		return "a copy of the store is named with a time after the clock of the server: check the clock, then remove or rename it"
	}
	return fmt.Sprintf("the last scheduled copy of the store failed (%s)", dash(safeField(reason)))
}

// termsText is alertText of the terms of the law.
func termsText(a alertView, object string) string {
	if a.Reason == termsBreaches {
		return fmt.Sprintf("data breaches whose 72 hours end soon or are over: %d; the earliest end: %s", a.Accounts, object)
	}
	return fmt.Sprintf("requests about personal data without an answer, near or past the term to consider them: %d; the earliest term: %s", a.Accounts, object)
}

// recordsText is alertText of records of accounts.
func recordsText(a alertView, object string) string {
	switch a.Reason {
	case recordsTwoDirs:
		return fmt.Sprintf("several people have the same identifier (directories: %s), %d identifiers in all, %s among these people: none of them signs in until the identifier stands with one entry; if it is one directory connected twice, name the same server in both sections; disconnect a restored or a test copy of a directory", object, a.Accounts, dash(safeField(strings.Join(a.Names, ", "))))
	case recordsNoKey:
		return fmt.Sprintf("directory %s: %d accounts have no identifier that the service account can read, so these people cannot sign in: give it the right to read entryUUID, or objectGUID in Active Directory; where it has the right, the entries have none, and the directory has to create it", object, a.Accounts)
	case recordsNameHeld:
		return fmt.Sprintf("directory %s: %d accounts have a name that belonged to another entry, %s among them: they sign in nowhere until an administrator says whether it is the same person: aldapctl user held", object, a.Accounts, dash(safeField(strings.Join(a.Names, ", "))))
	case recordsAdmins:
		return fmt.Sprintf("the groups of the administrators were not read in full (%s): %d accounts lost their role but keep the admin panel password and links; check that the groups exist and that the service account can read their members, or confirm the loss: aldapctl admins confirm-loss", object, a.Accounts)
	case recordsCopyLoss:
		return fmt.Sprintf("application %s: the first copy of the directory after a change of settings lacks %d accounts that had access, so these people cannot sign in: check the directory of the application and its bases and filters", object, a.Accounts)
	}
	return strings.TrimSpace(safeField(a.Cause+" "+a.Reason) + " " + object)
}

// sealText and endedText say what is wrong with the seals of the logs and
// with the list of closed accesses.
func sealText(reason, log string) string {
	switch reason {
	case sealNotSet:
		return "the logs get no seals, and a restore from a backup lets deleted and blocked people in again: set privacy.seal_dir in the configuration file"
	case sealUnavailable:
		return "the seal of the logs is not written: check the volume of privacy.seal_dir"
	case sealLost:
		return fmt.Sprintf("records of the log «%s» are lost: check the free space of its volume and the log of the program", wordOf(logNames, log))
	case sealUnchecked:
		return fmt.Sprintf("the log «%s» cannot be read, so nobody knows whether it was changed: the log of the program says why; then aldapctl log verify", wordOf(logNames, log))
	}
	return "the logs do not match: aldapctl log verify"
}

func endedText(reason string) string {
	switch reason {
	case "missing":
		return "the list of deleted and blocked people was gone: after a restore from a backup, delete, disable or block again whoever lost the access after it, or put your copy of the list back"
	case "other":
		return "the list of deleted and blocked people is another one than the server knew, and the access of everybody it names was closed again: give the access back to whoever should have it, and make sure that this is your latest copy of the list"
	case "damaged":
		return "the list of deleted and blocked people has lines this server did not write: they do not count"
	}
	return "the list of deleted and blocked people is not written: check the volume of privacy.seal_dir"
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cmdUpstreams(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ups, err := c.Upstreams(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(ups)
	}
	tw := table(s.out())
	putln(tw, "UPSTREAM\tSERVER\tSTATE\tOK\tFAIL\tP50\tP95\tIDLE\tACTIVE\tLAST CHECK\tCAUSE\tLAST ERROR")
	for _, name := range sortedKeys(ups) {
		for _, u := range ups[name] {
			putf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%d\t%d\t%s\t%s\t%s\n", name, u.URL, u.State, u.ConsecutiveOK, u.ConsecutiveFail,
				fmtDur(time.Duration(u.P50)), fmtDur(time.Duration(u.P95)), u.IdleConns, u.ActiveConns, fmtTime(u.LastCheck), causeText(u.Cause, u.Suspended), dash(u.LastError))
		}
	}
	return tw.Flush()
}

// cmdUpstreamsCheck checks the servers of one upstream, or of every
// upstream, at once; after a refusal of the credentials of the service
// account its binds start again (SPEC §32.4, «Check now»).
func cmdUpstreamsCheck(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	names := args
	if len(names) == 0 {
		ups, err := c.Upstreams(s.ctx())
		if err != nil {
			return err
		}
		names = sortedKeys(ups)
	}
	if err := s.confirm("check the servers of " + strings.Join(names, ", ") + " now; the service account binds again"); err != nil {
		return err
	}
	for _, name := range names {
		if err := c.CheckUpstream(s.ctx(), name); err != nil {
			return err
		}
		putf(s.out(), "check of %s started (see aldapctl upstreams)\n", name)
	}
	return nil
}

// causeText tells why a server cannot be used: whether it does not answer
// or answers and refuses the service account (SPEC §32.4).
func causeText(c *upstream.Cause, suspended bool) string {
	if c == nil {
		return "-"
	}
	t := c.Text()
	if suspended {
		t += "; binds of the service account suspended"
	}
	return t
}

func cmdProfiles(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	ps, err := c.Profiles(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(ps)
	}
	tw := table(s.out())
	putln(tw, "NAME\tMODE\tTRANSPORT\tLISTEN\tUPSTREAM\tCACHE\tVIRTUAL BASE\tSOURCES")
	for _, p := range ps {
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Mode, p.Transport, strings.Join(p.Listen, ","), dash(p.Upstream), p.Cache, p.VirtualBase, p.subtrees())
	}
	return tw.Flush()
}

func cmdLocks(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	locks, err := c.Locks(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(locks)
	}
	if len(locks) == 0 {
		putln(s.out(), "no active locks")
		return nil
	}
	tw := table(s.out())
	putln(tw, "TARGET\tKEY\tUNTIL\tREMAINING\tFAILURES\tSOURCE\tSCOPE\tPROFILE\tREASON")
	for _, l := range locks {
		putf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", l.Target, l.Key, fmtTime(l.Until), fmtDur(l.Until.Sub(s.app.now())), l.Failures, l.Source, dash(l.Scope), dash(l.Profile), dash(l.Reason))
	}
	return tw.Flush()
}

func cmdUnlock(s *session, args []string) error {
	key := args[0]
	target := targetOf(key, s.o.account)
	scope, where := s.o.scope, ""
	switch {
	case s.o.profile != "" && scope != "":
		return usagef("unlock: give --profile or --scope, not both")
	case s.o.profile != "":
		scope, where = "app", " in "+s.o.profile
	case scope == "all":
		where = " in all applications"
	case scope == "directory":
		where = " in the directory"
	case scope != "":
		return usagef("unlock: --scope must be all or directory")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("unlock %s %s%s", target, key, where)); err != nil {
		return err
	}
	if err := c.Unlock(s.ctx(), target, key, scope, s.o.profile); err != nil {
		return err
	}
	putf(s.out(), "unlocked %s %s%s\n", target, key, where)
	return nil
}

func cmdLock(s *session, args []string) error {
	key := args[0]
	target := targetOf(key, s.o.account)
	if !slices.Contains(s.set, "for") {
		return usagef("lock: --for DURATION is required, e.g. --for 1h")
	}
	if s.o.forDur <= 0 {
		return usagef("lock: --for must be positive")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("lock %s %s for %s", target, key, s.o.forDur)); err != nil {
		return err
	}
	l, err := c.Lock(s.ctx(), target, key, s.o.forDur, s.o.reason)
	if err != nil {
		return err
	}
	putf(s.out(), "locked %s %s until %s\n", l.Target, l.Key, fmtTime(l.Until))
	return nil
}

func cmdLockdown(s *session, args []string) error {
	var on bool
	switch args[0] {
	case "on":
		on = true
	case "off":
	default:
		return usagef("lockdown: want on or off")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("switch lockdown " + args[0]); err != nil {
		return err
	}
	state, err := c.Lockdown(s.ctx(), on)
	if err != nil {
		return err
	}
	putf(s.out(), "lockdown %s\n", yesNo(state, "on", "off"))
	return nil
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// eventLine renders one event on one line.
func eventLine(r events.Record, layout string) string {
	var b strings.Builder
	ts := r.TS
	if t, err := time.Parse(time.RFC3339Nano, r.TS); err == nil {
		ts = t.UTC().Format(layout)
	}
	b.WriteString(ts)
	if r.Seq > 0 {
		// The records of the sign-in history have no sequence number.
		fmt.Fprintf(&b, " #%d", r.Seq)
	}
	fmt.Fprintf(&b, " %s %s", safeField(r.Event), safeField(r.Level))
	add := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, " %s=%s", k, safeField(v))
		}
	}
	add("profile", r.Profile)
	add("ip", r.ClientIP)
	add("account", r.Account)
	add("account_hash", r.AccountHash)
	add("reason", r.Reason)
	add("upstream", r.Upstream)
	for _, k := range sortedKeys(r.Data) {
		v := r.Data[k]
		var s string
		switch x := v.(type) {
		case string:
			s = x
		default:
			bs, err := json.Marshal(x)
			if err != nil {
				continue
			}
			s = string(bs)
		}
		add(k, s)
	}
	return b.String()
}

// safeField renders an event value for a terminal: a value with a space
// or any non-printable rune (CR, LF, ESC and other control characters an
// attacker can put into a bind name) is quoted, so it cannot forge or erase
// lines on the operator's screen.
func safeField(s string) string {
	if strings.ContainsRune(s, ' ') || !term.Printed(s) {
		return strconv.Quote(s)
	}
	return s
}

// safeValue renders the value of a configuration key like safeField. The
// JSON text of a value has its quotes and brackets already and gets no more.
func safeValue(s string) string {
	if term.Printed(s) && json.Valid([]byte(s)) {
		return s
	}
	return safeField(s)
}

// printable replaces every character that is not printed, a line break
// included, so that a text cannot move the cursor or rewrite a line.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}

// signinFlags are the flags of a selection of sign-ins (SPEC §38.5).
var signinFlags = []string{"account", "address", "app", "result", "since", "until"}

// eventsQuery is the query of aldapctl events; sel reports a selection
// of sign-ins.
func (s *session) eventsQuery(types []string) (q url.Values, sel bool, err error) {
	if _, e := strconv.ParseUint(s.o.since, 10, 64); e == nil {
		return nil, false, usagef("events: --since takes a time (RFC 3339) or a duration back from now, such as 24h or 7d; the sequence number of an event is --after N")
	}
	vals := map[string]string{"account": s.o.accountName, "address": s.o.address, "app": s.o.app,
		"result": s.o.result, "since": s.o.since, "until": s.o.until}
	q = afterQuery(s.o.after, s.o.limit, types)
	q.Del("after")
	for _, f := range signinFlags {
		if !slices.Contains(s.set, f) {
			continue
		}
		v := strings.TrimSpace(vals[f])
		if v == "" {
			return nil, false, usagef("events: --%s needs a value", f)
		}
		q.Set(f, v)
		sel = true
	}
	switch {
	case !sel && slices.Contains(s.set, "after"):
		q.Set("after", strconv.FormatUint(s.o.after, 10))
	case !sel:
	case s.o.follow:
		return nil, false, usagef("events: --follow streams new events; it does not go with --%s", strings.Join(signinFlags, ", --"))
	case slices.Contains(s.set, "after"):
		return nil, false, usagef("events: --after does not go with --%s", strings.Join(signinFlags, ", --"))
	}
	return q, sel, nil
}

func cmdEvents(s *session, _ []string) error {
	types := splitList(s.o.types)
	if s.o.limit < 0 || s.o.limit > 10000 {
		return usagef("events: --limit must be 1–10000")
	}
	q, sel, err := s.eventsQuery(types)
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	note := func(source string) {
		if sel && source == eventsFromBuffer {
			putln(s.app.stderr, "aldapctl: no sign-in history is kept; the selection covers the recent events in memory only")
		}
	}
	last := s.o.after
	if s.o.json {
		raw, source, err := c.EventsRaw(s.ctx(), q)
		if err != nil {
			return err
		}
		note(source)
		for _, r := range raw {
			var seq struct {
				Seq uint64 `json:"seq"`
			}
			_ = json.Unmarshal(r, &seq) //nolint:errcheck // seq only advances the follow cursor
			last = max(last, seq.Seq)
			if err := s.writeJSON(append(r, '\n')); err != nil {
				return err
			}
		}
	} else {
		recs, source, err := c.Events(s.ctx(), q)
		if err != nil {
			return err
		}
		note(source)
		for _, r := range recs {
			last = max(last, r.Seq)
			putf(s.out(), "%s\n", eventLine(r, time.RFC3339))
		}
	}
	if !s.o.follow {
		return nil
	}
	return c.Stream(s.ctx(), last, types, func(r events.Record) error {
		if s.o.json {
			return s.writeJSON(append(r.JSON(), '\n'))
		}
		_, err := io.WriteString(s.out(), term.CleanText(eventLine(r, time.RFC3339)+"\n"))
		return err
	}, func(err error) {
		putf(s.app.stderr, "aldapctl: event stream: %v; reconnecting\n", err)
	})
}

func cmdIndicators(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	format := s.o.format
	if s.o.json {
		if format != "" && format != "json" {
			return usagef("indicators: --json and --format %s conflict", format)
		}
		format = "json"
	}
	switch format {
	case "", "table":
	case "json", "stix-lite", "plain":
		b, err := c.IndicatorsRaw(s.ctx(), format, s.o.minScore)
		if err != nil {
			return err
		}
		if format == "plain" {
			return s.writeText(b)
		}
		return s.writeJSON(b)
	default:
		return usagef("indicators: --format must be table, json, stix-lite or plain")
	}
	b, err := c.IndicatorsRaw(s.ctx(), "json", s.o.minScore)
	if err != nil {
		return err
	}
	var list []indicatorView
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("decode indicators: %w", err)
	}
	if len(list) == 0 {
		putln(s.out(), "no indicators")
		return nil
	}
	tw := table(s.out())
	putln(tw, "TARGET\tKEY\tSCORE\tLOCKED\tREASONS\tFIRST SEEN\tLAST SEEN")
	for _, in := range list {
		putf(tw, "%s\t%s\t%.1f\t%s\t%s\t%s\t%s\n", in.Target, in.Key, in.Score, yesNo(in.Locked, "yes", "no"), strings.Join(in.Reasons, ","), fmtTime(in.FirstSeen), fmtTime(in.LastSeen))
	}
	return tw.Flush()
}

func cmdReload(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("reload the configuration"); err != nil {
		return err
	}
	if err := c.Reload(s.ctx()); err != nil {
		return err
	}
	putln(s.out(), "reloaded")
	return nil
}

// writeOut writes data to --out (0600, no overwrite without --force).
func (s *session) writeOut(data []byte) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if s.o.force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(s.o.out, flags, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists; pass --force to overwrite", s.o.out)
	}
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", s.o.out, err)
	}
	return nil
}

func cmdConfigGet(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	text, err := c.ConfigGet(s.ctx())
	if err != nil {
		return err
	}
	if s.o.out != "" {
		if err := s.writeOut([]byte(text)); err != nil {
			return err
		}
		putf(s.app.stderr, "wrote %s (secrets masked as ***: replace them or use *_file / *_env before config set)\n", s.o.out)
		return nil
	}
	return s.writeText([]byte(text))
}

// readConfigFile reads a configuration to upload (bounded like the API).
func readConfigFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Size() > 4<<20 {
		return "", fmt.Errorf("%s: larger than 4 MiB", path)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the file the administrator names on the command line
	return string(b), err
}

func cmdConfigSet(s *session, args []string) error {
	body, err := readConfigFile(args[0])
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("apply %s and reload", args[0])); err != nil {
		return err
	}
	res, err := c.ConfigPut(s.ctx(), body, false)
	if err != nil {
		return err
	}
	if res.Backup != "" {
		putf(s.out(), "applied and reloaded; previous file saved as %s\n", res.Backup)
	} else {
		putln(s.out(), "applied and reloaded")
	}
	if len(res.Overridden) > 0 {
		putln(s.app.stderr, "the new values of these keys do not apply, because the admin panel has values for them:")
		for _, k := range res.Overridden {
			putf(s.app.stderr, "  %s\n", safeField(k))
		}
		putln(s.app.stderr, "to apply the value of the file: aldapctl console reset <key>")
	}
	return nil
}

func cmdConfigValidate(s *session, args []string) error {
	body, err := readConfigFile(args[0])
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if _, err := c.ConfigPut(s.ctx(), body, true); err != nil {
		return err
	}
	putln(s.out(), "configuration is valid")
	return nil
}

func resultName(code int) string {
	if name, ok := ldap.LDAPResultCodeMap[uint16(code)]; ok && code >= 0 && code <= 0xffff { //nolint:gosec // bounds checked
		return name
	}
	return "unknown"
}

func cmdTest(s *session, args []string) error {
	if s.o.filter == "" {
		return usagef("test: --filter is required")
	}
	switch s.o.scope {
	case "", "base", "one", "sub":
	default:
		return usagef("test: --scope must be base, one or sub")
	}
	if s.o.size < 0 {
		return usagef("test: --size-limit must not be negative")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	res, err := c.Test(s.ctx(), args[0], testRequest{Base: s.o.base, Scope: s.o.scope, Filter: s.o.filter, Attrs: splitList(s.o.attrs), SizeLimit: s.o.size})
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(res)
	}
	w := s.out()
	putf(w, "result: %s (%d)  entries: %d  upstream queries: %d  %s\n", resultName(res.ResultCode), res.ResultCode, len(res.Entries), res.UpstreamQueries, fmtMS(res.DurationMS))
	putf(w, "effective filter: %s\n", dash(res.EffectiveFilter))
	if res.PostFilter != "" {
		putf(w, "post filter: %s\n", res.PostFilter)
	}
	if len(res.DeniedTerms) > 0 {
		putf(w, "denied terms: %s\n", strings.Join(res.DeniedTerms, ", "))
	}
	if len(res.DeniedAttrs) > 0 {
		putf(w, "denied attributes: %s\n", strings.Join(res.DeniedAttrs, ", "))
	}
	if res.Closed {
		putf(w, "closed: the application gets no data of people, its settings do not say where it keeps them: aldapctl privacy recipients\n")
	}
	if res.Honeytoken != "" {
		putf(w, "honeytoken: %s\n", res.Honeytoken)
	}
	for _, e := range res.Entries {
		putf(w, "\ndn: %s\n", e.DN)
		for _, k := range sortedKeys(e.Attrs) {
			for _, v := range e.Attrs[k] {
				putf(w, "%s: %s\n", k, v)
			}
		}
	}
	return nil
}

func cmdSync(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("sync the replica of profile " + args[0]); err != nil {
		return err
	}
	if err := c.Sync(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "sync of %s started (outcome: replica_synced or replica_sync_failed event)\n", args[0])
	return nil
}

func cmdSyncReview(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	h, err := c.Held(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(h)
	}
	writeHeld(s.out(), h)
	return nil
}

// writeHeld prints what a held snapshot changes.
func writeHeld(w io.Writer, h heldView) {
	putf(w, "profile %s  snapshot %s  synced %s\n", h.Profile, h.ID, h.SyncedAt.UTC().Format(time.RFC3339))
	putf(w, "current copy %d accounts, snapshot %d; removed or disabled: %d (%.1f%%)\n", h.Before, h.After, h.Lost, h.Percent)
	if len(h.Changes) == 0 {
		return
	}
	putln(w, "")
	tw := table(w)
	putln(tw, "CHANGE\tACCOUNT\tDN")
	for _, ch := range h.Changes {
		putf(tw, "%s\t%s\t%s\n", ch.Change, ch.Account, ch.DN)
	}
	_ = tw.Flush() //nolint:errcheck // stdout
}

func cmdSyncApprove(s *session, args []string) error { return syncDecide(s, args[0], "approve") }

func cmdSyncReject(s *session, args []string) error { return syncDecide(s, args[0], "reject") }

// syncDecide shows the held snapshot, asks for confirmation and decides
// on exactly that snapshot: a newer one held meanwhile is refused by the
// daemon (held_changed) and must be reviewed again.
func syncDecide(s *session, profile, decision string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	h, err := c.Held(s.ctx(), profile)
	if err != nil {
		return err
	}
	writeHeld(s.out(), h)
	action := "apply this snapshot to profile " + profile + " (" + strconv.Itoa(h.Lost) + " accounts lose access)"
	if decision == "reject" {
		action = "reject this snapshot of profile " + profile + " (the current copy stays)"
	}
	if err := s.confirm(action); err != nil {
		return err
	}
	if _, err := c.DecideHeld(s.ctx(), profile, decision, h.ID); err != nil {
		return err
	}
	if decision == "approve" {
		putf(s.out(), "snapshot %s applied to %s\n", h.ID, profile)
	} else {
		putf(s.out(), "snapshot %s rejected; %s keeps its current copy\n", h.ID, profile)
	}
	return nil
}

func cmdLearn(s *session, args []string) error {
	d := s.o.forDur
	if !slices.Contains(s.set, "for") {
		d = 24 * time.Hour
	}
	if d <= 0 {
		return usagef("baseline learn: --for must be positive")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("restart baseline learning for %s (process-wide)", d)); err != nil {
		return err
	}
	res, err := c.Learn(s.ctx(), args[0], d)
	if err != nil {
		return err
	}
	putf(s.out(), "learning until %s (scope %s)\n", fmtTime(res.Until), dash(res.Scope))
	return nil
}

func cmdRecordStart(s *session, args []string) error { return setRecording(s, args[0], true) }
func cmdRecordStop(s *session, args []string) error  { return setRecording(s, args[0], false) }

func setRecording(s *session, profile string, on bool) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	verb := yesNo(on, "start", "stop")
	if err := s.confirm(verb + " recording of profile " + profile); err != nil {
		return err
	}
	if err := c.Record(s.ctx(), profile, on); err != nil {
		return err
	}
	putf(s.out(), "recording of %s: %s\n", profile, yesNo(on, "on", "off"))
	return nil
}

func cmdVersion(s *session, _ []string) error {
	putf(s.out(), "%s\n", versionLine())
	return nil
}
