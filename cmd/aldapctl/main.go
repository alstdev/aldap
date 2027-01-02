// Command aldapctl is the ALDAP control client.
// It talks to a running aldap instance over its API only: the IPC socket
// (named pipe on Windows) without a token, or TCP with --url and a token
// file. It never reads the daemon configuration or state files.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"aldap/internal/config"
	"aldap/internal/store"
)

// Build metadata, injected with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// Exit codes.
const (
	exitOK      = 0
	exitError   = 1
	exitUsage   = 2
	exitAborted = 3
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, interactive: isTerminal(os.Stdin) && isTerminal(os.Stdout),
		screen: isTerminal(os.Stdout), now: time.Now}
	code := a.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// isTerminal reports a character device (a console on Windows too).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// app is one invocation: its streams and the hooks tests replace.
type app struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	// interactive allows y/n prompts and the secret prompt.
	interactive bool
	// screen: stdout is a terminal.
	screen bool
	now    func() time.Time
	// askSecret reads a line without echo (default: a terminal prompt).
	askSecret func(ctx context.Context, prompt string, out io.Writer) (string, error)
	// rekey re-keys the store (default: (*store.Store).Rekey).
	rekey func(st *store.Store, oldHalf1, oldHalf2, newHalf1, newHalf2 []byte) error

	in *bufio.Reader
}

// usageError is a command line mistake (exit 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// abortedError is a state-changing command that was not confirmed (exit 3).
type abortedError struct{ msg string }

func (e abortedError) Error() string { return e.msg }

// opts holds every flag; a command accepts the subset its spec names.
type opts struct {
	conn connOpts

	yes    bool
	json   bool
	help   bool
	forDur time.Duration
	reason string
	// as and former are of user admit.
	as, former string
	account    bool
	follow     bool
	types      string
	after      uint64
	limit      int
	before     string
	// The selection of sign-ins (events, SPEC §38.5); --account takes a
	// name there.
	accountName string
	address     string
	app         string
	result      string
	since       string
	until       string
	format      string
	minScore    float64
	base        string
	filter      string
	attrs       string
	scope       string
	size        int
	profile     string
	out         string
	force       bool
	nEvents     int
	dir         string
	config      string
	// The own directory (dir commands).
	attrList   stringList
	memberList stringList
	removeList stringList
	search     string
	parent     string
	deleted    bool
	file       string
	files      []string
	seals      string
	fileFormat string
	unit       string
	update     bool
	apply      bool
	source     bool
	// The people of an application (profile users).
	page int
	// Every password of applications of an account (user
	// app-password-revoke).
	all bool
	// Personal data (privacy commands).
	texts         string
	noticeVersion int
	user          string
	setList       stringList
	closed        bool
	reqType       string
	note          string
	received      string
	comment       string
	outcome       string
	answer        string
	lang          string
	days          int
	// Data breaches (privacy breach commands).
	what      string
	found     string
	data      string
	whose     string
	people    int
	effects   string
	measures  string
	authority string
	subjects  string
	why       string
	summary   string
	// The age of passwords (passwords expiry) and the lock for inactivity
	// (inactivity).
	kind   string
	within time.Duration
	state  string
	// The applications of the console (app add, app set) and licenses.
	title             string
	listen            string
	group             string
	secondFactor      string
	bindDN            string
	dataLocation      string
	transferBasis     string
	passwordMode      string
	appPasswordMode   string
	appPasswordMaxAge time.Duration
	inactiveAfter     string
	inactiveWarning   string
	inactiveRestore   string
	reset             bool
	text              bool
}

// stringList is a flag that may be given several times.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// flagDoc describes one flag for the help text.
type flagDoc struct {
	name, arg, help string
}

var connFlagDocs = []flagDoc{
	{"socket", "PATH", "IPC socket, a named pipe on Windows (default " + config.DefaultIPCSocket() + "); no token"},
	{"url", "URL", "API over TCP: https://host:8636 (plain http on loopback only)"},
	{"token-file", "FILE", "bearer token for --url; tokens are never taken on the command line"},
	{"ca-file", "FILE", "CA certificates (PEM) for the API certificate (default: system roots)"},
	{"client-cert", "FILE", "client certificate (PEM) for API mTLS, with --client-key"},
	{"client-key", "FILE", "client key (PEM) for API mTLS"},
	{"timeout", "DURATION", "timeout of one API call (default 30s; log verify: 10m)"},
}

var optFlagDocs = map[string]flagDoc{
	"yes":                  {"yes", "", "confirm without a prompt (scripts); -y for short"},
	"json":                 {"json", "", "print the API answer as JSON"},
	"for":                  {"for", "DURATION", "duration, e.g. 30m, 1h, 24h"},
	"reason":               {"reason", "TEXT", "reason stored with the lock, the block or the postponement"},
	"account":              {"account", "", "lock, unlock: treat the key as an account even if it looks like an IP address"},
	"follow":               {"follow", "", "keep streaming new events (Ctrl+C stops); -f for short"},
	"types":                {"types", "LIST", "event types, comma separated (default: all)"},
	"after":                {"after", "SEQ", "events after this sequence number"},
	"before":               {"before", "ID", "config changes: the records before this one, by the id the last page printed"},
	"since":                {"since", "TIME", "events: sign-ins from this time, RFC 3339 or a duration back from now (30m, 24h, 7d)"},
	"until":                {"until", "TIME", "events: sign-ins before this time, RFC 3339 or a duration back from now"},
	"as":                   {"as", "WHO", "user admit: same (the same person) or other (another person)"},
	"former":               {"former", "KEY", "user admit: decide only about the earlier entry with this key"},
	"address":              {"address", "IP", "events: sign-ins from this IP address or network (CIDR)"},
	"app":                  {"app", "NAME", "events: sign-ins to this application (profile)"},
	"result":               {"result", "RESULT", "events: sign-ins with this result: ok, fail, blocked, lock or unlock"},
	"limit":                {"limit", "N", "at most N events (1–10000)"},
	"format":               {"format", "FMT", "table (default), json, stix-lite or plain"},
	"min-score":            {"min-score", "N", "only indicators with at least this score"},
	"base":                 {"base", "DN", "test: the search base (default: the virtual base of the profile); app: the subtree of the people of the application"},
	"filter":               {"filter", "FILTER", "LDAP filter, e.g. (uid=jdoe); test: required; app: the people must match it too, empty: none"},
	"attrs":                {"attrs", "LIST", "attributes, comma separated; app: those the application sees"},
	"scope":                {"scope", "SCOPE", "test: base, one or sub (default sub); unlock: all or directory, only the lock of all applications or of the directory"},
	"size-limit":           {"size-limit", "N", "size limit of the test search"},
	"profile":              {"profile", "NAME", "replay: profile to replay against (required); unlock: only the lock in this application; inactivity: only this application"},
	"out":                  {"out", "FILE", "output file"},
	"force":                {"force", "", "overwrite an existing output file"},
	"events":               {"events", "N", "number of recent events in the bundle (default 10000)"},
	"dir":                  {"dir", "DIR", "directory for the secret files (created 0700); existing files are never overwritten"},
	"config":               {"config", "FILE", "configuration file (default $" + config.EnvConfigPath + " or " + config.DefaultConfigPath + ")"},
	"attr":                 {"attr", "NAME=VALUE", "set an attribute of the entry; repeat for more; an empty value clears it"},
	"parent":               {"parent", "UNIT", "unit by name, DN or entryUUID; an empty value is the root of the directory"},
	"member":               {"member", "ENTRY", "add a member: a user (uid) or a group (cn), its DN or entryUUID; repeat for more"},
	"remove-member":        {"remove-member", "ENTRY", "remove a member, named like --member; repeat for more"},
	"search":               {"search", "TEXT", "only entries whose names or mail address contain TEXT"},
	"deleted":              {"deleted", "", "only entries marked for deletion"},
	"page":                 {"page", "N", "page of the list, from 1 (default 1)"},
	"all":                  {"all", "", "user app-password-revoke: every password of applications of the account instead of one profile; request revoke: every permission of the server and every request without an answer"},
	"file":                 {"file", "FILE", "dir import, dir apply: LDIF or CSV file to import, at most 10 MiB; log verify: file of events, also .gz (repeatable)"},
	"seals":                {"seals", "FILE", "log verify: copy of the file aldap-privacy-log.seals of privacy.seal_dir to compare the files with"},
	"file-format":          {"file-format", "FMT", "ldif or csv (default: by the extension of --file)"},
	"unit":                 {"unit", "UNIT", "import every entry into this unit: name, DN or entryUUID (default: the units of the file)"},
	"update":               {"update", "", "change existing entries that differ from the file"},
	"apply":                {"apply", "", "import after the check is confirmed (default: only the check)"},
	"source":               {"source", "", "import from the server of [migration] instead of a file"},
	"texts":                {"texts", "FILE", "JSON file with the texts of the notice: intro, where, abroad, each with en and uk"},
	"version":              {"version", "N", "the version of the data processing notice"},
	"user":                 {"user", "NAME", "the user name of a person"},
	"set":                  {"set", "KEY=VALUE", "set a value kept in the store; repeat for more; an empty value returns to the configuration"},
	"closed":               {"closed", "", "closed requests instead of those waiting for an answer"},
	"type":                 {"type", "TYPE", "copy, rectify, erase or object"},
	"note":                 {"note", "TEXT", "how the request came, at most 256 characters"},
	"received":             {"received", "DATE", "the day the request came, YYYY-MM-DD (default: today)"},
	"comment":              {"comment", "TEXT", "what the person asks, at most 1000 characters"},
	"outcome":              {"outcome", "done|refused", "the decision on the request"},
	"answer":               {"answer", "TEXT", "the answer the person sees, at most 2000 characters"},
	"lang":                 {"lang", "en|uk", "the language of the document: the notice, the copy of data or the register"},
	"days":                 {"days", "N", "postpone by N days, at most privacy.postpone_max_days at a time"},
	"what":                 {"what", "TEXT", "what happened, at most 4000 characters"},
	"found":                {"found", "TIME", "when you learned of it, local time YYYY-MM-DD HH:MM (default: now); the 72-hour countdown runs from it"},
	"data":                 {"data", "TEXT", "which data: the categories, one line"},
	"whose":                {"whose", "TEXT", "whose data: the categories of people, one line"},
	"people":               {"people", "N", "how many people; an estimate when not known exactly"},
	"effects":              {"effects", "TEXT", "the effects"},
	"measures":             {"measures", "TEXT", "the measures taken"},
	"authority":            {"authority", "DECISION", "the authority: undecided, notified or not_notified"},
	"subjects":             {"subjects", "DECISION", "the people whose data: undecided, notified or not_notified"},
	"why":                  {"why", "TEXT", "why the authority and the people were notified or not"},
	"summary":              {"summary", "TEXT", "what was done and changed so that it does not happen again"},
	"kind":                 {"kind", "KIND", "only this kind: main, console or app (passwords expiry); account or app (inactivity)"},
	"within":               {"within", "DURATION", "passwords expiry: the passwords whose age ends within DURATION or ended (default: vault.policy.expire_warning); inactivity: the locks that come within DURATION or came (default: vault.policy.inactive_warning), e.g. 720h"},
	"state":                {"state", "STATE", "inactivity: inactive_soon or inactive_locked: only the entries in this state"},
	"title":                {"title", "TEXT", "app: the name of the application for people"},
	"listen":               {"listen", "ADDR", "app: the address of an application of the admin panel, one of [web.admin] console_listen"},
	"group":                {"group", "DN", "app: the directory group the people must be members of; empty: none"},
	"second-factor":        {"second-factor", "on|off", "app: ask for a 2FA code after the password (for passwords of the directory the file must have the user page and cache.mode = \"replica\")"},
	"bind-dn":              {"bind-dn", "DN", "app: the DN of the technical login of an application of the admin panel"},
	"data-location":        {"data-location", "PLACE", "app: where the application keeps the data of people: own (servers of the organization) or the code of a country, e.g. DE; without it the application gets no data"},
	"transfer-basis":       {"transfer-basis", "TEXT", "app: the ground of the transfer to a country that needs one, e.g. the number of the contract"},
	"password-mode":        {"password-mode", "MODE", "app set, auth = \"local\": the passwords the application takes: main, per_profile or main_or_per_profile"},
	"app-password-mode":    {"app-password-mode", "MODE", "app set, auth = \"local\": how the password of the application is set: generated or own"},
	"app-password-max-age": {"app-password-max-age", "DURATION", "app set, auth = \"local\": the age of the passwords of the application, 0 = no limit, otherwise 24h or more"},
	"inactive-after":       {"inactive-after", "DURATION", "app set, mode = \"proxy\": lock the access of a person who has not signed in to the application for DURATION (24h-87600h); off: no lock; empty: vault.policy.app_inactive_after"},
	"inactive-warning":     {"inactive-warning", "DURATION", "app set: warn the person DURATION before the lock (24h-2160h); off: no warning; empty: vault.policy.inactive_warning"},
	"inactive-restore":     {"inactive-restore", "self|admin", "app set: who gives the access to the application back: self (the person, with a 2FA code) or admin"},
	"reset":                {"reset", "", "app set: return every value the admin panel set over an application of the file to the file first"},
	"text":                 {"text", "", "print the full license texts"},
}

// command is one CLI command (SPEC §8).
type command struct {
	name     string
	args     string
	summary  string
	mutating bool
	flags    []string
	min, max int
	run      func(s *session, args []string) error
}

// commands lists the CLI; the help text and the dispatcher read it.
var commands = []command{
	{name: "status", summary: "version, uptime, lockdown, profiles and upstream states", flags: []string{"json"}, run: cmdStatus},
	{name: "upstreams", summary: "upstream servers in detail", flags: []string{"json"}, run: cmdUpstreams},
	{name: "upstreams check", args: "[upstream]", summary: "check the servers of an upstream (default: every upstream) at once, also after the directory refused the service account", mutating: true, max: 1, run: cmdUpstreamsCheck},
	{name: "profiles", summary: "profiles without secrets", flags: []string{"json"}, run: cmdProfiles},
	{name: "profile show", args: "<name>", summary: "one application: who it includes, the fields it gets, its technical login and every key with where it comes from", flags: []string{"json"}, min: 1, max: 1, run: cmdProfileShow},
	{name: "profile users", args: "<name>", summary: "the people of the directory copy of an application and how each is included", flags: []string{"search", "page", "json"}, min: 1, max: 1, run: cmdProfileUsers},
	{name: "app logins", summary: "technical logins of the applications: last sign-in and refused sign-ins of the last day; never a password", flags: []string{"json"}, run: cmdAppLogins},
	{name: "app add", args: "<name>", summary: "create an application of the admin panel (needs [web.admin] console_apps = true); its technical password is shown once", mutating: true, flags: []string{"title", "listen", "base", "group", "filter", "attrs", "second-factor", "bind-dn", "data-location", "transfer-basis"}, min: 1, max: 1, run: cmdAppAdd},
	{name: "app set", args: "<name>", summary: "change the values given of an application of the admin panel, or the title, group, 2FA and passwords of an application of the file with profile.<name>.console = \"edit\"", mutating: true, flags: []string{"title", "listen", "base", "group", "filter", "attrs", "second-factor", "bind-dn", "password-mode", "app-password-mode", "app-password-max-age", "inactive-after", "inactive-warning", "inactive-restore", "data-location", "transfer-basis", "reset"}, min: 1, max: 1, run: cmdAppSet},
	{name: "app password", args: "<name>", summary: "reissue the technical password of an application of the admin panel; the old one stops at once, the new one is shown once", mutating: true, min: 1, max: 1, run: cmdAppPassword},
	{name: "app delete", args: "<name>", summary: "delete an application of the admin panel with its technical password", mutating: true, min: 1, max: 1, run: cmdAppDelete},
	{name: "app export", args: "<name>", summary: "an application of the admin panel as a table of the configuration file, to move it there; no password", flags: []string{"out", "force"}, min: 1, max: 1, run: cmdAppExport},
	{name: "app transition", args: "<profile> <day>|reset", summary: "end the transition period of an application with Insigno passwords at the end of a day (YYYY-MM-DD), instead of transition_until; reset returns to it; needs profile.<name>.console = \"edit\"", mutating: true, min: 2, max: 2, run: cmdAppTransition},
	{name: "locks", summary: "active IP and account locks", flags: []string{"json"}, run: cmdLocks},
	{name: "unlock", args: "<ip|account>", summary: "remove the locks of an IP address or an account (all, or one with --profile or --scope)", mutating: true, flags: []string{"account", "profile", "scope"}, min: 1, max: 1, run: cmdUnlock},
	{name: "lock", args: "<ip|account>", summary: "lock an IP address or an account", mutating: true, flags: []string{"for", "reason", "account"}, min: 1, max: 1, run: cmdLock},
	{name: "approval list", summary: "requests of people to confirm a sign-in that wait: account, application, address, until when", flags: []string{"json"}, run: cmdApprovalList},
	{name: "approval cancel", args: "<id>", summary: "cancel a request to confirm a sign-in, so the sign-in is refused; only the person can approve it", mutating: true, min: 1, max: 1, run: cmdApprovalCancel},
	{name: "blocks", summary: "Insigno blocks (accounts blocked here in every profile)", flags: []string{"json"}, run: cmdBlocks},
	{name: "user list", summary: "accounts of the directory copies: access state, Insigno password, 2FA (vault mode)", flags: []string{"json"}, run: cmdUserList},
	{name: "user show", args: "<account>", summary: "one account of the directory copies", flags: []string{"json"}, min: 1, max: 1, run: cmdUserShow},
	{name: "user held", summary: "accounts with a name that belonged to another entry of the directory: they sign in nowhere until an administrator decides; what is kept of the earlier account", flags: []string{"json"}, run: cmdUserHeld},
	{name: "user admit", args: "<account|key>...", summary: "decide about accounts of user held: --as same (the same person: a block and a lock for inactivity of the earlier account apply, an Insigno password and 2FA do not pass) or --as other (another person: nothing passes)", mutating: true, flags: []string{"as", "former"}, min: 1, max: 200, run: cmdUserAdmit},
	{name: "user link", args: "<account>", summary: "create the link code for setting an Insigno password; shown once", mutating: true, min: 1, max: 1, run: cmdUserLink},
	{name: "user totp-link", args: "<account>", summary: "create the link code for connecting 2FA to an account that signs in with the password of the directory; shown once", mutating: true, min: 1, max: 1, run: cmdUserTOTPLink},
	{name: "user totp-link-revoke", args: "<account>", summary: "revoke the valid link code for connecting 2FA of an account", mutating: true, min: 1, max: 1, run: cmdUserTOTPLinkRevoke},
	{name: "user link-revoke", args: "<account>", summary: "revoke the valid link code of an account", mutating: true, min: 1, max: 1, run: cmdUserLinkRevoke},
	{name: "user totp-reset", args: "<account>", summary: "disconnect the 2FA of an account", mutating: true, min: 1, max: 1, run: cmdUserTOTPReset},
	{name: "user password-remove", args: "<account>", summary: "remove the Insigno password of an account, with web.portal.password = \"directory\": the person signs in to the user page with the password of the directory and a 2FA code again", mutating: true, min: 1, max: 1, run: cmdUserPasswordRemove},
	{name: "user app-passwords", args: "<account>", summary: "passwords of applications of an account: application, how set, when set and last used; never a password", flags: []string{"json"}, min: 1, max: 1, run: cmdUserAppPasswords},
	{name: "user app-password-revoke", args: "<account> [<profile>]", summary: "revoke the password of one application of an account, or of all with --all; one of the two is required", mutating: true, flags: []string{"all"}, min: 1, max: 2, run: cmdUserAppPasswordRevoke},
	{name: "user require-change", args: "<account> <main|console|app> [<profile>]", summary: "require a new password before its next use: main (the Insigno password), console or app (one application; needs the profile)", mutating: true, min: 2, max: 3, run: cmdUserRequireChange},
	{name: "user block", args: "<account>", summary: "block an account in every profile until removed or --for has passed", mutating: true, flags: []string{"reason", "for"}, min: 1, max: 1, run: cmdUserBlock},
	{name: "user restore-access", args: "<account> [<profile>]", summary: "give back an account locked for inactivity or, with a profile, its access to one application; the time of inactivity counts again from now", mutating: true, min: 1, max: 2, run: cmdUserRestoreAccess},
	{name: "user unblock", args: "<account|key>", summary: "remove the Insigno block of an account, named as it is called now or by the key of the block", mutating: true, min: 1, max: 1, run: cmdUserUnblock},
	{name: "admins", summary: "administrators of the admin panel from the directory: role, access, admin panel password, 2FA, last sign-in", flags: []string{"json"}, run: cmdAdmins},
	{name: "admins lost", summary: "accounts that lost their role in the admin panel and keep data here", flags: []string{"json"}, run: cmdAdminsLost},
	{name: "admins confirm-loss", args: "<account|key>...", summary: "confirm that accounts lost their role in the admin panel after the role groups were not read in full: their admin panel password and link are deleted", mutating: true, min: 1, max: 200, run: cmdAdminsConfirmLoss},
	{name: "lockdown", args: "on|off", summary: "switch the global lockdown", mutating: true, min: 1, max: 1, run: cmdLockdown},
	{name: "events", summary: "the newest events, or the sign-ins selected by --account, --address, --app, --result, --since or --until; --follow streams new ones", flags: []string{"follow", "types", "after", "limit", "account", "address", "app", "result", "since", "until", "json"}, run: cmdEvents},
	{name: "indicators", summary: "suspicious IPs and accounts with scores", flags: []string{"format", "min-score", "json"}, run: cmdIndicators},
	{name: "reload", summary: "reload the configuration file", mutating: true, run: cmdReload},
	{name: "config get", summary: "print the running configuration (secrets masked)", flags: []string{"out", "force"}, run: cmdConfigGet},
	{name: "config changes", args: "[key]", summary: "values of settings before and after their changes in the admin panel, the newest first: when, who, from where; of one key or of every key of a section; a secret has no value; over the IPC socket only", flags: []string{"limit", "before", "json"}, max: 1, run: cmdConfigChanges},
	{name: "config set", args: "<file>", summary: "validate, back up, write and reload a configuration file", mutating: true, min: 1, max: 1, run: cmdConfigSet},
	{name: "config validate", args: "<file>", summary: "validate a configuration file on the daemon without applying it", min: 1, max: 1, run: cmdConfigValidate},
	{name: "test", args: "<profile>", summary: "what a client would see for a search, with diagnostics", flags: []string{"base", "filter", "attrs", "scope", "size-limit", "json"}, min: 1, max: 1, run: cmdTest},
	{name: "sync", args: "<profile>", summary: "force a replica sync", mutating: true, min: 1, max: 1, run: cmdSync},
	{name: "sync review", args: "<profile>", summary: "accounts a snapshot held by the sync guard removes or disables", flags: []string{"json"}, min: 1, max: 1, run: cmdSyncReview},
	{name: "sync approve", args: "<profile>", summary: "apply the held snapshot (shows it first)", mutating: true, min: 1, max: 1, run: cmdSyncApprove},
	{name: "sync reject", args: "<profile>", summary: "drop the held snapshot; the current copy stays", mutating: true, min: 1, max: 1, run: cmdSyncReject},
	{name: "baseline learn", args: "<profile>", summary: "restart IDS baseline learning", mutating: true, flags: []string{"for"}, min: 1, max: 1, run: cmdLearn},
	{name: "record start", args: "<profile>", summary: "start recording requests of a profile", mutating: true, min: 1, max: 1, run: cmdRecordStart},
	{name: "record stop", args: "<profile>", summary: "stop recording requests of a profile", mutating: true, min: 1, max: 1, run: cmdRecordStop},
	{name: "replay", args: "<file>", summary: "replay recorded searches against a profile and compare", flags: []string{"profile", "json"}, min: 1, max: 1, run: cmdReplay},
	{name: "store init", summary: "create the store of [store] dir and the two key half files in --dir (offline)", mutating: true, flags: []string{"dir", "config"}, run: cmdStoreInit},
	{name: "store status", summary: "state of the store, never a key", flags: []string{"json"}, run: cmdStoreStatus},
	{name: "store unlock", summary: "request the second key half once more", mutating: true, run: cmdStoreUnlock},
	{name: "store backup", summary: "consistent copy of the store while aldap runs (useless without both key halves)", flags: []string{"out", "force"}, run: cmdStoreBackup},
	{name: "store backup-now", summary: "write a copy of the store into store.backup.dir on the server now (keep applies)", mutating: true, run: cmdStoreBackupNow},
	{name: "store rekey", summary: "new key halves in --dir for a stopped store; the data stays as it is (offline)", mutating: true, flags: []string{"dir", "config"}, run: cmdStoreRekey},
	{name: "store keyholder-slot", summary: "slot key file in --dir and the settings that move the second half to a Keyholder", flags: []string{"dir", "config"}, run: cmdStoreKeyholderSlot},
	{name: "dir ou list", summary: "units of the own directory (standalone mode)", flags: []string{"json"}, run: cmdDirOUList},
	{name: "dir ou show", args: "<unit>", summary: "one unit with its history", flags: []string{"json"}, min: 1, max: 1, run: cmdDirOUShow},
	{name: "dir ou add", args: "<name>", summary: "create a unit under --parent", mutating: true, flags: []string{"parent"}, min: 1, max: 1, run: cmdDirOUAdd},
	{name: "dir ou set", args: "<unit>", summary: "rename a unit (--attr ou=NAME)", mutating: true, flags: []string{"attr"}, min: 1, max: 1, run: cmdDirOUSet},
	{name: "dir ou move", args: "<unit>", summary: "move a unit with everything under it to --parent", mutating: true, flags: []string{"parent"}, min: 1, max: 1, run: cmdDirOUMove},
	{name: "dir ou delete", args: "<unit>", summary: "delete an empty unit with its history", mutating: true, min: 1, max: 1, run: cmdDirOUDelete},
	{name: "dir user list", summary: "users of the own directory; --deleted lists those marked for deletion", flags: []string{"search", "parent", "deleted", "json"}, run: cmdDirUserList},
	{name: "dir user show", args: "<user>", summary: "one user with its groups and history", flags: []string{"json"}, min: 1, max: 1, run: cmdDirUserShow},
	{name: "dir user changes", args: "<user>", summary: "the data of a user before and after its changes, the newest first: when and who; a password only says that it changed; the reading is written into the log of actions with personal data", flags: []string{"limit", "before", "json"}, min: 1, max: 1, run: cmdDirUserChanges},
	{name: "dir user add", args: "<uid>", summary: "create a user without a password under --parent; --attr sn=SURNAME is required", mutating: true, flags: []string{"attr", "parent"}, min: 1, max: 1, run: cmdDirUserAdd},
	{name: "dir user set", args: "<user>", summary: "change a user: --attr NAME=VALUE (built-in or custom field), uid=NEW renames, disabled=true or false", mutating: true, flags: []string{"attr"}, min: 1, max: 1, run: cmdDirUserSet},
	{name: "dir user move", args: "<user>", summary: "move a user to --parent", mutating: true, flags: []string{"parent"}, min: 1, max: 1, run: cmdDirUserMove},
	{name: "dir user delete", args: "<user>...", summary: "mark users for deletion, kept until restored; above privacy.mass_guard the list is confirmed", mutating: true, min: 1, max: maxBulkArgs, run: cmdDirUserDelete},
	{name: "dir user restore", args: "<user>", summary: "bring back a user marked for deletion", mutating: true, min: 1, max: 1, run: cmdDirUserRestore},
	{name: "dir user disable", args: "<user>...", summary: "disable users; above privacy.mass_guard the list is confirmed", mutating: true, min: 1, max: maxBulkArgs, run: cmdDirUserDisable},
	{name: "dir group list", summary: "groups of the own directory; --deleted lists those marked for deletion", flags: []string{"search", "parent", "deleted", "json"}, run: cmdDirGroupList},
	{name: "dir group show", args: "<group>", summary: "one group with its members and history", flags: []string{"json"}, min: 1, max: 1, run: cmdDirGroupShow},
	{name: "dir group add", args: "<cn>", summary: "create a group under --parent, empty or with --member", mutating: true, flags: []string{"attr", "parent", "member"}, min: 1, max: 1, run: cmdDirGroupAdd},
	{name: "dir group set", args: "<group>", summary: "rename or describe a group (--attr), add or remove members", mutating: true, flags: []string{"attr", "member", "remove-member"}, min: 1, max: 1, run: cmdDirGroupSet},
	{name: "dir group move", args: "<group>", summary: "move a group to --parent", mutating: true, flags: []string{"parent"}, min: 1, max: 1, run: cmdDirGroupMove},
	{name: "dir group delete", args: "<group>", summary: "mark a group for deletion, kept with its members until restored", mutating: true, min: 1, max: 1, run: cmdDirGroupDelete},
	{name: "dir group restore", args: "<group>", summary: "bring back a group marked for deletion", mutating: true, min: 1, max: 1, run: cmdDirGroupRestore},
	{name: "dir field list", summary: "custom fields of users and groups, deleted ones included", flags: []string{"json"}, run: cmdDirFieldList},
	{name: "dir field show", args: "<name>", summary: "one custom field", flags: []string{"json"}, min: 1, max: 1, run: cmdDirFieldShow},
	{name: "dir field add", args: "<name>", summary: "define a field: --attr kind=user|group, type=TYPE, label_en=, label_uk= are required", mutating: true, flags: []string{"attr"}, min: 1, max: 1, run: cmdDirFieldAdd},
	{name: "dir field set", args: "<name>", summary: "change a field (--attr); a new type of a field with values asks to convert them", mutating: true, flags: []string{"attr"}, min: 1, max: 1, run: cmdDirFieldSet},
	{name: "dir field delete", args: "<name>", summary: "delete a field; with values it is marked deleted and can be restored", mutating: true, min: 1, max: 1, run: cmdDirFieldDelete},
	{name: "dir field adopt", args: "<name>", summary: "move a custom field named dateOfBirth into the built-in field while aldap is stopped; values that are not dates keep a custom field under a new name and are listed (offline)", mutating: true, flags: []string{"config", "json"}, min: 1, max: 1, run: cmdDirFieldAdopt},
	{name: "dir field restore", args: "<name>", summary: "bring back a field marked deleted with its values", mutating: true, min: 1, max: 1, run: cmdDirFieldRestore},
	{name: "dir import", summary: "check a file against the own directory; --apply imports it, --update also changes existing entries", mutating: true, flags: []string{"file", "file-format", "source", "unit", "update", "apply", "json"}, run: cmdDirImport},
	{name: "dir capture", args: "<day>|reset", summary: "keep passwords at sign-in until the end of a day (YYYY-MM-DD) while users move from the old directory, instead of migration.capture_until; reset returns to it", mutating: true, min: 1, max: 1, run: cmdDirCapture},
	{name: "dir apply", summary: "import a file that describes the wanted state: new entries are created, differing ones updated, nothing is deleted", mutating: true, flags: []string{"file", "file-format", "source", "unit", "json"}, run: cmdDirApply},
	{name: "privacy notice", summary: "the data processing notice: version in force, who read it, whether it is out of date", flags: []string{"json"}, run: cmdPrivacyNotice},
	{name: "privacy notice draft", summary: "save the texts of the notice from --texts as the draft; people see them once published", mutating: true, flags: []string{"texts"}, run: cmdPrivacyDraft},
	{name: "privacy notice publish", summary: "publish the draft as the next version; everyone reads it at the next sign-in", mutating: true, run: cmdPrivacyPublish},
	{name: "privacy notice unread", summary: "who has not read the version in force, as CSV: whom to remind; the export is recorded", flags: []string{"out", "force"}, run: cmdPrivacyUnread},
	{name: "privacy notice file", summary: "the version in force in --lang as a page to print for people without the user page", flags: []string{"lang", "out", "force"}, run: cmdPrivacyNoticeFile},
	{name: "privacy acknowledgements", summary: "records of acknowledgement of one --version or one --user as CSV", flags: []string{"version", "user", "out", "force"}, run: cmdPrivacyAcks},
	{name: "privacy requests", summary: "requests of people about their data waiting for an answer, or --closed", flags: []string{"closed", "json"}, run: cmdPrivacyRequests},
	{name: "privacy request", args: "<id>", summary: "one request about personal data", flags: []string{"json"}, min: 1, max: 1, run: cmdPrivacyRequest},
	{name: "privacy request add", summary: "register a request that came in writing (--user, --type, --note)", mutating: true, flags: []string{"user", "type", "note", "received", "comment", "json"}, run: cmdPrivacyRequestAdd},
	{name: "privacy request close", args: "<id>", summary: "record the decision on a request: --outcome done or refused, with --answer", mutating: true, flags: []string{"outcome", "answer", "json"}, min: 1, max: 1, run: cmdPrivacyRequestClose},
	{name: "privacy request copy", args: "<id>", summary: "form the copy of data of a request for a copy in --lang and close the request", mutating: true, flags: []string{"lang", "json"}, min: 1, max: 1, run: cmdPrivacyRequestCopy},
	{name: "privacy request download", args: "<id>", summary: "the copy of data of a written request as an HTML file; every download is in the log of the person", flags: []string{"out", "force"}, min: 1, max: 1, run: cmdPrivacyRequestDownload},
	{name: "privacy log", args: "<user>", summary: "actions with the personal data of a person: who, when, what and why", flags: []string{"json"}, min: 1, max: 1, run: cmdPrivacyLog},
	{name: "privacy log verify", summary: "the same as log verify, without --file", flags: []string{"json"}, run: cmdLogVerify},
	{name: "log verify", summary: "check every log against its chain and the seals; with --file, files of events taken from a server (offline); exit code 1 when a record does not match", flags: []string{"file", "seals", "json"}, run: cmdLogVerify},
	{name: "privacy planned", summary: "what is deleted or anonymised in the next 7 days, and a held deletion", flags: []string{"json"}, run: cmdPrivacyPlanned},
	{name: "privacy postpone", args: "<user>", summary: "postpone the next deletion of a user by --days with a --reason", mutating: true, flags: []string{"days", "reason", "json"}, min: 1, max: 1, run: cmdPrivacyPostpone},
	{name: "privacy confirm", summary: "run a deletion held over privacy.mass_guard accounts after checking its list", mutating: true, flags: []string{"json"}, run: cmdPrivacyConfirm},
	{name: "privacy breaches", summary: "the journal of data breaches with the 72-hour countdown", flags: []string{"json"}, run: cmdPrivacyBreaches},
	{name: "privacy breach", args: "<id>", summary: "one data breach", flags: []string{"json"}, min: 1, max: 1, run: cmdPrivacyBreach},
	{name: "privacy breach add", summary: "record a data breach, also one that needs no notification (--what)", mutating: true, flags: []string{"what", "found", "data", "whose", "people", "effects", "measures", "authority", "subjects", "why", "json"}, run: cmdPrivacyBreachAdd},
	{name: "privacy breach set", args: "<id>", summary: "change the facts given of a data breach, also of a closed one", mutating: true, flags: []string{"what", "found", "data", "whose", "people", "effects", "measures", "authority", "subjects", "why", "json"}, min: 1, max: 1, run: cmdPrivacyBreachSet},
	{name: "privacy breach close", args: "<id>", summary: "close a data breach with a --summary", mutating: true, flags: []string{"summary", "json"}, min: 1, max: 1, run: cmdPrivacyBreachClose},
	{name: "privacy register", summary: "the register of processing in --lang as Markdown; the export is recorded", flags: []string{"lang", "out", "force"}, run: cmdPrivacyRegister},
	{name: "privacy compliance", summary: "what the administrator fills in or confirms, with gaps; nothing is blocked by them", flags: []string{"json"}, run: cmdPrivacyCompliance},
	{name: "privacy recipients", summary: "who gets data of people and in which country; those that get none come first, with the setting that is missing", flags: []string{"json"}, run: cmdPrivacyRecipients},
	{name: "privacy compliance mark-backup", summary: "mark that the store is backed up: the application cannot see it", mutating: true, run: cmdPrivacyBackupMark},
	{name: "privacy settings", summary: "settings of [privacy] in force and where each comes from", flags: []string{"json"}, run: cmdPrivacySettings},
	{name: "privacy settings set", summary: "change settings of [privacy] kept in the store (--set KEY=VALUE)", mutating: true, flags: []string{"set"}, run: cmdPrivacySettingsSet},
	{name: "settings", summary: "settings of the admin panel in force and where each comes from", flags: []string{"json"}, run: cmdSettings},
	{name: "settings set", summary: "change settings kept in the store (--set KEY=VALUE, an empty value goes back to the configuration)", mutating: true, flags: []string{"set"}, run: cmdSettingsSet},
	{name: "breached status", summary: "lists of breached passwords by link: each by its number and host, never the link; last download, entries, size, error", flags: []string{"json"}, run: cmdBreachedStatus},
	{name: "breached update", summary: "download every list of breached passwords by link now", mutating: true, run: cmdBreachedUpdate},
	{name: "passwords expiry", args: "[<account>]", summary: "passwords whose age ends soon or ended and those that must be changed: account, id, kind, application, state, date; with an account, every password of it; never a password", flags: []string{"kind", "within", "json"}, max: 1, run: cmdPasswordsExpiry},
	{name: "inactivity", args: "[<account>]", summary: "accounts and accesses to applications locked for inactivity or that lose access within the warning period: account, id, kind, application, state, date, who gives access back; with an account, every coming lock of it", flags: []string{"kind", "state", "profile", "within", "json"}, max: 1, run: cmdInactivity},
	{name: "admin init", summary: "create the password hash and 2FA secret files of the emergency administrator of the admin panel in --dir (offline)", flags: []string{"dir"}, run: cmdAdminInit},
	{name: "admin link", args: "<account>", summary: "create the link an administrator from the directory signs in to the admin panel with; shown once (IPC socket only)", mutating: true, min: 1, max: 1, run: cmdAdminLink},
	{name: "admin link-revoke", args: "<account>", summary: "revoke the valid link of an administrator for signing in to the admin panel (IPC socket only)", mutating: true, min: 1, max: 1, run: cmdAdminLinkRevoke},
	{name: "admin totp-show", summary: "show the 2FA secret of the emergency administrator (IPC socket only)", run: cmdAdminTOTPShow},
	{name: "request list", summary: "requests of the admin panel for a permission of the server and the permissions in force, without full codes (IPC socket only)", flags: []string{"json"}, run: cmdRequestList},
	{name: "request show", args: "<code>", summary: "who asks, from which address, since when signed in and for what (IPC socket only)", flags: []string{"json"}, min: 1, max: 1, run: cmdRequestShow},
	{name: "request approve", args: "<code>", summary: "approve the request whose full code the admin panel shows; the permission lasts until the session ends, at most [web.admin] permit_max or --for (IPC socket only)", mutating: true, flags: []string{"for"}, min: 1, max: 1, run: cmdRequestApprove},
	{name: "request reject", args: "<code>", summary: "reject a request without an answer (IPC socket only)", mutating: true, min: 1, max: 1, run: cmdRequestReject},
	{name: "request revoke", args: "<code>", summary: "end the permission of an approved request, or with --all every permission and every request without an answer (IPC socket only)", mutating: true, flags: []string{"all"}, max: 1, run: cmdRequestRevoke},
	{name: "draft list", summary: "drafts of the admin panel: account, number of changes, when it started and changed (IPC socket only)", flags: []string{"json"}, run: cmdDraftList},
	{name: "draft show", args: "<account>", summary: "the changes of a draft with the values in force, without the values of secrets (IPC socket only)", flags: []string{"json"}, min: 1, max: 1, run: cmdDraftShow},
	{name: "draft delete", args: "<account>", summary: "delete the draft of an account (IPC socket only)", mutating: true, min: 1, max: 1, run: cmdDraftDelete},
	{name: "console values", summary: "values the admin panel set over keys of the configuration file, without the values of secrets (IPC socket only)", flags: []string{"json"}, run: cmdConsoleValues},
	{name: "console reset", args: "[<key>...]", summary: "return keys, or with --all every key, to the value of the configuration file (IPC socket only)", mutating: true, flags: []string{"all"}, max: 64, run: cmdConsoleReset},
	{name: "bundle", summary: "support bundle: config without secrets, events, versions, health, metrics", flags: []string{"out", "force", "events"}, run: cmdBundle},
	{name: "licenses", summary: "the licenses of aldapctl and of the admin panel with their third-party parts; --text prints the full texts", flags: []string{"text"}, run: cmdLicenses},
	{name: "version", summary: "print build information", run: cmdVersion},
	{name: "help", args: "[command]", summary: "print this help or the help of a command", max: 2, run: nil},
}

// lookup finds a command by its first one, two or three words.
func lookup(words []string) (*command, int) {
	if len(words) >= 3 {
		for i := range commands {
			if commands[i].name == strings.Join(words[:3], " ") {
				return &commands[i], 3
			}
		}
	}
	if len(words) >= 2 {
		for i := range commands {
			if commands[i].name == words[0]+" "+words[1] {
				return &commands[i], 2
			}
		}
	}
	if len(words) >= 1 {
		for i := range commands {
			if commands[i].name == words[0] {
				return &commands[i], 1
			}
		}
	}
	return nil, 0
}

// group lists the rest of the names of a command family ("config",
// "baseline", "dir", "dir ou").
func group(prefix string) []string {
	var subs []string
	for _, c := range commands {
		if sub, ok := strings.CutPrefix(c.name, prefix+" "); ok {
			subs = append(subs, sub)
		}
	}
	return subs
}

// familyOf is the longest command family the words name, if any.
func familyOf(words []string) string {
	for n := min(len(words), 2); n > 0; n-- {
		if p := strings.Join(words[:n], " "); group(p) != nil {
			return p
		}
	}
	return ""
}

// newFlagSet registers every flag; parse checks which ones a command accepts.
func newFlagSet(o *opts) *flag.FlagSet { return flagSet(o, false) }

// newEventsFlagSet is the flag set of aldapctl events: --account takes the
// name of a person there (SPEC §38.5), while lock and unlock take it
// alone, to mark the key as an account.
func newEventsFlagSet(o *opts) *flag.FlagSet { return flagSet(o, true) }

// parseLine parses the command line with the flag set of its command.
func parseLine(args []string) (*opts, []string, []string, error) {
	o := &opts{}
	words, set, err := parseArgs(newFlagSet(o), args)
	isEvents := func(w []string) bool { return len(w) > 0 && w[0] == "events" }
	if err == nil && !isEvents(words) && !slices.Contains(set, "account") {
		return o, words, set, nil
	}
	e := &opts{}
	ew, es, eerr := parseArgs(newEventsFlagSet(e), args)
	switch {
	case eerr == nil && isEvents(ew):
		return e, ew, es, nil
	case eerr != nil && err == nil && isEvents(words):
		return nil, nil, nil, eerr
	}
	return o, words, set, err
}

// eventsFlagDocs describes the flags whose meaning differs in aldapctl
// events.
var eventsFlagDocs = map[string]flagDoc{
	"account": {"account", "NAME", "events: sign-ins of this person, by any name of the account"},
}

// changesFlagDocs describes the flags whose meaning differs in aldapctl
// config changes.
var changesFlagDocs = map[string]flagDoc{
	"limit": {"limit", "N", "at most N records (1–500, default 100)"},
}

// docOf is the help of the flag f of the command c.
func docOf(c *command, f string) flagDoc {
	if d, ok := eventsFlagDocs[f]; ok && c.name == "events" {
		return d
	}
	if d, ok := changesFlagDocs[f]; ok && c.name == "config changes" {
		return d
	}
	return optFlagDocs[f]
}

func flagSet(o *opts, events bool) *flag.FlagSet {
	fs := flag.NewFlagSet("aldapctl", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.conn.socket, "socket", "", "")
	fs.StringVar(&o.conn.url, "url", "", "")
	fs.StringVar(&o.conn.tokenFile, "token-file", "", "")
	fs.StringVar(&o.conn.caFile, "ca-file", "", "")
	fs.StringVar(&o.conn.clientCert, "client-cert", "", "")
	fs.StringVar(&o.conn.clientKey, "client-key", "", "")
	fs.DurationVar(&o.conn.timeout, "timeout", 0, "")
	fs.BoolVar(&o.yes, "yes", false, "")
	fs.BoolVar(&o.yes, "y", false, "")
	fs.BoolVar(&o.json, "json", false, "")
	fs.BoolVar(&o.help, "help", false, "")
	fs.BoolVar(&o.help, "h", false, "")
	fs.DurationVar(&o.forDur, "for", 0, "")
	fs.StringVar(&o.reason, "reason", "", "")
	fs.StringVar(&o.as, "as", "", "")
	fs.StringVar(&o.former, "former", "", "")
	if events {
		fs.StringVar(&o.accountName, "account", "", "")
	} else {
		fs.BoolVar(&o.account, "account", false, "")
	}
	fs.BoolVar(&o.follow, "follow", false, "")
	fs.BoolVar(&o.follow, "f", false, "")
	fs.StringVar(&o.types, "types", "", "")
	fs.Uint64Var(&o.after, "after", 0, "")
	fs.StringVar(&o.since, "since", "", "")
	fs.StringVar(&o.until, "until", "", "")
	fs.StringVar(&o.address, "address", "", "")
	fs.StringVar(&o.app, "app", "", "")
	fs.StringVar(&o.result, "result", "", "")
	fs.IntVar(&o.limit, "limit", 0, "")
	fs.StringVar(&o.before, "before", "", "")
	fs.StringVar(&o.format, "format", "", "")
	fs.Float64Var(&o.minScore, "min-score", 0, "")
	fs.StringVar(&o.base, "base", "", "")
	fs.StringVar(&o.filter, "filter", "", "")
	fs.StringVar(&o.attrs, "attrs", "", "")
	fs.StringVar(&o.scope, "scope", "", "")
	fs.IntVar(&o.size, "size-limit", 0, "")
	fs.StringVar(&o.profile, "profile", "", "")
	fs.StringVar(&o.out, "out", "", "")
	fs.BoolVar(&o.force, "force", false, "")
	fs.IntVar(&o.nEvents, "events", 10000, "")
	fs.StringVar(&o.dir, "dir", "", "")
	fs.StringVar(&o.config, "config", "", "")
	fs.Var(&o.attrList, "attr", "")
	fs.Var(&o.memberList, "member", "")
	fs.Var(&o.removeList, "remove-member", "")
	fs.StringVar(&o.search, "search", "", "")
	fs.StringVar(&o.parent, "parent", "", "")
	fs.BoolVar(&o.deleted, "deleted", false, "")
	fs.IntVar(&o.page, "page", 0, "")
	fs.BoolVar(&o.all, "all", false, "")
	fs.Func("file", "", func(v string) error {
		o.file, o.files = v, append(o.files, v)
		return nil
	})
	fs.StringVar(&o.seals, "seals", "", "")
	fs.StringVar(&o.fileFormat, "file-format", "", "")
	fs.StringVar(&o.unit, "unit", "", "")
	fs.BoolVar(&o.update, "update", false, "")
	fs.BoolVar(&o.apply, "apply", false, "")
	fs.BoolVar(&o.source, "source", false, "")
	fs.StringVar(&o.texts, "texts", "", "")
	fs.IntVar(&o.noticeVersion, "version", 0, "")
	fs.StringVar(&o.user, "user", "", "")
	fs.Var(&o.setList, "set", "")
	fs.BoolVar(&o.closed, "closed", false, "")
	fs.StringVar(&o.reqType, "type", "", "")
	fs.StringVar(&o.note, "note", "", "")
	fs.StringVar(&o.received, "received", "", "")
	fs.StringVar(&o.comment, "comment", "", "")
	fs.StringVar(&o.outcome, "outcome", "", "")
	fs.StringVar(&o.answer, "answer", "", "")
	fs.StringVar(&o.lang, "lang", "", "")
	fs.IntVar(&o.days, "days", 0, "")
	fs.StringVar(&o.what, "what", "", "")
	fs.StringVar(&o.found, "found", "", "")
	fs.StringVar(&o.data, "data", "", "")
	fs.StringVar(&o.whose, "whose", "", "")
	fs.IntVar(&o.people, "people", 0, "")
	fs.StringVar(&o.effects, "effects", "", "")
	fs.StringVar(&o.measures, "measures", "", "")
	fs.StringVar(&o.authority, "authority", "", "")
	fs.StringVar(&o.subjects, "subjects", "", "")
	fs.StringVar(&o.why, "why", "", "")
	fs.StringVar(&o.summary, "summary", "", "")
	fs.StringVar(&o.kind, "kind", "", "")
	fs.DurationVar(&o.within, "within", 0, "")
	fs.StringVar(&o.state, "state", "", "")
	fs.StringVar(&o.title, "title", "", "")
	fs.StringVar(&o.listen, "listen", "", "")
	fs.StringVar(&o.group, "group", "", "")
	fs.StringVar(&o.secondFactor, "second-factor", "", "")
	fs.StringVar(&o.bindDN, "bind-dn", "", "")
	fs.StringVar(&o.dataLocation, "data-location", "", "")
	fs.StringVar(&o.transferBasis, "transfer-basis", "", "")
	fs.StringVar(&o.passwordMode, "password-mode", "", "")
	fs.StringVar(&o.appPasswordMode, "app-password-mode", "", "")
	fs.DurationVar(&o.appPasswordMaxAge, "app-password-max-age", 0, "")
	fs.StringVar(&o.inactiveAfter, "inactive-after", "", "")
	fs.StringVar(&o.inactiveWarning, "inactive-warning", "", "")
	fs.StringVar(&o.inactiveRestore, "inactive-restore", "", "")
	fs.BoolVar(&o.reset, "reset", false, "")
	fs.BoolVar(&o.text, "text", false, "")
	return fs
}

// parseArgs parses flags anywhere on the line (until "--") and returns the
// positional words and the names of the flags given.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, []string, error) {
	var tail []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, tail = args[:i], args[i+1:]
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, nil, usageError{err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	var set []string
	fs.Visit(func(f *flag.Flag) { set = append(set, canonical(f.Name)) })
	return append(pos, tail...), set, nil
}

// canonical maps short aliases to the documented flag name.
func canonical(name string) string {
	switch name {
	case "y":
		return "yes"
	case "f":
		return "follow"
	case "h":
		return "help"
	}
	return name
}

func isConnFlag(name string) bool {
	for _, d := range connFlagDocs {
		if d.name == name {
			return true
		}
	}
	return false
}

// run parses the command line, executes it and returns the exit code.
func (a *app) run(ctx context.Context, args []string) int {
	if a.now == nil {
		a.now = time.Now
	}
	a.in = bufio.NewReader(a.stdin)
	o, words, set, err := parseLine(args)
	if err != nil {
		return a.fail(err)
	}
	if len(words) == 0 {
		// Without a command: the help, as aldapctl help (SPEC §8).
		fmt.Fprint(a.stdout, usageText())
		return exitOK
	}
	if words[0] == "help" {
		return a.help(words[1:])
	}
	cmd, n := lookup(words)
	if cmd == nil {
		if f := familyOf(words); f != "" {
			return a.fail(usagef("%s: want one of: %s", f, strings.Join(group(f), ", ")))
		}
		return a.fail(usagef("unknown command %q (aldapctl help lists the commands)", words[0]))
	}
	if o.help {
		fmt.Fprint(a.stdout, commandHelp(cmd))
		return exitOK
	}
	for _, name := range set {
		if isConnFlag(name) || name == "help" || (name == "yes" && cmd.mutating) || slices.Contains(cmd.flags, name) {
			continue
		}
		return a.fail(usagef("%s: flag --%s does not apply (aldapctl help %s)", cmd.name, name, cmd.name))
	}
	rest := words[n:]
	if len(rest) < cmd.min || len(rest) > cmd.max {
		return a.fail(usagef("usage: aldapctl %s", synopsis(cmd)))
	}
	s := &session{app: a, o: o, set: set, base: ctx}
	return a.fail(cmd.run(s, rest), ctx)
}

// fail prints err and maps it to an exit code (nil = success). The
// optional context marks an interrupted command as aborted.
func (a *app) fail(err error, ctx ...context.Context) int {
	if err == nil {
		return exitOK
	}
	var ue usageError
	var ab abortedError
	switch {
	case errors.As(err, &ue):
		putf(a.stderr, "aldapctl: %s\n", ue.msg)
		return exitUsage
	case errors.As(err, &ab):
		putf(a.stderr, "aldapctl: %s\n", ab.msg)
		return exitAborted
	}
	if len(ctx) > 0 && ctx[0] != nil && ctx[0].Err() != nil && errors.Is(err, context.Canceled) {
		putln(a.stderr, "aldapctl: interrupted")
		return exitAborted
	}
	putf(a.stderr, "aldapctl: %s\n", text(err.Error()))
	return exitError
}

func (a *app) help(words []string) int {
	if len(words) == 0 {
		fmt.Fprint(a.stdout, usageText())
		return exitOK
	}
	cmd, n := lookup(words)
	if cmd == nil || n != len(words) {
		if f := strings.Join(words, " "); len(words) <= 2 && group(f) != nil {
			for _, sub := range group(f) {
				c, _ := lookup(strings.Fields(f + " " + sub))
				fmt.Fprint(a.stdout, commandHelp(c))
				putln(a.stdout, "")
			}
			return exitOK
		}
		return a.fail(usagef("help: unknown command %q", strings.Join(words, " ")))
	}
	fmt.Fprint(a.stdout, commandHelp(cmd))
	return exitOK
}

func synopsis(c *command) string {
	parts := []string{c.name}
	if c.args != "" {
		parts = append(parts, c.args)
	}
	for _, f := range c.flags {
		d := docOf(c, f)
		if d.arg != "" {
			parts = append(parts, "[--"+d.name+" "+d.arg+"]")
		} else {
			parts = append(parts, "[--"+d.name+"]")
		}
	}
	if c.mutating {
		parts = append(parts, "[--yes]")
	}
	return strings.Join(parts, " ")
}

func writeFlags(b *strings.Builder, docs []flagDoc) {
	for _, d := range docs {
		left := "--" + d.name
		if d.arg != "" {
			left += " " + d.arg
		}
		fmt.Fprintf(b, "  %-22s %s\n", left, d.help)
	}
}

func usageText() string {
	var b strings.Builder
	b.WriteString(`aldapctl - control client of a running aldap (API over the IPC socket or TCP)

Usage:
  aldapctl [connection flags] <command> [args] [flags]
  aldapctl help [command]

Commands:
`)
	for i := range commands {
		c := &commands[i]
		left := c.name
		if c.args != "" {
			left += " " + c.args
		}
		mark := ""
		if c.mutating {
			mark = " *"
		}
		fmt.Fprintf(&b, "  %-30s %s%s\n", left, c.summary, mark)
	}
	b.WriteString("\nConnection flags (default: the local IPC socket, no token):\n")
	writeFlags(&b, connFlagDocs)
	b.WriteString("\nCommand flags:\n")
	names := make([]string, 0, len(optFlagDocs))
	for k := range optFlagDocs {
		names = append(names, k)
	}
	sort.Strings(names)
	docs := make([]flagDoc, 0, len(names))
	for _, n := range names {
		docs = append(docs, optFlagDocs[n])
		if d, ok := eventsFlagDocs[n]; ok {
			docs = append(docs, d)
		}
	}
	writeFlags(&b, docs)
	b.WriteString(`  --help, -h             help of a command (aldapctl <command> --help)

* changes the daemon state: on a terminal aldapctl asks y/n first, otherwise
  (scripts, pipes) the command runs only with --yes.

Exit codes: 0 success, 1 error (API or connection), 2 usage error,
3 not confirmed or interrupted.
`)
	return b.String()
}

func commandHelp(c *command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Usage: aldapctl %s\n\n%s.\n", synopsis(c), strings.ToUpper(c.summary[:1])+c.summary[1:])
	if c.mutating {
		b.WriteString("Changes the daemon state: asks y/n on a terminal, needs --yes otherwise.\n")
	}
	if len(c.flags) > 0 || c.mutating {
		b.WriteString("\nFlags:\n")
		var docs []flagDoc
		for _, f := range c.flags {
			docs = append(docs, docOf(c, f))
		}
		if c.mutating {
			docs = append(docs, optFlagDocs["yes"])
		}
		writeFlags(&b, docs)
	}
	b.WriteString("\nConnection flags: --socket, --url, --token-file, --ca-file, --client-cert, --client-key, --timeout (aldapctl help).\n")
	return b.String()
}

// versionLine formats the build metadata on a single line.
func versionLine() string {
	return fmt.Sprintf("aldapctl %s (commit %s, built %s, %s %s/%s)",
		version, commit, date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
