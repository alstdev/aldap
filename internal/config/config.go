// Package config loads, overlays (env) and validates the TOML configuration (SPEC §3).
//
// Precedence, highest first: ALDAP_* environment variables, secret files,
// aldap.toml with its includes, built-in defaults. Unknown keys are errors.
package config

import (
	"strconv"
	"strings"
	"time"

	"aldap/internal/ldapfilter"
	"aldap/internal/secret"
)

// Config is the whole ALDAP configuration after loading, overlaying and defaulting.
//
// Field tags: `toml` is the key name, `doc` the human description used for docs/config.md.
type Config struct {
	Server    Server    `toml:"server" doc:"Process-wide settings."`
	Store     Store     `toml:"store" doc:"Encrypted store of Insigno's own data (blocks; Insigno passwords in vault mode). Without store.dir nothing is created or opened."`
	TLS       TLS       `toml:"tls" doc:"Global TLS defaults for listeners; a profile may override any key."`
	Ratelimit Ratelimit `toml:"ratelimit" doc:"Global rate limiting and locking; a profile may override any key."`
	Intrusion Intrusion `toml:"ids" doc:"Intrusion detection: detectors and their thresholds."`
	Events    Events    `toml:"events" doc:"Audit event stream and sinks."`
	Notify    Notify    `toml:"notify" doc:"Human notifications."`
	API       API       `toml:"api" doc:"Management HTTP API."`
	Directory Directory `toml:"directory" doc:"Directory copy on disk, access state and the sync guard (server.mode = vault); the own directory (server.mode = standalone)."`
	Vault     Vault     `toml:"vault" doc:"Insigno passwords (server.mode = vault): hash costs, password policy, links for setting a password."`
	// TOTP holds [totp] (SPEC §43.2).
	TOTP    TOTP    `toml:"totp" doc:"2FA codes, wherever one is checked: the user page, the admin panel, applications and the connection of 2FA."`
	Web     Web     `toml:"web" doc:"Admin panel and user page."`
	Privacy Privacy `toml:"privacy" doc:"Personal data (server.mode = vault or standalone, or proxy with a profile that checks a 2FA code before the password of the directory): the controller and the contact of the data processing notice, the terms of keeping and deleting data and the guard of mass actions. An administrator may change them in the admin panel; a value kept in the store takes precedence."`
	// Trusted holds [trusted_browsers] (SPEC §39.2).
	Trusted TrustedBrowsers `toml:"trusted_browsers" doc:"Trusted browsers (needs [store]): the browsers people sign in from to the user page and the admin panel. In the mode learn a sign-in with the password and a 2FA code records the browser and the day; the sign-in itself does not change."`
	// Approve holds [approve] (SPEC §36.1, §36.2).
	Approve   Approve   `toml:"approve" doc:"Confirmation of sign-ins by the person (profiles with second_factor = approve or totp_or_approve; needs [store] and the user page): how long a request waits and when requests of an account stop."`
	Migration Migration `toml:"migration" doc:"Directory server the own directory is moved from (server.mode = standalone): it is only read, for the import and for keeping passwords at sign-in."`

	// Upstreams and Profiles are keyed by name ([upstream.<name>], [profile.<name>]).
	Upstreams map[string]*Upstream `toml:"-" env:"upstream" doc:"Upstream LDAP directories, one table per name."`
	Profiles  map[string]*Profile  `toml:"-" env:"profile" doc:"Client-facing profiles, one table per name."`

	// origins records, by dotted key without the indexes of arrays of
	// tables, where every key the file or the environment gave comes
	// from: OriginFile or OriginEnvironment (SPEC §33.3).
	origins map[string]string
	// given names who gives the keys whose value the console set over the
	// file or the environment (GivenBy).
	given map[string]string
	// files are the files the configuration was read from.
	files []string
}

// Origin returns where the dotted key comes from: OriginFile,
// OriginEnvironment, or "" for a default. The keys of an array of tables
// are named without their indexes.
func (c *Config) Origin(key string) string { return c.origins[key] }

func (c *Config) setOrigin(key, origin string) { overOrigin(&c.origins, &c.given, key, origin) }

// overOrigin records the origin of a key. Over a value of the file or the
// environment the console keeps in given who gave it.
func overOrigin(origins, given *map[string]string, key, origin string) {
	if *origins == nil {
		*origins = map[string]string{}
	}
	if was := (*origins)[key]; origin == OriginConsole && was != "" && was != OriginConsole {
		if *given == nil {
			*given = map[string]string{}
		}
		(*given)[key] = was
	}
	(*origins)[key] = origin
}

// Server holds process-wide settings ([server]).
type Server struct {
	Mode                string   `toml:"mode" doc:"proxy (passwords are checked by the upstream only), vault (Insigno passwords, needs [store]) or standalone (Insigno is the directory: users and groups live in the store, no upstream; needs [store] and [directory.local]); vault and standalone only when set explicitly. Changing it needs a restart."`
	LogLevel            string   `toml:"log_level" doc:"Log verbosity: debug, info, warn, error."`
	LogFormat           string   `toml:"log_format" doc:"Log output format: text or json."`
	IPCSocket           string   `toml:"ipc_socket" doc:"Local control channel for aldapctl without a token (unix socket 0600, named pipe on Windows)."`
	ShutdownTimeout     Duration `toml:"shutdown_timeout" doc:"Graceful drain timeout on stop or reload."`
	MaxConnections      int      `toml:"max_connections" doc:"Global limit of concurrent client connections."`
	DiskFreeWarnPercent int      `toml:"disk_free_warn_percent" doc:"Free space, in percent, below which a volume of the store, of its copies or of the event file raises an alert and the event disk_low (1-50). Checked every minute; Linux only."`
	Include             []string `toml:"include" doc:"Glob patterns of additional TOML files (profiles, upstreams) in the directory of this file or below it, each a regular file of at most 4 MiB. Duplicate names are an error."`
}

// TLS holds listener TLS settings ([tls] and [profile.<name>.tls]).
type TLS struct {
	Mode              string   `toml:"mode" doc:"builtin-ca (certificates issued by the built-in CA) or external (cert and key given)."`
	CADir             string   `toml:"ca_dir" doc:"Directory of the built-in CA (ca.crt, ca.key 0600)."`
	AutoInit          bool     `toml:"auto_init" doc:"Create the built-in CA on first start when missing."`
	Cert              string   `toml:"cert" doc:"Server certificate path for mode = external; a file of at most 4MiB, like key."`
	Key               string   `toml:"key" doc:"Server private key path for mode = external (path is not a secret, content is)."`
	AutoRenewBefore   Duration `toml:"auto_renew_before" doc:"Reissue the built-in server certificate this long before expiry."`
	ExpiryAlertBefore Duration `toml:"expiry_alert_before" doc:"Emit cert_expiring this long before expiry."`
	SAN               []string `toml:"san" doc:"Additional DNS names or IPs for the server certificate."`
	KeyType           string   `toml:"key_type" doc:"Key type of certificates issued by the built-in CA: ecdsa-p256 or rsa-2048."`
	MinVersion        string   `toml:"min_version" doc:"Minimum TLS version: 1.2 or 1.3."`
	LegacyCiphers     bool     `toml:"legacy_ciphers" doc:"Also accept AES-CBC with TLS 1.2 on the LDAP listeners and the API, for an old application that knows nothing newer; aldap check warns while it is true. The pages never accept it."`
	ClientAuth        string   `toml:"client_auth" doc:"Client certificates: none, request or require (mTLS)."`
	ClientCA          string   `toml:"client_ca" doc:"CA bundle used to verify client certificates, at most 4MiB."`
}

// Store holds [store]: the directory of the encrypted store and its key
// (SPEC §16).
type Store struct {
	Dir    string      `toml:"dir" doc:"Store directory on a local disk (not a network share), mode 0700, files 0600; created by aldapctl store init. Required in vault and standalone modes; empty = no store. Changing it needs a restart."`
	Key    StoreKey    `toml:"key" doc:"The two halves of the store key."`
	Backup StoreBackup `toml:"backup" doc:"Scheduled copies of the store; a change of the section needs a restart."`
}

// StoreBackup holds [store.backup]: copies of the store written by the
// core on a schedule (SPEC §16.1).
type StoreBackup struct {
	Dir   string   `toml:"dir" doc:"Directory the copies are written to: its own mounted directory, not the store directory. Empty (default) = no scheduled copies."`
	Every Duration `toml:"every" doc:"Interval between two copies; at least 1h."`
	Keep  int      `toml:"keep" doc:"Copies kept (1-365): older copies of Insigno in dir are removed, other files never."`
}

// Enabled reports whether scheduled copies are written.
func (b *StoreBackup) Enabled() bool { return b.Dir != "" }

// Enabled reports whether a store is configured.
func (s *Store) Enabled() bool { return s.Dir != "" }

// Directory holds [directory]: the access state of directory accounts and
// the guard of replica syncs (SPEC §17.2, §17.3). It applies in
// server.mode = vault; proxy mode keeps its behavior, except that
// respect_lockout applies to the profiles that check a 2FA code there
// (SPEC §35.1).
type Directory struct {
	GuardPercent   int  `toml:"guard_percent" doc:"A sync that removes or disables more than this percentage of the accounts of the current copy is held for review (0-100; 100 never holds)."`
	GuardMinUsers  int  `toml:"guard_min_users" doc:"The guard applies only when the current copy has at least this many accounts."`
	RespectLockout bool `toml:"respect_lockout" doc:"Refuse accounts that the directory has temporarily locked out (lockoutTime set at the last sync). Off: password guessing against the directory does not block Insigno passwords."`
	// OnServiceRefusal decides what happens while the directory refuses
	// the service account of an upstream (SPEC §32.4).
	OnServiceRefusal string `toml:"on_service_refusal" doc:"While the directory answers the bind of the service account of an upstream with anything but success: stop (nobody signs in through that upstream; only the emergency administrator signs in to the admin panel) or use_copy (server.mode = vault: the profiles with auth = local, the user page and the admin panel keep working from the copy). A network failure is not a refusal: the copy is used then anyway."`
	// Local is the own directory of server.mode = standalone (SPEC §25).
	Local DirectoryLocal `toml:"local" doc:"Own directory (server.mode = standalone): organizational units, users and groups kept in the store."`
	// Posix are the Linux fields of the own directory (SPEC §25.6).
	Posix DirectoryPosix `toml:"posix" doc:"Linux fields of the own directory (server.mode = standalone): uidNumber, gidNumber, home directory, shell and SSH keys."`
}

// DirectoryPosix holds [directory.posix] (SPEC §25.6, §29.4).
type DirectoryPosix struct {
	Enabled      bool   `toml:"enabled" doc:"Users get posixAccount (and ldapPublicKey when they have SSH keys), groups posixGroup."`
	UIDMin       int    `toml:"uid_min" doc:"First uidNumber given automatically (1000-2147483647). A number is never given twice, even after its entry is gone."`
	GIDMin       int    `toml:"gid_min" doc:"First gidNumber given automatically (1000-2147483647). A number is never given twice, even after its entry is gone."`
	PrimaryGroup string `toml:"primary_group" doc:"Name (cn) of the group whose gidNumber every user gets. Without such a group users get no Linux fields."`
	Home         string `toml:"home" doc:"homeDirectory of a user unless set for the account: an absolute path in which {uid} stands for the login."`
	Shell        string `toml:"shell" doc:"loginShell of a user unless set for the account: an absolute path."`
	// SelfServiceKeys lets a user add and remove the own SSH keys on the
	// user page (SPEC §25.6).
	SelfServiceKeys bool `toml:"self_service_keys" doc:"A user adds and removes the own SSH keys on the user page, confirming with the password and the 2FA code when it is connected. Otherwise only administrators change keys."`
}

// Privacy holds [privacy] (SPEC §27, §29.4).
type Privacy struct {
	ControllerName     string  `toml:"controller_name" doc:"Name of the organization that processes the data of people, shown in the data processing notice (at most 128 characters). Empty: the organization name of the user page."`
	ControllerAddress  string  `toml:"controller_address" doc:"Legal address of that organization, shown in the data processing notice (at most 256 characters). No version of the notice is published without a name, an address and a contact; a published one stays in force."`
	Contact            string  `toml:"contact" doc:"E-mail address (recommended) or phone for the requests and questions of people about their data, shown in the notice (at most 256 characters). No version of the notice is published without it."`
	GraceDays          int     `toml:"grace_days" doc:"Days (7-90) an account that lost access, and a user or group marked for deletion, keep all their data and can be restored whole."`
	AnonymiseAfterDays int     `toml:"anonymise_after_days" doc:"Days (90-3650) after an account lost access before everything that identifies the person is deleted from it."`
	CopyAvailableDays  int     `toml:"copy_available_days" doc:"Days (1-30) a prepared copy of data stays available to the person."`
	BreachLogDays      int     `toml:"breach_log_days" doc:"Days (365-3650) the records of a closed data breach are kept."`
	PostponeMaxDays    int     `toml:"postpone_max_days" doc:"Days (1-90) an administrator may postpone a planned deletion at a time."`
	MassGuard          int     `toml:"mass_guard" doc:"An action or a pass of deletion that disables, marks for deletion or deletes more accounts than this at once (1-1000) runs only after a separate confirmation of the list."`
	ChangeNoticeDays   int     `toml:"change_notice_days" doc:"Days (1-90) the user page shows a line about a change of the person's data."`
	SigninHistoryDays  int     `toml:"signin_history_days" doc:"Days (1-365) the store keeps the events: the sign-in history (sign-ins, refusals, locks and their removal) and every other event the page of events shows. Less than 365 is a weaker setting. 0: no events are kept and those kept go at the next pass of deletion. With change_values_days and seal_dir, the only key of [privacy] that proxy takes without such a profile; it needs [store] there, and without [store] only the buffer of events in memory exists."`
	ChangeValuesDays   int     `toml:"change_values_days" doc:"Days (0-3650, not more than anonymise_after_days) the store keeps the log of values: the value of a setting before and after a change in the admin panel and, in standalone, the data of a user before and after a change, with who changed it and when; a secret is only named. Only administrators read it. The privacy notice of standalone names this term. 0: no log is kept and the log kept goes at the next pass of deletion. In proxy mode it needs [store]."`
	Hosting            Hosting `toml:"hosting" doc:"The company that hosts the server or its backup copies abroad."`
	SealDir            string  `toml:"seal_dir" doc:"Directory of the seals of the logs and of the list of deleted, disabled and blocked people: its own mounted volume, not the store directory and not that of its copies; Insigno does not create it. Once an hour, when a log has a new record, and when it stops, the core adds a line to the file of the seals with the number and the hash of the last record of every log: the actions with personal data, the own directory, the sign-in history, the log of values and [events.file]; the list keeps the keys of the records of the people, without names, so that a store restored from an older backup lets none of them in again. Nothing is taken out of either file. Keep a copy of the volume away from the server. Empty (default) = neither, which is an alert for the administrators when there is a store. It needs [store] or [events.file]; without [store] there are only the seals of the file of events."`
}

// Hosting holds [privacy.hosting] (SPEC §47.4): the company that hosts the
// server or its backup copies, when it is in another country.
type Hosting struct {
	DataLocation  string `toml:"data_location" doc:"Country (ISO 3166-1, two capital letters) of the company that hosts the server or its backup copies, when it is not the country of the organization: the data processing notice and the register name the country, never the company or an address. Empty or \"own\": the data stays in the country of the organization."`
	TransferBasis string `toml:"transfer_basis" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
}

// Values of trusted_browsers.portal and console (SPEC §39.2).
const (
	TrustedOff   = "off"
	TrustedLearn = "learn"
	// TrustedOn is reserved: the validation refuses it.
	TrustedOn = "on"
)

// TrustedBrowsers holds [trusted_browsers] (SPEC §39.2).
type TrustedBrowsers struct {
	Portal        string   `toml:"portal" doc:"Browsers of the user page: off (none is recorded) or learn (a sign-in with the password and a 2FA code records the browser, once the person has read a data processing notice that names it)."`
	Console       string   `toml:"console" doc:"Browsers of the admin panel: off or learn, as above; the line under the sign-in form tells about it. The emergency administrator is not recorded."`
	MaxPerAccount int      `toml:"max_per_account" doc:"Most browsers (1-20) recorded for an account on the user page and, apart, in the admin panel; further ones sign in as before and are not recorded."`
	Idle          Duration `toml:"idle" doc:"A recorded browser without sign-ins for this long is forgotten; whole days, 168h-8760h. The data processing notice names it: people read the notice again after it changes."`
}

// IdleDays is Idle in days.
func (t TrustedBrowsers) IdleDays() int { return int(time.Duration(t.Idle) / (24 * time.Hour)) }

// TOTP holds [totp] (SPEC §43.2).
type TOTP struct {
	Tolerance int `toml:"tolerance" doc:"How many neighboring 30-second steps before and after the current one a 2FA code is accepted for: 0 (a code works only while the app shows it; the clocks of the server and the phones must be exact) or 1 (the configuration check warns). A right code of a neighboring step that is not accepted does not count as a failed attempt."`
}

// Approve holds [approve] (SPEC §36.1, §36.2).
type Approve struct {
	Timeout         Duration `toml:"timeout" doc:"How long a sign-in waits for the person to confirm it (10s-5m); it must be shorter than the application waits for an answer. profile.<name>.approve_timeout sets it for one application."`
	UnansweredLimit int      `toml:"unanswered_limit" doc:"Requests of an account in a row without an answer (1-100) after which its sign-ins that need a confirmation are refused for pause."`
	DeniedLimit     int      `toml:"denied_limit" doc:"Denied requests of an account in a row (1-100) with the same effect."`
	Pause           Duration `toml:"pause" doc:"How long the requests of an account stop (1m-24h); the administrators get a notification."`
}

// Migration holds [migration] (SPEC §26.2, §26.3): the directory server
// the own directory is moved from. It is only read.
type Migration struct {
	URL              string            `toml:"url" doc:"Server to move from: ldaps://host:636, or ldap://host:389 upgraded with StartTLS (required). Empty: no import from a server and no keeping of passwords."`
	Kind             string            `toml:"kind" doc:"ad (Active Directory) or generic."`
	TLSCAFile        string            `toml:"tls_ca_file" doc:"CA bundle used to verify the certificate of the server (default: system roots), at most 4MiB."`
	TLSServerName    string            `toml:"tls_server_name" doc:"Expected certificate name when it differs from the host."`
	BindDN           string            `toml:"bind_dn" doc:"Account that reads the server; it needs no right to change it."`
	BindPassword     secret.Inline     `toml:"bind_password" doc:"Password of bind_dn, inline (warned)."`
	BindPasswordFile string            `toml:"bind_password_file" doc:"File holding the password of bind_dn."`
	BindPasswordEnv  string            `toml:"bind_password_env" doc:"Environment variable holding the password of bind_dn."`
	BaseDN           string            `toml:"base_dn" doc:"Subtree of the server that is moved; required with url."`
	UserFilter       string            `toml:"user_filter" doc:"LDAP filter of the users to move; empty: by kind."`
	GroupFilter      string            `toml:"group_filter" doc:"LDAP filter of the groups to move; empty: by kind."`
	KeepTree         bool              `toml:"keep_tree" doc:"Repeat the units of the server under base_dn; false puts every user and group into target_ou."`
	TargetOU         string            `toml:"target_ou" doc:"DN of a unit of the own directory that every user and group goes into; required with keep_tree = false."`
	Map              map[string]string `toml:"map" doc:"source_attribute = \"field\": an attribute of the server moved into a field of the own directory, built-in or custom."`
	CaptureUntil     string            `toml:"capture_until" doc:"RFC 3339 time. Until then a moved user without an Insigno password is checked by the server at sign-in, and a password it accepts becomes the Insigno password. Empty: never."`
}

// BindPasswordSource returns the source of the password of bind_dn.
func (m *Migration) BindPasswordSource() secret.Source {
	return secret.Source{Inline: m.BindPassword, File: m.BindPasswordFile, Env: m.BindPasswordEnv}
}

// Default filters of [migration] by kind.
const (
	DefaultMigrationADUsers       = "(&(objectCategory=person)(objectClass=user))"
	DefaultMigrationADGroups      = "(objectClass=group)"
	DefaultMigrationGenericUsers  = "(|(objectClass=inetOrgPerson)(objectClass=posixAccount))"
	DefaultMigrationGenericGroups = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))"
)

// Filters returns the user and group filters, the defaults of the kind
// where none is set.
func (m *Migration) Filters() (users, groups string) {
	users, groups = m.UserFilter, m.GroupFilter
	if users == "" {
		users = DefaultMigrationGenericUsers
		if m.Kind == "ad" {
			users = DefaultMigrationADUsers
		}
	}
	if groups == "" {
		groups = DefaultMigrationGenericGroups
		if m.Kind == "ad" {
			groups = DefaultMigrationADGroups
		}
	}
	return users, groups
}

// CaptureEnd returns the end of the capture period; ok is false without
// one.
func (m *Migration) CaptureEnd() (time.Time, bool) {
	if m.URL == "" || m.CaptureUntil == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, m.CaptureUntil)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// Upstream is the server of [migration] as an upstream that is only read:
// one server, StartTLS required for ldap://, no health loop of its own
// beyond the defaults.
func (m *Migration) Upstream() *Upstream {
	u := DefaultUpstream()
	u.Servers = []string{m.URL}
	u.Kind = m.Kind
	u.StartTLS = strings.HasPrefix(strings.ToLower(m.URL), "ldap://")
	u.StartTLSRequired = u.StartTLS
	u.TLSCAFile, u.TLSServerName = m.TLSCAFile, m.TLSServerName
	u.BindDN, u.BindPassword, u.BindPasswordFile, u.BindPasswordEnv = m.BindDN, m.BindPassword, m.BindPasswordFile, m.BindPasswordEnv
	u.BaseDN = m.BaseDN
	u.AuditServiceAccount = false
	return u
}

// DirectoryLocal holds [directory.local] (SPEC §25, §29.4).
type DirectoryLocal struct {
	BaseDN     string `toml:"base_dn" doc:"Root of the own directory, e.g. dc=example,dc=org; required in server.mode = standalone. Entries are kept relative to it, so changing it moves the whole tree."`
	UniqueMail bool   `toml:"unique_mail" doc:"Two users cannot have the same mail address (case is ignored)."`
	MemberOf   string `toml:"member_of" doc:"memberOf of users and groups: nested (the direct groups and the groups they are members of) or direct (the direct groups only)."`
	// LDAPPasswordChange lets an account change its own password over
	// LDAP (SPEC §26.4).
	LDAPPasswordChange bool `toml:"ldap_password_change" doc:"An account may change its Insigno password over LDAP: Password Modify (RFC 3062) or a replace of userPassword in its own entry, over TLS only, with the password policy and history. Profiles with second_factor = totp refuse it, and so do accounts with a role in the admin panel or with 2FA connected; every other LDAP write stays refused."`
}

// Vault holds [vault]: the own passwords of server.mode = vault (SPEC §18).
type Vault struct {
	Hash   VaultHash   `toml:"hash" doc:"Costs of the argon2id hash of an Insigno password."`
	Policy VaultPolicy `toml:"policy" doc:"Password policy: the starting values; values changed in the admin panel are kept in the store and take precedence."`
	Link   VaultLink   `toml:"link" doc:"Links for setting a password and for connecting 2FA."`
	// Generator holds the starting values of the password generator of
	// the user page.
	Generator VaultGenerator `toml:"generator" doc:"Password generator of the user page: the starting values; values changed in the admin panel are kept in the store and take precedence."`
	// NTHash holds [vault.nt_hash] (SPEC §26.5).
	NTHash VaultNTHash `toml:"nt_hash" doc:"NT hash of the Insigno passwords of the members of one group."`
}

// VaultNTHash holds [vault.nt_hash] (SPEC §26.5): the NT hash of an own
// password, kept sealed for the members of one group.
type VaultNTHash struct {
	Enabled bool   `toml:"enabled" doc:"Keep the NT hash of the Insigno password of the members of group, sealed in the store, whenever a password is set, changed or kept. It is equivalent to the password; nothing reads it yet and the configuration check warns. Off deletes every NT hash."`
	Group   string `toml:"group" doc:"DN of the group whose members (nested groups included) get an NT hash; required with enabled. It lies under the base_dn of exactly one upstream (vault) or under directory.local.base_dn (standalone). An account that leaves the group loses its NT hash at the next read of the members."`
}

// UpstreamName returns the upstream whose base_dn holds group, in
// server.mode = vault: "" when none or several do (Validate reports it).
func (n *VaultNTHash) UpstreamName(cfg *Config) string {
	g, err := ldapfilter.ParseDN(n.Group)
	if err != nil {
		return ""
	}
	found := ""
	for _, name := range sortedKeys(cfg.Upstreams) {
		base, err := ldapfilter.ParseDN(cfg.Upstreams[name].BaseDN)
		if err != nil || !g.IsUnder(base) {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	return found
}

// VaultHash holds [vault.hash] (SPEC §18.3).
type VaultHash struct {
	Memory      ByteSize `toml:"memory" doc:"Memory of one hash computation (19MiB-1GiB). A hash stored with other costs is recomputed after the next sign-in."`
	Time        int      `toml:"time" doc:"Passes over the memory (2-16)."`
	Threads     int      `toml:"threads" doc:"Threads of one hash computation (1-16)."`
	MaxParallel int      `toml:"max_parallel" doc:"Hash computations at the same time (1-64): the memory in use is at most memory x max_parallel; the user page takes at most half of them (at least one). Further binds wait up to 5 s and are then answered busy."`
}

// VaultPolicy holds [vault.policy] (SPEC §18.4).
type VaultPolicy struct {
	MinLength     int  `toml:"min_length" doc:"Least number of characters (8-128); below 15 the configuration check warns."`
	MaxLength     int  `toml:"max_length" doc:"Largest number of characters (min_length-1024)."`
	RequireUpper  bool `toml:"require_upper" doc:"At least one upper-case letter."`
	RequireLower  bool `toml:"require_lower" doc:"At least one lower-case letter."`
	RequireDigit  bool `toml:"require_digit" doc:"At least one digit."`
	RequireSymbol bool `toml:"require_symbol" doc:"At least one of the 32 ASCII punctuation characters."`
	ASCIIOnly     bool `toml:"ascii_only" doc:"Only printable ASCII characters (0x20-0x7E). Off: any UTF-8 text, compared byte for byte as the client sends it."`
	DenyUsername  bool `toml:"deny_username" doc:"The password must not contain the user's name (account name, the part of the UPN or mail before @; names shorter than 3 characters are not looked for), ignoring case."`
	// DenyOrgWords and DenyWords are the words of the organization a
	// password must not contain (SPEC §42.13).
	DenyOrgWords  bool     `toml:"deny_org_words" doc:"The password must not contain a word of the organization, ignoring case. The core collects the words itself: insigno and aldap; the words of [web.portal] org_name and [privacy] controller_name; the parts of the host of [web.portal] base_url and of the domain of the person's UPN and mail; the dc= parts of the root of the directory; the names of the profiles and their title. A word is 4-64 letters and digits; the last part of a host, of a domain and of the root (org, com, local) is not taken. Off: the admin panel and the configuration check warn."`
	DenyWords     []string `toml:"deny_words" doc:"More words a password must not contain, ignoring case: a city, the names of products and projects, abbreviations (at most 200). A word is 4-64 letters and digits. With ascii_only a word in Cyrillic letters matches nothing: add it in Latin letters."`
	History       int      `toml:"history" doc:"A new password must differ from this many last ones (0-24; 0 = no check)."`
	BreachedFile  string   `toml:"breached_file" doc:"List of breached passwords a new password must not be in: one password or one SHA-1 (40 hex digits, optionally followed by :count) per line, at most 256MiB; held in memory. In vault and standalone mode this, breached_urls or breached_check = \"off\" is required."`
	BreachedCheck string   `toml:"breached_check" doc:"\"off\" states that new passwords are not compared with a list of breached ones; empty with breached_file or breached_urls."`
	// BreachedURLs are links to lists of breached passwords the core
	// downloads itself (SPEC §31.8).
	BreachedURLs []string `toml:"breached_urls" doc:"Links (https://, at most 16) to lists of breached passwords in the format of breached_file; the core downloads them, refreshes them every breached_refresh and keeps the last good copy of each in the store directory. With breached_file or instead of it. A link never appears in the log, the events or the errors: only its host."`
	// BreachedRefresh is the interval of the downloads.
	BreachedRefresh Duration `toml:"breached_refresh" doc:"How often the lists of breached_urls are downloaded again (1h-8760h); a failed download is tried again after an hour."`
	// BreachedMaxEntries keeps the first N entries of every list.
	BreachedMaxEntries int `toml:"breached_max_entries" doc:"Take only the first N entries of every list of breached_urls (0 = all); lists usually begin with the most frequent passwords. breached_file is always read whole."`
	// BreachedCAFile verifies the servers of BreachedURLs.
	BreachedCAFile string `toml:"breached_ca_file" doc:"PEM file of the certificate authorities that sign the servers of breached_urls, at most 4MiB; empty: the system ones. Certificate verification cannot be turned off."`
	// BreachedAllowPrivate allows internal addresses for BreachedURLs.
	BreachedAllowPrivate bool `toml:"breached_allow_private" doc:"Allow breached_urls to reach internal addresses (loopback, private, link-local, shared, reserved, cloud metadata). Only in this file, never from the admin panel; the configuration check warns."`
	// MaxAge, ConsoleMaxAge and ExpireWarning are the age of passwords
	// (SPEC §31.9).
	MaxAge        Duration `toml:"max_age" doc:"Age after which the Insigno password is no longer accepted (24h-87600h; 0s = no limit, the default). NIST SP 800-63B-4 asks not to require periodic changes, only a change on evidence of compromise; the configuration check warns about a limit."`
	ConsoleMaxAge Duration `toml:"console_max_age" doc:"Age after which a password of the admin panel is no longer accepted (24h-87600h; 0s = no limit, the default); after it the admin panel lets the administrator in only to change it."`
	ExpireWarning Duration `toml:"expire_warning" doc:"How long before the end of the age the user page, the admin panel and the attributes shadow* warn (24h-2160h). A limit turned on or shortened ends no password earlier than this after the change."`
	// BreachedOnSignIn is what a sign-in with a breached password does
	// (SPEC §31.9).
	BreachedOnSignIn string `toml:"breached_on_sign_in" doc:"What a successful sign-in with a password of the list of breached passwords does: warn (default: the password is marked once, the person sees a banner and the admin panel shows it, the sign-in is accepted), must_change (the password must be changed before anything else; only from this file, and the admin panel cannot change it then) or off (no check). The admin panel sets warn or off (group policy)."`
	// InactiveLockAfter, AppInactiveAfter and InactiveWarning are the lock
	// for inactivity (SPEC §34).
	InactiveLockAfter Duration `toml:"inactive_lock_after" doc:"Lock the account in Insigno (every application and the user page) after this long without any action of the person (24h-87600h; 0s = off, the default; server.mode = vault or standalone). Nothing is written to the directory. An operator or administrator gives access back."`
	AppInactiveAfter  Duration `toml:"app_inactive_after" doc:"Take away access to one application after this long without a sign-in to it (24h-87600h; 0s = off, the default; server.mode = vault or standalone). profile.<name>.inactive_after overrides it for one application. A profile with mode = proxy under the rule needs cache.mode = replica or inactive_after = off."`
	InactiveWarning   string   `toml:"inactive_warning" doc:"How long before a lock for inactivity the person and the admin panel are warned (24h-2160h; empty = 336h) or off (no warning, only the event). A limit turned on or shortened locks nobody earlier than this after the change."`
}

// VaultLink holds [vault.link] (SPEC §18.5).
type VaultLink struct {
	TTL         Duration `toml:"ttl" doc:"How long a link for setting a password or connecting 2FA is valid (5m-72h)."`
	MaxAttempts int      `toml:"max_attempts" doc:"Wrong codes after which a link is revoked (1-20)."`
}

// VaultGenerator holds [vault.generator] (SPEC §18.6). The generator runs
// in the browser; the core only tells the page what to offer first.
type VaultGenerator struct {
	Kind   string `toml:"kind" doc:"Kind offered first: words (words of a list, a separator, two digits) or chars (random characters)."`
	Words  int    `toml:"words" doc:"Number of words of a words password (3-8)."`
	Length int    `toml:"length" doc:"Number of characters of a chars password (8-128); the page uses at least the min_length in force."`
}

// Web holds [web]: the API of the core for the web containers (SPEC
// §20.2) and the administrators of the panel.
type Web struct {
	Listen  string      `toml:"listen" doc:"Listen address of the API for the web containers (admin panel, user page); empty: off. Served over TLS only."`
	TLS     WebTLS      `toml:"tls" doc:"TLS of the listener; mandatory with listen."`
	Clients []WebClient `toml:"client" doc:"Web containers allowed to call the API ([[web.client]])."`
	Admin   WebAdmin    `toml:"admin" doc:"Admin panel: administrators and their sessions."`
	Portal  WebPortal   `toml:"portal" doc:"User page: sessions and the texts shown to users."`
}

// WebPortal holds [web.portal] (SPEC §22). The two texts are the starting
// values: values changed in the administrator panel are kept in the
// store and take precedence. BaseURL is read from the file only.
type WebPortal struct {
	SessionIdle     Duration `toml:"session_idle" doc:"A session of the user page ends after this time without a call (1m-1h)."`
	SessionMax      Duration `toml:"session_max" doc:"A session of the user page ends this long after the sign-in, whatever the activity (up to 24h)."`
	OrgName         string   `toml:"org_name" doc:"Name of the organization shown on the user page (at most 128 characters)."`
	SupportContacts string   `toml:"support_contacts" doc:"Whom a user asks for help, shown on the user page (at most 512 characters; line breaks allowed)."`
	BaseURL         string   `toml:"base_url" doc:"Address of the user page as people open it: https://host or https://host:port. When set, a created link for setting a password or connecting 2FA is given as a full address; without it, as its code alone."`
	TermsURL        string   `toml:"terms_url" doc:"Address of the rules of use, linked at the bottom of the user page (https:// only, at most 2048 characters). Without it the page has no such link."`
	// Password is which password opens the page for a person without a role
	// in the console (SPEC §35.7): PortalPasswordAldap or
	// PortalPasswordDirectory.
	Password string `toml:"password" doc:"Password people sign in to the user page with: aldap (their Insigno password; the directory password opens the page in a transition period only) or directory (a person without an Insigno password signs in with the directory password and a 2FA code, and an Insigno password is optional). directory needs server.mode = vault."`
	// SelfEnrollUntil and SelfEnrollCIDRs open the window in which people
	// connect 2FA themselves (SPEC §35.4).
	SelfEnrollUntil string   `toml:"self_enroll_until" doc:"End of the window (RFC 3339, e.g. 2027-03-01T00:00:00Z) in which a person who signs in to the user page with the password of the directory and a 2FA code (a profile that checks a code before that password, or web.portal.password = directory) connects 2FA after signing in to the user page with that password alone. Empty: 2FA is connected with a link only."`
	SelfEnrollCIDRs []string `toml:"self_enroll_cidrs" doc:"Networks the browsers of these people come from; required with self_enroll_until, never every address."`
	// Style, Color and Background are the look of the page (SPEC §40.3):
	// one of PortalStyles, PortalColors and PortalBackgrounds.
	Style      string `toml:"style" doc:"Look of the user page: plain (flat cards on a soft background) or glass (cards of frosted glass on a wall of the chosen color)."`
	Color      string `toml:"color" doc:"Color of the user page: blue, pine, grass, graphite, ocean, violet, plum, copper, amber, olive, night, azure or coffee."`
	Background string `toml:"background" doc:"Background of the user page, drawn in its color: soft, dawn, halo, aurora, sunset, diagonal, pearl, deep or flat. It has an effect with the style plain only."`
	// DirectoryPasswordName is what people call the password of the
	// directory (SPEC §40.4): one of PortalPasswordNames.
	DirectoryPasswordName string `toml:"directory_password_name" doc:"What the user page and the admin panel call the password of the directory: work (work password), computer (computer password), mail (work email password), computer_mail (computer or work email password), remote_desktop (remote desktop password), vpn (VPN password) or wifi (work Wi-Fi password). No effect with server.mode = standalone."`
	// UsernameHint is the hint under the user name (SPEC §40.5): one of
	// PortalUsernameHints, "" = by the kind of the directory
	// (Config.PortalUsernameHint).
	UsernameHint     string   `toml:"username_hint" doc:"Hint under the user name on the user page: computer (the same as for the work computer), support (the name IT support gave), apps (the same as in other work applications), none, or custom (username_hint_text). Empty: computer when every [[upstream]] has kind = ad, otherwise support."`
	UsernameHintText HintText `toml:"username_hint_text" doc:"Own hint under the user name, by language; both languages, only with username_hint = custom. Everybody sees it before the sign-in, programs that guess names included: better not to show what a user name looks like."`
	Subtitle         Subtitle `toml:"subtitle" doc:"Line under the name of the organization in the header of the user page, by language; a language without one gets the line of the mode."`
	// Install offers a signed-in person to install the page as an
	// application (SPEC §41.5).
	Install bool `toml:"install" doc:"Offer a signed-in person to install the user page as an application of a phone or a computer: it opens from its own icon in a window of its own. The sign-in and the sessions are the same."`
}

// HintText holds [web.portal] username_hint_text = { uk = "…", en = "…" }.
type HintText struct {
	UK string `toml:"uk" doc:"Ukrainian hint (one line, at most 128 characters)."`
	EN string `toml:"en" doc:"English hint (one line, at most 128 characters)."`
}

// Subtitle holds [web.portal] subtitle = { uk = "…", en = "…" }.
type Subtitle struct {
	UK string `toml:"uk" doc:"Ukrainian line (at most 128 characters)."`
	EN string `toml:"en" doc:"English line (at most 128 characters)."`
}

// Map returns the lines by language, without the empty ones; nil
// without any.
func (s Subtitle) Map() map[string]string {
	var out map[string]string
	for lang, text := range map[string]string{"uk": s.UK, "en": s.EN} {
		if text == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[lang] = text
	}
	return out
}

// WebTLS holds [web.tls].
type WebTLS struct {
	Builtin bool   `toml:"builtin" doc:"Issue the certificate from the built-in CA; the web container trusts that CA."`
	Cert    string `toml:"cert" doc:"Certificate path."`
	Key     string `toml:"key" doc:"Private key path."`
}

// Roles of a web client (SPEC §20.2).
const (
	WebRoleAdmin  = "admin"
	WebRolePortal = "portal"
)

// WebClient holds one web container ([[web.client]]).
type WebClient struct {
	Name       string        `toml:"name" doc:"Unique client name."`
	Role       string        `toml:"role" doc:"admin (admin panel) or portal (user page: vault and standalone modes, and proxy mode with a profile that checks a 2FA code before the password of the directory); a token opens the calls of its role only."`
	Token      secret.Inline `toml:"token" doc:"Token value (at least 32 bytes), inline (warned)."`
	TokenFile  string        `toml:"token_file" doc:"File holding the token."`
	AllowCIDRs []string      `toml:"allow_cidrs" doc:"Source networks the web container calls from; empty: any source with the token."`
}

// TokenSource returns the token source.
func (c *WebClient) TokenSource() secret.Source {
	return secret.Source{Inline: c.Token, File: c.TokenFile}
}

// WebAdmin holds [web.admin]. The groups select the administrators from
// the directory (SPEC §17.1, §19.2); their members, nested ones included,
// are synced into the store. The emergency administrator comes from
// secret files and works without the store and the directory.
type WebAdmin struct {
	Upstream      string `toml:"upstream" doc:"Upstream whose groups select the administrators; may be omitted when only one upstream is configured."`
	AdminGroup    string `toml:"admin_group" doc:"DN of the directory group whose members (nested included) have the admin role; needs [store]."`
	OperatorGroup string `toml:"operator_group" doc:"DN of the group of the operator role; needs [store]."`
	ViewerGroup   string `toml:"viewer_group" doc:"DN of the group of the viewer role; needs [store]."`
	// UserFields are the attributes of a person the console shows (SPEC
	// §32.10), read from the directory copies only.
	UserFields []string `toml:"user_fields" doc:"Attributes of a person the admin panel shows, read from the directory copies only: the first two under the user name in the list of users, all of them on the card. An attribute no copy keeps is not shown (aldap check warns). Passwords and their hashes are never shown."`
	// IncludeDisabled keeps in the selection the members of the role
	// groups that the directory marks as disabled or whose end has passed
	// (SPEC §32.3).
	IncludeDisabled bool `toml:"include_disabled" doc:"Keep in the selection of administrators the members of the role groups that are disabled in the directory or whose end has passed. Default false: the selection neither reads nor keeps them."`

	// ConsoleApps, ConsoleEdit and ConsoleReadOnly are what the console may
	// change (SPEC §32.11); without them it only shows. ConsoleListen are
	// the addresses an application created in the console may listen on.
	ConsoleApps     bool     `toml:"console_apps" doc:"The admin panel may create applications; they are kept in the store and apply only while this is true (needs [store])."`
	ConsoleEdit     []string `toml:"console_edit" doc:"Groups of settings in which the admin panel may also change the keys this file sets: portal (organization name, header subtitle, IT contacts, rules of use), policy (password rules), generator (password generator), link (lifetime of links), privacy (data controller, contact, terms of keeping data). A key this file does not set the admin panel changes without it; a key of a group not listed here that this file sets keeps the value of this file."`
	ConsoleReadOnly bool     `toml:"console_read_only" doc:"The admin panel only shows: it overrides console_apps, console_edit and profile.<name>.console, and no value saved in the admin panel applies, whether this file sets the key or not."`
	ConsoleListen   []string `toml:"console_listen" doc:"Addresses (host:port) an application created in the admin panel may listen on; each serves one application. Ports of the file are not offered."`

	EmergencyUser             string        `toml:"emergency_user" doc:"Name of the emergency administrator (role admin); works without [store] and without the directory. Set together with the password hash and the 2FA secret."`
	EmergencyPasswordHash     secret.Inline `toml:"emergency_password_hash" doc:"argon2id hash ($argon2id$...) of the emergency administrator's password, inline (warned). Rendered as *** like a secret."`
	EmergencyPasswordHashFile string        `toml:"emergency_password_hash_file" doc:"File holding the hash (aldapctl admin init creates it)."`
	EmergencyTOTPSecret       secret.Inline `toml:"emergency_totp_secret" doc:"2FA secret of the emergency administrator (base32, at least 160 bits), inline (warned). The code is required at every sign-in."`
	EmergencyTOTPSecretFile   string        `toml:"emergency_totp_secret_file" doc:"File holding the 2FA secret (aldapctl admin init creates it)."`

	SessionIdle Duration `toml:"session_idle" doc:"An admin panel session ends after this time without a call (1m-1h)."`
	SessionMax  Duration `toml:"session_max" doc:"An admin panel session ends this long after the sign-in, whatever the activity (up to 24h)."`
	StepUpAfter Duration `toml:"step_up_after" doc:"A sensitive action asks for a fresh 2FA code when the last check is older than this (1m-1h)."`
	// SessionProof is how long a console session lives without a signature
	// of the key its browser created at sign-in (SPEC §33.7).
	SessionProof Duration `toml:"session_proof" doc:"An admin panel session ends when its browser has not signed a challenge of the core with the key created at sign-in for this long (1m-15m); the page signs at half of it. Set in the file only."`
	// PermitMax bounds a permission of the server for a console session
	// (SPEC §33.4).
	PermitMax Duration `toml:"permit_max" doc:"Longest a permission of the server approved with aldapctl request approve lasts for one admin panel session (1m-1h); it ends earlier with the session. Set in the file only."`
}

// EmergencyHashSource returns the source of the password hash.
func (a *WebAdmin) EmergencyHashSource() secret.Source {
	return secret.Source{Inline: a.EmergencyPasswordHash, File: a.EmergencyPasswordHashFile}
}

// EmergencyTOTPSource returns the source of the 2FA secret.
func (a *WebAdmin) EmergencyTOTPSource() secret.Source {
	return secret.Source{Inline: a.EmergencyTOTPSecret, File: a.EmergencyTOTPSecretFile}
}

// EmergencySet reports whether any key of the emergency administrator is set.
func (a *WebAdmin) EmergencySet() bool {
	return a.EmergencyUser != "" || a.EmergencyHashSource().IsSet() || a.EmergencyTOTPSource().IsSet()
}

// Groups returns the configured role groups, highest role first.
func (a *WebAdmin) Groups() []RoleGroup {
	var out []RoleGroup
	for _, g := range []RoleGroup{{RoleAdmin, a.AdminGroup}, {RoleOperator, a.OperatorGroup}, {RoleViewer, a.ViewerGroup}} {
		if g.DN != "" {
			out = append(out, g)
		}
	}
	return out
}

// Administrator roles, highest first (SPEC §21).
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// RoleGroup is one role with the DN of its group.
type RoleGroup struct {
	Role string
	DN   string
}

// UpstreamName returns the upstream of the administrator groups: the one
// configured, or the only upstream of cfg.
func (a *WebAdmin) UpstreamName(cfg *Config) string {
	if a.Upstream != "" || len(cfg.Upstreams) != 1 {
		return a.Upstream
	}
	for name := range cfg.Upstreams {
		return name
	}
	return ""
}

// StoreKey holds [store.key]: where the two key halves come from.
type StoreKey struct {
	Half1File string    `toml:"half1_file" doc:"Secret file with the first key half (base64, at least 32 bytes)."`
	Half2File string    `toml:"half2_file" doc:"Secret file with the second key half; exactly one of half2_file and [store.key.keyholder]. Switching between them takes a reload; the half must be the same."`
	Keyholder Keyholder `toml:"keyholder" doc:"The second key half from a Keyholder service on another host."`
}

// Half2 reports the source of the second half: "file", "keyholder" or "".
func (k *StoreKey) Half2() string {
	switch {
	case k.Half2File != "":
		return "file"
	case k.Keyholder.Enabled():
		return "keyholder"
	}
	return ""
}

// Keyholder holds [store.key.keyholder] (SPEC §16.3).
type Keyholder struct {
	URL         string        `toml:"url" doc:"https://host:port/path of the Keyholder service; the path is part of the signed request."`
	ID          string        `toml:"id" doc:"Slot identifier given to Keyholder (4-64 letters, digits, - or _)."`
	Key         secret.Inline `toml:"key" doc:"Slot key (hex or base64, at least 32 bytes), inline (warned); it is never sent."`
	KeyFile     string        `toml:"key_file" doc:"File holding the slot key."`
	KeyEnv      string        `toml:"key_env" doc:"Environment variable holding the slot key."`
	Fingerprint string        `toml:"fingerprint" doc:"SHA-256 fingerprint of the Keyholder certificate (64 hex digits, colons allowed); no CA is used."`
	Timeout     Duration      `toml:"timeout" doc:"Timeout of one request to Keyholder."`
}

// Enabled reports whether any Keyholder key is set.
func (k *Keyholder) Enabled() bool {
	return k.URL != "" || k.ID != "" || k.Key.IsSet() || k.KeyFile != "" || k.KeyEnv != "" || k.Fingerprint != ""
}

// KeySource returns the slot key source.
func (k *Keyholder) KeySource() secret.Source {
	return secret.Source{Inline: k.Key, File: k.KeyFile, Env: k.KeyEnv}
}

// Upstream describes one upstream directory ([upstream.<name>]).
type Upstream struct {
	Servers               []string      `toml:"servers" doc:"Server URLs in priority order: ldap://host:389 or ldaps://host:636."`
	Kind                  string        `toml:"kind" doc:"ad (Active Directory specifics enabled) or generic."`
	StartTLS              bool          `toml:"starttls" doc:"Upgrade ldap:// connections with StartTLS."`
	StartTLSRequired      bool          `toml:"starttls_required" doc:"Refuse to work when StartTLS cannot be negotiated."`
	TLSCAFile             string        `toml:"tls_ca_file" doc:"CA bundle used to verify the upstream certificate, at most 4MiB."`
	TLSInsecureSkipVerify bool          `toml:"tls_insecure_skip_verify" doc:"Disable certificate verification. Logged as a warning on every start and reported as insecure_config."`
	TLSServerName         string        `toml:"tls_server_name" doc:"SNI and expected certificate name when it differs from the host."`
	BindDN                string        `toml:"bind_dn" doc:"Service account DN used for searches (read-only)."`
	BindPassword          secret.Inline `toml:"bind_password" doc:"Service account password, inline (warned)."`
	BindPasswordFile      string        `toml:"bind_password_file" doc:"File holding the service account password."`
	BindPasswordEnv       string        `toml:"bind_password_env" doc:"Environment variable holding the service account password."`
	BaseDN                string        `toml:"base_dn" doc:"Directory root, used for RootDSE and to validate profile bases."`
	HealthInterval        Duration      `toml:"health_interval" doc:"Interval between health checks."`
	HealthCheck           string        `toml:"health_check" doc:"Health check kind: rootdse, bind or search."`
	PageSize              int           `toml:"page_size" doc:"Page size for the paged results control."`
	AuditServiceAccount   bool          `toml:"audit_service_account" doc:"kind = ad: on start, warn and emit insecure_config when the service account is in an administrative group. kind = generic: not checked."`
	IDAttribute           string        `toml:"id_attribute" doc:"kind = generic only: attribute with a stable unique value per account (entryUUID, nsUniqueId, ipaUniqueID) that keys the records of the account in the store (server.mode = vault, and proxy with [store]). No value may repeat in any generic directory. Empty: keyed by DN; refused in vault mode for two generic directories with the same or nested bases."`
	DisabledFilter        string        `toml:"disabled_filter" doc:"kind = generic only: RFC 4515 filter that marks a disabled account, such as (nsAccountLock=TRUE) or (pwdAccountLockedTime=*). A matching account is refused with reason disabled: in vault mode by the directory copy after the next sync, in proxy mode at the bind. Empty: not checked."`
	Failover              Failover      `toml:"failover" doc:"Failover thresholds and strategy."`
	Pool                  Pool          `toml:"pool" doc:"Connection pool."`
	Timeouts              Timeouts      `toml:"timeouts" doc:"Operation timeouts."`
}

// BindPasswordSource returns the service account password source.
func (u *Upstream) BindPasswordSource() secret.Source {
	return secret.Source{Inline: u.BindPassword, File: u.BindPasswordFile, Env: u.BindPasswordEnv}
}

// Failover holds upstream failover settings ([upstream.<name>.failover]).
type Failover struct {
	FailThreshold    int    `toml:"fail_threshold" doc:"Consecutive failures that mark a server down."`
	RecoverThreshold int    `toml:"recover_threshold" doc:"Consecutive successes that mark a server up."`
	PreferPrimary    bool   `toml:"prefer_primary" doc:"Return to the first healthy server in the list."`
	Strategy         string `toml:"strategy" doc:"Server selection: primary or roundrobin."`
}

// Pool holds upstream connection pool settings ([upstream.<name>.pool]).
type Pool struct {
	Size    int      `toml:"size" doc:"Connections per server."`
	MaxIdle Duration `toml:"max_idle" doc:"Close idle connections after this long."`
}

// Timeouts holds upstream operation timeouts ([upstream.<name>.timeouts]).
type Timeouts struct {
	Connect Duration `toml:"connect" doc:"TCP and TLS connect timeout."`
	Bind    Duration `toml:"bind" doc:"Bind timeout."`
	Search  Duration `toml:"search" doc:"Search timeout."`
}

// Ratelimit holds limits and locking ([ratelimit]).
type Ratelimit struct {
	Enabled              bool            `toml:"enabled" doc:"Enable rate limiting and locks."`
	NegativeCacheTTL     Duration        `toml:"negative_cache_ttl" doc:"Remember a failed (account, password hash) pair this long and do not retry it upstream."`
	ConstantTimeBindFail bool            `toml:"constant_time_bind_fail" doc:"Answer every failed bind at one moment, whatever the name is (anti-enumeration): the pause is counted from the usual time of a refusal, and the answer comes no sooner than the p95 latency of successful binds."`
	LockResponse         string          `toml:"lock_response" doc:"LDAP result for locked clients: invalidCredentials or busy."`
	AllowCIDRs           []string        `toml:"allow_cidrs" doc:"Source networks exempt from limits."`
	AllowAccounts        []string        `toml:"allow_accounts" doc:"Accounts exempt from locking."`
	IP                   IPLimits        `toml:"ip" doc:"Per-source-IP limits."`
	Account              AccountLimits   `toml:"account" doc:"Per-account limits in one application (profile)."`
	AccountTotal         TotalLimits     `toml:"account_total" doc:"Per-account limits in all applications together, the user page included; global only."`
	AccountDirectory     DirectoryLimits `toml:"account_directory" doc:"Per-account limits of wrong directory passwords in all auth = upstream profiles together; global only."`
	Delay                DelayLimits     `toml:"delay" doc:"Progressive delay after failures."`
	Tarpit               Tarpit          `toml:"tarpit" doc:"Tarpit for sources in attack state."`
	Lockdown             Lockdown        `toml:"lockdown" doc:"Lockdown mode."`
}

// IPLimits holds per-IP limits ([ratelimit.ip]).
type IPLimits struct {
	MaxFailures int `toml:"max_failures" doc:"Different accounts (unknown names included) with a wrong password from one IP in one application within window that lock the IP in that application. Repeated wrong passwords of one account do not count again."`
	// WebMaxFailures is the limit of the pages (SPEC §42.6); profiles have
	// none.
	WebMaxFailures int      `toml:"web_max_failures" doc:"Different accounts (unknown names included) with a wrong password from one IP on the user page or in the admin panel within ip.window that close that page to the IP for ip.lock_duration. Applications use max_failures."`
	Window         Duration `toml:"window" doc:"Failure counting window."`
	LockDuration   Duration `toml:"lock_duration" doc:"How long a locked IP stays locked in the application."`
	BindRPS        int      `toml:"bind_rps" doc:"Sustained binds per second (token bucket)."`
	BindBurst      int      `toml:"bind_burst" doc:"Bind burst size."`
	SearchRPS      int      `toml:"search_rps" doc:"Sustained searches per second."`
	SearchBurst    int      `toml:"search_burst" doc:"Search burst size."`
}

// AccountLimits holds per-account limits in one application
// ([ratelimit.account], SPEC §38.1).
type AccountLimits struct {
	MaxFailures  int      `toml:"max_failures" doc:"Wrong passwords of one account in one application within window that lock sign-in to that application only."`
	Window       Duration `toml:"window" doc:"Failure counting window."`
	LockDuration Duration `toml:"lock_duration" doc:"How long sign-in to the application stays locked for the account."`
}

// TotalLimits holds the per-account limits of all applications together
// ([ratelimit.account_total], SPEC §38.1).
type TotalLimits struct {
	MaxFailures  int      `toml:"max_failures" doc:"Wrong passwords of one account in all applications together, the user page included, within window that lock sign-in everywhere."`
	Window       Duration `toml:"window" doc:"Failure counting window."`
	LockDuration Duration `toml:"lock_duration" doc:"How long sign-in stays locked everywhere for the account."`
}

// DirectoryLimits holds the per-account limits of wrong directory
// passwords ([ratelimit.account_directory], SPEC §38.1).
type DirectoryLimits struct {
	MaxFailures  int      `toml:"max_failures" doc:"Wrong directory passwords of one account in all auth = upstream profiles together within window that lock every such profile. Keep it below the lockout threshold of the directory."`
	Window       Duration `toml:"window" doc:"Failure counting window."`
	LockDuration Duration `toml:"lock_duration" doc:"How long the auth = upstream profiles stay locked for the account. Keep it longer than the lockout observation window of the directory (default 30m plus 5m for clock differences)."`
}

// DelayLimits holds progressive delay settings ([ratelimit.delay]).
type DelayLimits struct {
	Base Duration `toml:"base" doc:"Delay after the first failure; doubles on each next failure."`
	Max  Duration `toml:"max" doc:"Upper bound of the delay."`
}

// Tarpit holds tarpit settings ([ratelimit.tarpit]).
type Tarpit struct {
	Enabled  bool     `toml:"enabled" doc:"Hold connections from attacking sources and answer slowly."`
	Delay    Duration `toml:"delay" doc:"Response delay for tarpitted connections."`
	MaxConns int      `toml:"max_conns" doc:"Maximum tarpitted connections held at once."`
}

// Lockdown holds lockdown settings ([ratelimit.lockdown]).
type Lockdown struct {
	Auto          bool     `toml:"auto" doc:"Enter lockdown automatically on a high level attack_start."`
	AllowCIDRs    []string `toml:"allow_cidrs" doc:"Source networks still served during lockdown."`
	AllowAccounts []string `toml:"allow_accounts" doc:"Accounts still served during lockdown."`
}

// Intrusion holds detector settings ([ids]).
type Intrusion struct {
	SummaryInterval Duration       `toml:"summary_interval" doc:"Interval of attack_summary events during an attack."`
	QuietPeriod     Duration       `toml:"quiet_period" doc:"Silence after which attack_end is emitted."`
	Spray           Spray          `toml:"spray" doc:"Password spray detector."`
	Stuffing        Stuffing       `toml:"stuffing" doc:"Credential stuffing detector."`
	SlowBrute       SlowBrute      `toml:"slow_brute" doc:"Slow brute force detector."`
	Enumeration     Enumeration    `toml:"enumeration" doc:"Account enumeration detector."`
	Recon           Detector       `toml:"recon" doc:"Reconnaissance search signatures."`
	Anomaly         Anomaly        `toml:"anomaly" doc:"Baseline and anomaly detector."`
	Honeytoken      Honeytoken     `toml:"honeytoken" doc:"Honeytoken detector."`
	Fingerprint     Detector       `toml:"fingerprint" doc:"TLS and LDAP client fingerprint detector."`
	ClientIPMasked  ClientIPMasked `toml:"client_ip_masked" doc:"Detector of a proxy or container network that replaces client addresses with its own (insecure_config what=client_ip_masked)."`
}

// ClientIPMasked holds the detector of hidden client addresses
// ([ids.client_ip_masked]): most binds and searches arriving from one
// private address for several accounts means a NAT, proxy or container
// network (podman-compose, a custom Podman network) stands between the
// clients and ALDAP, and per-IP limits, allow_cidrs and the IDS see only
// that address.
type ClientIPMasked struct {
	Enabled         bool     `toml:"enabled" doc:"Enable the detector."`
	Window          Duration `toml:"window" doc:"Observation window."`
	MinRequests     int      `toml:"min_requests" doc:"Binds and searches within window needed before the share is judged."`
	MinSharePercent int      `toml:"min_share_percent" doc:"Share (percent) of the binds and searches from one private address that triggers the detector."`
	MinAccounts     int      `toml:"min_accounts" doc:"Distinct accounts seen from that address that trigger the detector."`
	IgnoreCIDRs     []string `toml:"ignore_cidrs" doc:"Sources never reported, e.g. an application server that binds on behalf of its users."`
}

// Detector is a detector with only an on/off switch.
type Detector struct {
	Enabled bool `toml:"enabled" doc:"Enable the detector."`
}

// Spray holds spray detector settings ([ids.spray]).
type Spray struct {
	Enabled          bool     `toml:"enabled" doc:"Enable the detector."`
	Window           Duration `toml:"window" doc:"Observation window."`
	MinAccounts      int      `toml:"min_accounts" doc:"Distinct accounts tried from one source that trigger the detector."`
	SamePasswordHash bool     `toml:"same_password_hash" doc:"Require the same password hash across accounts."`
}

// Stuffing holds stuffing detector settings ([ids.stuffing]).
type Stuffing struct {
	Enabled  bool     `toml:"enabled" doc:"Enable the detector."`
	Window   Duration `toml:"window" doc:"Observation window."`
	MinPairs int      `toml:"min_pairs" doc:"Distinct (account, password) pairs from one IP that trigger the detector, together with min_failures and min_failure_percent."`
	// Refused pairs: the passwords of ordinary people behind one address
	// are pairs too, and most of them are right.
	MinFailures       int `toml:"min_failures" doc:"Refused pairs among them that the detector needs (at least 1)."`
	MinFailurePercent int `toml:"min_failure_percent" doc:"Share of refused pairs among all pairs of the window that the detector needs, in percent (1-100)."`
}

// SlowBrute holds slow brute force detector settings ([ids.slow_brute]).
type SlowBrute struct {
	Enabled       bool     `toml:"enabled" doc:"Enable the detector."`
	Window        Duration `toml:"window" doc:"Observation window."`
	MinFailures   int      `toml:"min_failures" doc:"Failures within window that trigger the detector."`
	MaxRatePerMin int      `toml:"max_rate_per_min" doc:"Upper rate (per minute) still counted as slow."`
}

// Enumeration holds enumeration detector settings ([ids.enumeration]).
type Enumeration struct {
	Enabled     bool `toml:"enabled" doc:"Enable the detector."`
	MinAccounts int  `toml:"min_accounts" doc:"Consecutive distinct accounts without a success that trigger the detector."`
}

// Anomaly holds anomaly detector settings ([ids.anomaly]).
type Anomaly struct {
	Enabled  bool     `toml:"enabled" doc:"Enable the detector."`
	LearnFor Duration `toml:"learn_for" doc:"Baseline learning period after start."`
}

// Honeytoken holds honeytoken detector settings ([ids.honeytoken]).
type Honeytoken struct {
	Enabled      bool     `toml:"enabled" doc:"Enable the detector."`
	LockDuration Duration `toml:"lock_duration" doc:"Lock duration applied to a source that touches a honeytoken."`
}

// Profile describes one client-facing profile ([profile.<name>]).
type Profile struct {
	// Title is the name of the application for people (SPEC §32.9). It is
	// left out of the JSON form, which fingerprints the copy of the
	// profile: the copy does not depend on it.
	Title string `toml:"title" json:"-" doc:"Name of the application for people in the admin panel; without it the name of the profile."`
	// DataLocation and TransferBasis are left out of the JSON form, which
	// names the copy of the profile: the copy does not depend on them.
	DataLocation     string        `toml:"data_location" json:"-" doc:"Where the application keeps the data of people it gets: \"own\" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. \"DE\"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it the application answers as if nobody had access to it."`
	TransferBasis    string        `toml:"transfer_basis" json:"-" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
	Listen           []string      `toml:"listen" doc:"Listen addresses, e.g. \":636\" or \"10.0.0.5:636\", or \"systemd:<name>\" for the sockets systemd passes with that FileDescriptorName= (socket activation)."`
	ProxyProtocol    ProxyProtocol `toml:"proxy_protocol" doc:"PROXY protocol v1/v2 header from a trusted proxy in front of the listeners (client address from the header)."`
	Transport        string        `toml:"transport" doc:"ldaps, ldap, starttls or ldap+starttls (plain allowed, StartTLS optional)."`
	StartTLSRequired bool          `toml:"starttls_required" doc:"Reject binds without TLS with confidentialityRequired."`
	TLS              TLSOverride   `toml:"tls" doc:"Overrides of [tls] for this profile."`
	Upstream         string        `toml:"upstream" doc:"Name of the upstream to use; not set in server.mode = standalone (the profile reads the own directory)."`
	Mode             string        `toml:"mode" doc:"proxy, honeypot (every request is a honeytoken hit) or mock (answers from mock.file, no upstream)."`
	Auth             string        `toml:"auth" doc:"Who checks user passwords: upstream (the directory) or local (Insigno passwords; needs server.mode = vault or standalone, cache.mode = replica and mode = proxy). In standalone local is the only value and the default."`
	// OnServiceRefusal is left out of the JSON form, which fingerprints the
	// copy of the profile (cmd/aldap cacheFingerprint): the copy does not
	// depend on it, and a copy dropped by switching it on would leave
	// nothing to work from while the directory refuses (SPEC §32.4).
	OnServiceRefusal string `toml:"on_service_refusal" json:"-" doc:"While the directory refuses the service account of the upstream of the profile: stop or use_copy (needs server.mode = vault and auth = local). Empty: as [directory] on_service_refusal."`
	// IncludeDisabled is left out of the JSON form while false, so the
	// copy on disk of an earlier version is read after an update and the
	// first sync tells the accounts that left it (SPEC §32.3).
	IncludeDisabled bool `toml:"include_disabled" json:",omitempty" doc:"Keep in the copy of the profile the accounts that are disabled in the directory or whose end has passed (needs server.mode = vault). Default false: the copy neither reads nor keeps them, and the application does not see them."`
	// Console is what the console may change of the profile (SPEC §32.11);
	// left out of the JSON form, which names the copy of the profile.
	Console string `toml:"console" json:"-" doc:"read or edit: with edit the admin panel changes the title, the directory group, the second factor and the end of the transition period of the application, also those this file sets. With read a key this file sets keeps the value of this file; for one it does not set, the value of the admin panel applies. Default read."`
	// Password and AppPassword are left out of the JSON form, which names
	// the copy of the profile: the copy does not depend on them.
	Password           string            `toml:"password" json:"-" doc:"Which passwords a bind accepts (needs auth = local): main (the Insigno password), per_profile (only the password of this application; the Insigno password is refused) or main_or_per_profile (either; every bind computes two hashes). Default main. A value set in the admin panel takes precedence while console = \"edit\"."`
	AppPassword        string            `toml:"app_password" json:"-" doc:"Who sets the password of the application: generated (the core draws 24 random characters and shows them once) or own (the person chooses one under [vault.policy], different from the Insigno password). Default generated. A value set in the admin panel takes precedence while console = \"edit\"."`
	AppPasswordMaxAge  Duration          `toml:"app_password_max_age" json:"-" doc:"Age after which a password of this application is no longer accepted (24h-87600h; 0s = no limit, the default; needs password = per_profile or main_or_per_profile). A value set in the admin panel takes precedence while console = \"edit\"."`
	InactiveAfter      string            `toml:"inactive_after" json:"-" doc:"Take away access to this application after this long without a sign-in to it (24h-87600h) or off (no rule for this application; server.mode = vault or standalone, mode = proxy). Empty: [vault.policy] app_inactive_after. A limit in force needs cache.mode = replica: the copy lists who has access. The lock of the whole account still applies. A value set in the admin panel takes precedence while console = \"edit\"."`
	InactiveWarning    string            `toml:"inactive_warning" json:"-" doc:"How long before access to this application is taken away for inactivity the person and the admin panel are warned (24h-2160h) or off. Empty: [vault.policy] inactive_warning. A value set in the admin panel takes precedence while console = \"edit\"."`
	InactiveRestore    string            `toml:"inactive_restore" json:"-" doc:"Who gives access to this application back after it was taken away for inactivity: self (the person on the user page with a 2FA code; without 2FA, an operator or administrator) or admin (an operator or administrator only). Empty: self. A value set in the admin panel takes precedence while console = \"edit\"."`
	SecondFactor       string            `toml:"second_factor" doc:"none, totp, approve or totp_or_approve. totp: the bind password is the password followed by the six digits of the 2FA code, with or without the sign @ between them; with auth = upstream the code is checked before the directory sees the password. approve: after the right password the sign-in waits until the person confirms it where approve_by says. totp_or_approve: a password with a code is taken at once, one without waits for the person; with auth = upstream the code is told only by the sign @ before it. With totp an account without 2FA is refused; a confirmation needs 2FA, or a system of approve_by that knows the person. With auth = upstream this needs [store], cache.mode = replica and a [[web.client]] with role = portal, where people connect 2FA."`
	ApproveMode        string            `toml:"approve_mode" doc:"With second_factor = approve or totp_or_approve: after or ahead. after: every sign-in asks the person and waits for the answer. ahead: the person opens sign-in to this application beforehand, where approve_by says; for approve_ahead every sign-in with the right password gets in at once, and without an open sign-in it is refused. ahead is for applications that wait for an answer only a few seconds."`
	ApproveBy          []string          `toml:"approve_by" doc:"With second_factor = approve or totp_or_approve: where the answer of the person is taken from. portal is the user page; api:<name> is a trusted system with the API token of that name, which needs the scope approvals:decide. Several values: any of them."`
	ApproveAhead       Duration          `toml:"approve_ahead" doc:"With approve_mode = ahead: how long a sign-in the person opened stays open (30s-15m); the person can close it earlier."`
	ApproveTimeout     Duration          `toml:"approve_timeout" doc:"With second_factor = approve or totp_or_approve: how long a sign-in to this application waits for the person (10s-5m). 0s: [approve] timeout. Not with approve_mode = ahead, where nothing waits."`
	TOTPReuseWindow    Duration          `toml:"totp_reuse_window" doc:"With second_factor = totp or totp_or_approve: how long the same password and code is accepted again from the same client address, for applications that repeat the bind with stored credentials (0s-24h; auth = local only). 0s: every bind needs a fresh code."`
	TransitionUntil    string            `toml:"transition_until" doc:"End of the transition period (RFC 3339, e.g. 2027-03-01T00:00:00Z; needs auth = local): until then an account without an Insigno password is checked by the directory. Empty: no transition period. A date set in the admin panel takes precedence while console = \"edit\"."`
	Mock               Mock              `toml:"mock" doc:"Mock mode source."`
	VirtualBase        string            `toml:"virtual_base" doc:"DN the client sees; all DNs are rewritten under it and bases outside it get noSuchObject."`
	Bases              []string          `toml:"bases" doc:"Real upstream subtrees searched for users."`
	Sources            []ProfileSource   `toml:"sources" doc:"Real upstream subtrees, each with an optional filter of its own AND-ed to filter: a source narrows the selection, never widens it. A bases entry is a source without a filter; bases and sources combine. Not settable from the environment."`
	Filter             string            `toml:"filter" doc:"Mandatory filter AND-ed to every client filter. Default for kind = ad selects enabled person accounts (with include_disabled = true, all person accounts); in server.mode = standalone (objectClass=inetOrgPerson)."`
	ExcludeFilter      string            `toml:"exclude_filter" doc:"Optional filter NOT-ed to every client filter."`
	Attrs              Attrs             `toml:"attrs" doc:"Attribute policy."`
	ObjectClass        ObjectClass       `toml:"objectclass" doc:"Object class rewriting."`
	RDNAttr            string            `toml:"rdn_attr" doc:"Attribute used as RDN in virtual user DNs; uid by default with server.mode = standalone. Choose one that does not repeat, such as sAMAccountName or uid: a DN that several people have names none of them."`
	ClientBind         ClientBind        `toml:"client_bind" doc:"Local service login of the application; without it only user binds are possible."`
	UserBind           UserBind          `toml:"user_bind" doc:"User bind policy."`
	AnonymousBind      bool              `toml:"anonymous_bind" doc:"Allow anonymous bind."`
	Groups             map[string]Group  `toml:"groups" doc:"Virtual groups, one table per group name."`
	NestedGroups       bool              `toml:"nested_groups" doc:"Transitive memberOf."`
	NestedDepth        int               `toml:"nested_depth" doc:"Recursion limit for nested groups on generic upstreams."`
	Honeytokens        []string          `toml:"honeytokens" doc:"Trap accounts returned as ordinary users."`
	HoneytokenInGroups bool              `toml:"honeytoken_in_groups" doc:"List honeytokens as members of virtual groups."`
	HoneytokenTemplate map[string]string `toml:"honeytoken_template" doc:"Attribute templates for honeytoken entries."`
	Cache              Cache             `toml:"cache" doc:"Cache mode."`
	Limits             Limits            `toml:"limits" doc:"Request and connection limits."`
	Ratelimit          RatelimitPatch    `toml:"ratelimit" doc:"Overrides of [ratelimit] for this profile; unset keys inherit."`
	Shadow             Shadow            `toml:"shadow" doc:"Shadow rules evaluated in parallel; differences are reported as shadow_diff."`
	Record             Record            `toml:"record" doc:"Request recording for replay."`

	// set records the keys the file or the environment gave explicitly
	// (profileExplicitKeys): in server.mode = standalone an unset key
	// takes the only value the own directory works with, and an explicit
	// other value is refused (SPEC §25.7).
	set map[string]bool
	// origin records, by dotted key, where every key the file or the
	// environment gave comes from: OriginFile or OriginEnvironment (SPEC
	// §32.9). A key it does not name has its default.
	origin map[string]string
	// given names who gives the keys whose value the console set over the
	// file or the environment (Config.GivenBy).
	given map[string]string
}

// Where the value of a profile key comes from (Profile.Origin).
const (
	OriginFile        = "file"
	OriginEnvironment = "environment"
)

// Origin returns where the value of the dotted key of the profile comes
// from: OriginFile, OriginEnvironment, or "" for a default.
func (p *Profile) Origin(key string) string { return p.origin[key] }

func (p *Profile) setOrigin(key, origin string) { overOrigin(&p.origin, &p.given, key, origin) }

// profileExplicitKeys are the keys of a profile whose explicit setting
// matters (Profile.IsSet), as dotted paths.
var profileExplicitKeys = []string{"auth", "cache.mode", "rdn_attr"}

// IsSet reports whether the file or the environment set the key of the
// profile explicitly (one of profileExplicitKeys).
func (p *Profile) IsSet(key string) bool { return p.set[key] }

func (p *Profile) markSet(key string) {
	if p.set == nil {
		p.set = map[string]bool{}
	}
	p.set[key] = true
}

// ProfileSource is one [[profile.<name>.sources]] table: a subtree and the
// filter that selects users in it on top of the profile filter.
type ProfileSource struct {
	Base   string `toml:"base" doc:"Real upstream subtree (required); must not overlap another source or base when either has a filter."`
	Filter string `toml:"filter" doc:"Filter of this source in upstream attribute names, AND-ed to profile filter (and exclude_filter) for this subtree only; empty = profile filter alone."`
}

// ListenSystemdPrefix marks a profile listen entry naming sockets
// inherited from systemd (LISTEN_FDNAMES) instead of an address.
const ListenSystemdPrefix = "systemd:"

// ProxyProtocol holds [profile.<name>.proxy_protocol].
type ProxyProtocol struct {
	Enabled      bool     `toml:"enabled" doc:"Accept a PROXY protocol v1 or v2 header from trusted_cidrs; the header's source address becomes the client address."`
	TrustedCIDRs []string `toml:"trusted_cidrs" doc:"Proxy addresses whose header is accepted (required when enabled). A connection from elsewhere that sends a header is closed and reported as insecure_config."`
}

// TLSOverride is a partial TLS section: unset keys inherit from [tls].
type TLSOverride struct {
	Mode              *string   `toml:"mode" doc:"See tls.mode."`
	CADir             *string   `toml:"ca_dir" doc:"See tls.ca_dir."`
	AutoInit          *bool     `toml:"auto_init" doc:"See tls.auto_init."`
	Cert              *string   `toml:"cert" doc:"See tls.cert."`
	Key               *string   `toml:"key" doc:"See tls.key."`
	AutoRenewBefore   *Duration `toml:"auto_renew_before" doc:"See tls.auto_renew_before."`
	ExpiryAlertBefore *Duration `toml:"expiry_alert_before" doc:"See tls.expiry_alert_before."`
	SAN               *[]string `toml:"san" doc:"See tls.san."`
	KeyType           *string   `toml:"key_type" doc:"See tls.key_type."`
	MinVersion        *string   `toml:"min_version" doc:"See tls.min_version."`
	LegacyCiphers     *bool     `toml:"legacy_ciphers" doc:"See tls.legacy_ciphers; only for the listeners of this profile."`
	ClientAuth        *string   `toml:"client_auth" doc:"See tls.client_auth."`
	ClientCA          *string   `toml:"client_ca" doc:"See tls.client_ca."`
}

// Mock holds mock mode settings ([profile.<name>.mock]).
type Mock struct {
	File string `toml:"file" doc:"TOML or CSV file with the entries served in mock mode, at most 16MiB."`
}

// Attrs holds the attribute policy ([profile.<name>.attrs]).
type Attrs struct {
	Allow    []string          `toml:"allow" doc:"Attributes returned to clients. \"*\" is rejected; operational attributes only when listed."`
	Map      map[string]string `toml:"map" doc:"client_name = \"upstream_name\" renames."`
	Computed map[string]string `toml:"computed" doc:"name = \"go-template\" computed attributes."`
	Mask     map[string]string `toml:"mask" doc:"name = \"pattern\" masking, e.g. \"***{last4}\"."`
}

// ObjectClass holds object class rewriting ([profile.<name>.objectclass]).
type ObjectClass struct {
	Map map[string]string `toml:"map" doc:"upstream_class = \"client_class\" renames."`
}

// ClientBind holds the application service login ([profile.<name>.client_bind]).
type ClientBind struct {
	DN           string        `toml:"dn" doc:"Local service DN of the application."`
	Password     secret.Inline `toml:"password" doc:"Service password, inline (warned)."`
	PasswordFile string        `toml:"password_file" doc:"File holding the service password."`
	PasswordEnv  string        `toml:"password_env" doc:"Environment variable holding the service password."`
	PasswordHash secret.Inline `toml:"password_hash" doc:"argon2id hash ($argon2id$...) of the service password; alternative to the password forms. Rendered as *** like a secret."`
}

// PasswordSource returns the client bind password source.
func (c *ClientBind) PasswordSource() secret.Source {
	return secret.Source{Inline: c.Password, File: c.PasswordFile, Env: c.PasswordEnv}
}

// UserBind holds the user bind policy ([profile.<name>.user_bind]).
type UserBind struct {
	Allow             bool   `toml:"allow" doc:"Forward user binds to the upstream."`
	DefaultDomain     string `toml:"default_domain" doc:"Deprecated, no effect: a domain-qualified or bare name is looked up by sAMAccountName (uid) and bound with the DN of that account."`
	RequireMembership bool   `toml:"require_membership" doc:"Only accounts the profile serves (bases, sources, filter, exclude_filter) may bind; false = every account whose password the directory accepts."`
}

// Group describes one virtual group ([profile.<name>.groups.<gname>]).
type Group struct {
	Description string       `toml:"description" doc:"Group description attribute."`
	ObjectClass string       `toml:"objectclass" doc:"groupOfNames, group or posixGroup."`
	GIDNumber   int          `toml:"gid_number" doc:"gidNumber for posixGroup; in server.mode = standalone a posixGroup with exactly one group of the own directory in members.ad_groups takes the number of that group, and the key is an error there."`
	Members     GroupMembers `toml:"members" doc:"Membership sources."`
}

// GroupMembers describes how a virtual group is populated ([profile.<name>.groups.<gname>.members]).
type GroupMembers struct {
	Bases    []string `toml:"bases" doc:"Subtrees searched; default profile.bases."`
	Filter   string   `toml:"filter" doc:"Filter; default profile.filter."`
	ADGroups []string `toml:"ad_groups" doc:"Upstream group DNs whose members are included."`
	Include  []string `toml:"include" doc:"Accounts always included."`
	Exclude  []string `toml:"exclude" doc:"Accounts always excluded."`
}

// Cache holds cache settings ([profile.<name>.cache]).
type Cache struct {
	Mode           string   `toml:"mode" doc:"none, ttl or replica; in server.mode = standalone replica is the only value and the default."`
	TTL            Duration `toml:"ttl" doc:"Entry lifetime in ttl mode."`
	MaxEntries     int      `toml:"max_entries" doc:"Maximum cached entries."`
	StaleWhileDown bool     `toml:"stale_while_down" doc:"Serve stale entries while every upstream is down."`
	StaleMax       Duration `toml:"stale_max" doc:"Maximum age of stale entries served."`
	SyncInterval   Duration `toml:"sync_interval" doc:"Full sync interval in replica mode."`
	SyncJitter     Percent  `toml:"sync_jitter" doc:"Random jitter applied to sync_interval."`
}

// Limits holds request limits ([profile.<name>.limits]).
type Limits struct {
	MaxResultSize    int      `toml:"max_result_size" doc:"Maximum entries returned per search."`
	MaxFilterDepth   int      `toml:"max_filter_depth" doc:"Maximum filter nesting depth."`
	MaxFilterLen     int      `toml:"max_filter_len" doc:"Maximum filter length in bytes."`
	MaxRequestBytes  ByteSize `toml:"max_request_bytes" doc:"Maximum size of one LDAP request."`
	MaxConnsPerIP    int      `toml:"max_conns_per_ip" doc:"Concurrent connections per source IP."`
	IdleTimeout      Duration `toml:"idle_timeout" doc:"Close idle client connections after this long."`
	UpstreamParallel int      `toml:"upstream_parallel" doc:"Parallel upstream searches per client request."`
}

// RatelimitPatch is a partial [ratelimit]; nil pointers inherit the global value.
type RatelimitPatch struct {
	Enabled              *bool         `toml:"enabled" doc:"See ratelimit.enabled."`
	NegativeCacheTTL     *Duration     `toml:"negative_cache_ttl" doc:"See ratelimit.negative_cache_ttl."`
	ConstantTimeBindFail *bool         `toml:"constant_time_bind_fail" doc:"See ratelimit.constant_time_bind_fail."`
	LockResponse         *string       `toml:"lock_response" doc:"See ratelimit.lock_response."`
	AllowCIDRs           *[]string     `toml:"allow_cidrs" doc:"See ratelimit.allow_cidrs."`
	AllowAccounts        *[]string     `toml:"allow_accounts" doc:"See ratelimit.allow_accounts."`
	IP                   IPPatch       `toml:"ip" doc:"See ratelimit.ip."`
	Account              AccountPatch  `toml:"account" doc:"See ratelimit.account."`
	Delay                DelayPatch    `toml:"delay" doc:"See ratelimit.delay."`
	Tarpit               TarpitPatch   `toml:"tarpit" doc:"See ratelimit.tarpit."`
	Lockdown             LockdownPatch `toml:"lockdown" doc:"See ratelimit.lockdown."`
}

// IPPatch is a partial [ratelimit.ip].
type IPPatch struct {
	MaxFailures  *int      `toml:"max_failures" doc:"See ratelimit.ip.max_failures."`
	Window       *Duration `toml:"window" doc:"See ratelimit.ip.window."`
	LockDuration *Duration `toml:"lock_duration" doc:"See ratelimit.ip.lock_duration."`
	BindRPS      *int      `toml:"bind_rps" doc:"See ratelimit.ip.bind_rps."`
	BindBurst    *int      `toml:"bind_burst" doc:"See ratelimit.ip.bind_burst."`
	SearchRPS    *int      `toml:"search_rps" doc:"See ratelimit.ip.search_rps."`
	SearchBurst  *int      `toml:"search_burst" doc:"See ratelimit.ip.search_burst."`
}

// AccountPatch is a partial [ratelimit.account].
type AccountPatch struct {
	MaxFailures  *int      `toml:"max_failures" doc:"See ratelimit.account.max_failures."`
	Window       *Duration `toml:"window" doc:"See ratelimit.account.window."`
	LockDuration *Duration `toml:"lock_duration" doc:"See ratelimit.account.lock_duration."`
}

// DelayPatch is a partial [ratelimit.delay].
type DelayPatch struct {
	Base *Duration `toml:"base" doc:"See ratelimit.delay.base."`
	Max  *Duration `toml:"max" doc:"See ratelimit.delay.max."`
}

// TarpitPatch is a partial [ratelimit.tarpit].
type TarpitPatch struct {
	Enabled  *bool     `toml:"enabled" doc:"See ratelimit.tarpit.enabled."`
	Delay    *Duration `toml:"delay" doc:"See ratelimit.tarpit.delay."`
	MaxConns *int      `toml:"max_conns" doc:"See ratelimit.tarpit.max_conns."`
}

// LockdownPatch is a partial [ratelimit.lockdown].
type LockdownPatch struct {
	Auto          *bool     `toml:"auto" doc:"See ratelimit.lockdown.auto."`
	AllowCIDRs    *[]string `toml:"allow_cidrs" doc:"See ratelimit.lockdown.allow_cidrs."`
	AllowAccounts *[]string `toml:"allow_accounts" doc:"See ratelimit.lockdown.allow_accounts."`
}

// Shadow holds shadow rules ([profile.<name>.shadow]).
type Shadow struct {
	Filter      string   `toml:"filter" doc:"Shadow filter evaluated alongside the main one (replaces filter for the shadow search)."`
	Bases       []string `toml:"bases" doc:"Shadow bases evaluated alongside the main ones (replace bases for the shadow search; sources and their filters stay)."`
	MaxParallel int      `toml:"max_parallel" doc:"Shadow searches running at once; a search arriving when all are busy is not shadowed."`
	Timeout     Duration `toml:"timeout" doc:"Upper bound of one shadow search; a shadow search that times out is not reported."`
}

// Enabled reports whether shadow rules are configured.
func (s Shadow) Enabled() bool { return s.Filter != "" || len(s.Bases) > 0 }

// Record holds request recording settings ([profile.<name>.record]).
type Record struct {
	Enabled   bool   `toml:"enabled" doc:"Record client searches from the start (never passwords, bind data or paging cookies) as JSON lines in the replay format; aldapctl record start/stop switches it at run time."`
	File      string `toml:"file" doc:"Output file (mode 0600); required to record."`
	MaxSizeMB int    `toml:"max_size_mb" doc:"Rotate the file when it would exceed this size."`
	MaxFiles  int    `toml:"max_files" doc:"Rotated files kept (file.1 … file.N); the oldest is removed."`
}

// Events holds the event stream settings ([events]).
type Events struct {
	Schema       string     `toml:"schema" doc:"Event schema identifier, informational (aldap.event.v1)."`
	BufferSize   int        `toml:"buffer_size" doc:"In-memory ring buffer size, in events. It takes at most 2 KiB for each of them: a longer event pushes out more than one."`
	HashAccounts bool       `toml:"hash_accounts" doc:"Replace the names of people in events with sha256(salt || name); other values that may name a person are masked."`
	SaltFile     string     `toml:"salt_file" doc:"File holding the hashing salt."`
	Include      []string   `toml:"include" doc:"Event types to keep; empty keeps all."`
	Exclude      []string   `toml:"exclude" doc:"Event types to drop."`
	Stdout       StdoutSink `toml:"stdout" doc:"Standard output sink."`
	File         FileSink   `toml:"file" doc:"File sink with rotation."`
	Syslog       SyslogSink `toml:"syslog" doc:"Syslog sink (RFC 5424)."`
	Webhooks     []Webhook  `toml:"webhook" doc:"Webhook sinks ([[events.webhook]])."`
}

// StdoutSink holds stdout sink settings ([events.stdout]).
type StdoutSink struct {
	Enabled       bool   `toml:"enabled" doc:"Enable the sink. Events name people and their addresses, and the output usually goes to the log of the container: with [store], which keeps the events, the default is false."`
	Format        string `toml:"format" doc:"Output format: json."`
	DataLocation  string `toml:"data_location" doc:"Where the reader of the output keeps the data of people it gets: \"own\" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. \"DE\"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is written."`
	TransferBasis string `toml:"transfer_basis" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
}

// FileSink holds file sink settings ([events.file]).
type FileSink struct {
	Enabled   bool   `toml:"enabled" doc:"Enable the sink."`
	Path      string `toml:"path" doc:"Output file."`
	MaxSizeMB int    `toml:"max_size_mb" doc:"Rotate after this size."`
	MaxFiles  int    `toml:"max_files" doc:"Rotated files to keep. Only the core rotates the file: a file another program moves or cuts breaks its chain (docs/events.md)."`
	Compress  bool   `toml:"compress" doc:"Compress rotated files."`
}

// SyslogSink holds syslog sink settings ([events.syslog]).
type SyslogSink struct {
	Enabled  bool   `toml:"enabled" doc:"Enable the sink."`
	Network  string `toml:"network" doc:"tls (RFC 5425), udp, tcp or unix. udp and tcp are not encrypted: another host than this one is refused without allow_plaintext."`
	Address  string `toml:"address" doc:"Syslog server: host:port, or the path of the socket for unix."`
	Facility string `toml:"facility" doc:"Syslog facility."`
	// TLSCAFile and AllowPlaintext are SPEC §42.9.
	TLSCAFile      string `toml:"tls_ca_file" doc:"network = tls: CA bundle used to verify the server, at most 4MiB; empty uses the system roots."`
	AllowPlaintext bool   `toml:"allow_plaintext" doc:"Send events to another host without encryption (warned, reported as insecure_config)."`
	DataLocation   string `toml:"data_location" doc:"Where the syslog server keeps the data of people it gets: \"own\" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. \"DE\"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is sent."`
	TransferBasis  string `toml:"transfer_basis" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
}

// Webhook holds one webhook sink ([[events.webhook]]).
type Webhook struct {
	Name           string        `toml:"name" doc:"Unique sink name."`
	URL            string        `toml:"url" doc:"Destination URL: https://, or http:// on this host."`
	Events         []string      `toml:"events" doc:"Event types delivered; empty delivers all."`
	BatchSize      int           `toml:"batch_size" doc:"Events per request."`
	BatchInterval  Duration      `toml:"batch_interval" doc:"Maximum wait before a partial batch is sent."`
	Timeout        Duration      `toml:"timeout" doc:"Request timeout."`
	Retry          Retry         `toml:"retry" doc:"Retry policy."`
	HMACSecret     secret.Inline `toml:"hmac_secret" doc:"HMAC key for X-ALDAP-Signature, inline (warned)."`
	HMACSecretFile string        `toml:"hmac_secret_file" doc:"File holding the HMAC key."`
	HMACSecretEnv  string        `toml:"hmac_secret_env" doc:"Environment variable holding the HMAC key."`
	Headers        Headers       `toml:"headers" doc:"Extra request headers; values render \"***\". Credentials belong in headers_file."`
	HeadersFile    string        `toml:"headers_file" doc:"File with a TOML table of extra request headers (credentials such as Authorization); merged with headers, a name in both is an error."`
	TLSCAFile      string        `toml:"tls_ca_file" doc:"CA bundle used to verify the destination, at most 4MiB."`
	AllowPlaintext bool          `toml:"allow_plaintext" doc:"Accept an http:// url of another host (warned, reported as insecure_config)."`
	QueueSize      int           `toml:"queue_size" doc:"Pending events kept when the destination is slow."`
	OnOverflow     string        `toml:"on_overflow" doc:"drop_oldest or block when the queue is full; while the process stops nothing waits."`
	DataLocation   string        `toml:"data_location" doc:"Where the destination keeps the data of people it gets: \"own\" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. \"DE\"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it no event is sent."`
	TransferBasis  string        `toml:"transfer_basis" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
}

// HMACSecretSource returns the webhook HMAC key source.
func (w *Webhook) HMACSecretSource() secret.Source {
	return secret.Source{Inline: w.HMACSecret, File: w.HMACSecretFile, Env: w.HMACSecretEnv}
}

// Retry holds a retry policy.
type Retry struct {
	Max        int      `toml:"max" doc:"Maximum attempts."`
	Backoff    Duration `toml:"backoff" doc:"Initial backoff."`
	MaxBackoff Duration `toml:"max_backoff" doc:"Backoff upper bound."`
}

// Notify holds notification settings ([notify]).
type Notify struct {
	Cooldown       Duration  `toml:"cooldown" doc:"Minimum interval between notifications with the same (channel, event type, key)."`
	DigestInterval Duration  `toml:"digest_interval" doc:"During an attack send a digest at this interval instead of single messages."`
	Channels       []Channel `toml:"channel" doc:"Channels ([[notify.channel]])."`
}

// Channel holds one notification channel ([[notify.channel]]).
type Channel struct {
	Name        string   `toml:"name" doc:"Unique channel name."`
	Type        string   `toml:"type" doc:"telegram, virola or ntfy (webhook templates), email or webhook."`
	Events      []string `toml:"events" doc:"Event types delivered; lock_account and lock_ip select lock events by target."`
	MinLevel    string   `toml:"min_level" doc:"Minimum event level delivered: low, medium or high."`
	TemplateDir string   `toml:"template_dir" doc:"Directory overriding the built-in message templates: at most 500 files *.tmpl of at most 64KiB each."`
	// AllowPlaintext is SPEC §42.9.
	AllowPlaintext bool `toml:"allow_plaintext" doc:"Accept an http:// address or tls = none of another host (warned, reported as insecure_config)."`

	// telegram
	BotToken     secret.Inline `toml:"bot_token" doc:"telegram: bot token, inline (warned)."`
	BotTokenFile string        `toml:"bot_token_file" doc:"telegram: file holding the bot token."`
	BotTokenEnv  string        `toml:"bot_token_env" doc:"telegram: environment variable holding the bot token."`
	ChatID       string        `toml:"chat_id" doc:"telegram: chat id."`
	ParseMode    string        `toml:"parse_mode" doc:"telegram: MarkdownV2, HTML or none."`
	APIBase      string        `toml:"api_base" doc:"telegram: API base URL."`

	// virola
	BaseURL               string        `toml:"base_url" doc:"virola: server base URL."`
	Token                 secret.Inline `toml:"token" doc:"virola, ntfy: access token sent as Authorization: Bearer, inline (warned); required for virola, optional for ntfy."`
	TokenFile             string        `toml:"token_file" doc:"virola, ntfy: file holding the access token."`
	TokenEnv              string        `toml:"token_env" doc:"virola, ntfy: environment variable holding the access token."`
	RoomID                int64         `toml:"room_id" doc:"virola: destination room id."`
	UserID                int64         `toml:"user_id" doc:"virola: destination user id."`
	PathTemplate          string        `toml:"path_template" doc:"virola: request path under base_url; {room_id} or {user_id} is substituted. Empty: /api/v1/rooms/{room_id}/messages or /api/v1/users/{user_id}/messages (Virola Web API)."`
	TLSCAFile             string        `toml:"tls_ca_file" doc:"virola: CA bundle used to verify the server, at most 4MiB."`
	TLSInsecureSkipVerify bool          `toml:"tls_insecure_skip_verify" doc:"virola: disable certificate verification (warned)."`

	// ntfy
	Server   string `toml:"server" doc:"ntfy: server URL; messages are published as JSON to its root."`
	Topic    string `toml:"topic" doc:"ntfy: topic name (letters, digits, - and _, up to 64)."`
	Priority int    `toml:"priority" doc:"ntfy: message priority 1 (min) to 5 (max); 0: the server default."`

	// email
	SMTPHost        string        `toml:"smtp_host" doc:"email: SMTP host."`
	SMTPPort        int           `toml:"smtp_port" doc:"email: SMTP port."`
	TLSMode         string        `toml:"tls" doc:"email: starttls, tls or none (this host only without allow_plaintext)."`
	Username        string        `toml:"username" doc:"email: SMTP user."`
	Password        secret.Inline `toml:"password" doc:"email: SMTP password, inline (warned)."`
	PasswordFile    string        `toml:"password_file" doc:"email: file holding the SMTP password."`
	PasswordEnv     string        `toml:"password_env" doc:"email: environment variable holding the SMTP password."`
	From            string        `toml:"from" doc:"email: sender address."`
	To              []string      `toml:"to" doc:"email: recipients."`
	SubjectTemplate string        `toml:"subject_template" doc:"email: subject template."`

	// webhook
	URL            string        `toml:"url" doc:"webhook: destination URL: https://, or http:// on this host."`
	Method         string        `toml:"method" doc:"webhook: HTTP method."`
	Headers        Headers       `toml:"headers" doc:"webhook: extra request headers; values render \"***\". Credentials belong in headers_file."`
	HeadersFile    string        `toml:"headers_file" doc:"webhook: file with a TOML table of extra request headers (credentials such as Authorization); merged with headers, a name in both is an error."`
	BodyTemplate   string        `toml:"body_template" doc:"webhook: Go text/template producing the request body."`
	HMACSecret     secret.Inline `toml:"hmac_secret" doc:"webhook: HMAC key, inline (warned)."`
	HMACSecretFile string        `toml:"hmac_secret_file" doc:"webhook: file holding the HMAC key."`
	HMACSecretEnv  string        `toml:"hmac_secret_env" doc:"webhook: environment variable holding the HMAC key."`
	Timeout        Duration      `toml:"timeout" doc:"Request timeout (every channel; SMTP: per command)."`
	Retry          Retry         `toml:"retry" doc:"Retry policy (every channel); max counts the attempts after the first."`
}

// BotTokenSource returns the telegram bot token source.
func (c *Channel) BotTokenSource() secret.Source {
	return secret.Source{Inline: c.BotToken, File: c.BotTokenFile, Env: c.BotTokenEnv}
}

// TokenSource returns the virola or ntfy token source.
func (c *Channel) TokenSource() secret.Source {
	return secret.Source{Inline: c.Token, File: c.TokenFile, Env: c.TokenEnv}
}

// Virola message paths of the Virola Web API (virola.io/web-api/docs/messages).
const (
	VirolaRoomPath = "/api/v1/rooms/{room_id}/messages"
	VirolaUserPath = "/api/v1/users/{user_id}/messages"
)

// VirolaPath returns the virola request path with the destination id
// substituted: path_template, or the documented path for room_id/user_id.
func (c *Channel) VirolaPath() string {
	tpl := c.PathTemplate
	if tpl == "" {
		tpl = VirolaRoomPath
		if c.UserID != 0 {
			tpl = VirolaUserPath
		}
	}
	return strings.NewReplacer("{room_id}", strconv.FormatInt(c.RoomID, 10), "{user_id}", strconv.FormatInt(c.UserID, 10)).Replace(tpl)
}

// PasswordSource returns the SMTP password source.
func (c *Channel) PasswordSource() secret.Source {
	return secret.Source{Inline: c.Password, File: c.PasswordFile, Env: c.PasswordEnv}
}

// HMACSecretSource returns the webhook HMAC key source.
func (c *Channel) HMACSecretSource() secret.Source {
	return secret.Source{Inline: c.HMACSecret, File: c.HMACSecretFile, Env: c.HMACSecretEnv}
}

// API holds management API settings ([api]).
type API struct {
	Enabled      bool       `toml:"enabled" doc:"Enable the HTTP API (the IPC socket for aldapctl always works)."`
	Listen       string     `toml:"listen" doc:"Listen address."`
	TLS          APITLS     `toml:"tls" doc:"TLS; mandatory when listen is not loopback."`
	ClientAuth   string     `toml:"client_auth" doc:"mTLS: none or require."`
	ClientCA     string     `toml:"client_ca" doc:"CA bundle used to verify client certificates, at most 4MiB."`
	RateLimitRPS int        `toml:"rate_limit_rps" doc:"Requests per second per client."`
	MaxStreams   int        `toml:"max_streams" doc:"Maximum open SSE event streams (/v1/events/stream) at once."`
	Metrics      Metrics    `toml:"metrics" doc:"Prometheus metrics."`
	CORS         bool       `toml:"cors" doc:"CORS is disabled and cannot be enabled."`
	Tokens       []APIToken `toml:"token" doc:"Bearer tokens ([[api.token]])."`
}

// APITLS holds API TLS settings ([api.tls]).
type APITLS struct {
	Builtin bool   `toml:"builtin" doc:"Issue the API certificate from the built-in CA."`
	Cert    string `toml:"cert" doc:"Certificate path."`
	Key     string `toml:"key" doc:"Private key path."`
}

// Metrics holds metrics settings ([api.metrics]).
type Metrics struct {
	Enabled bool   `toml:"enabled" doc:"Expose /metrics."`
	Listen  string `toml:"listen" doc:"Separate listen address; default the API address."`
	Public  bool   `toml:"public" doc:"Serve /metrics without a token."`
}

// APIToken holds one bearer token ([[api.token]]).
type APIToken struct {
	Name          string        `toml:"name" doc:"Unique token name."`
	Token         secret.Inline `toml:"token" doc:"Token value (at least 32 bytes), inline (warned)."`
	TokenFile     string        `toml:"token_file" doc:"File holding the token."`
	TokenEnv      string        `toml:"token_env" doc:"Environment variable holding the token."`
	Scopes        []string      `toml:"scopes" doc:"Granted scopes: events:read, locks:read, locks:write, status:read, dir:read, dir:write (the own directory of server.mode = standalone), passwords:read (the age of passwords for an external notification system; needs allow_cidrs), inactivity:read (the lock for inactivity for an external notification system; needs allow_cidrs), approvals:read (the requests of people to confirm sign-ins; needs allow_cidrs), approvals:decide (passes the answer of the person on, for the applications that name the token in approve_by; needs allow_cidrs, not together with admin), admin."`
	AllowCIDRs    []string      `toml:"allow_cidrs" doc:"Source networks allowed to use the token."`
	IdentifyBy    string        `toml:"identify_by" doc:"With approvals:read or approvals:decide: how the system names a person. id (the default): the constant identifier of the account (objectGUID, the value of id_attribute, entryUUID). pairing: the same identifier, after the person connected the system with a code of the user page. login, mail: values that change and may be given to somebody else later; only when the system knows nothing better."`
	Fields        []string      `toml:"fields" doc:"With approvals:read or approvals:decide: what a request tells about the person besides identify_by: login, name, mail; empty: nothing more."`
	DataLocation  string        `toml:"data_location" doc:"Where the system that uses the token keeps the data of people it gets (not needed for a token with the scope status:read alone): \"own\" (the servers of the organization) or the code of its country (ISO 3166-1, two capital letters, e.g. \"DE\"). Required where the personal data section works (vault, standalone, and proxy with 2FA of people): without it the token opens no call."`
	TransferBasis string        `toml:"transfer_basis" doc:"Ground of the transfer, for example the number of a contract (at most 256 characters). Required for a country outside the European Economic Area that is not a party to Convention No. 108 of the Council of Europe."`
}

// TokenSource returns the token source.
func (t *APIToken) TokenSource() secret.Source {
	return secret.Source{Inline: t.Token, File: t.TokenFile, Env: t.TokenEnv}
}
