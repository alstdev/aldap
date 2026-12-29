package main

// This file: the personal data section (SPEC §27): the service in the
// store, where it works, the basis of the automatic sections of the
// notice and the calls of the web API and of the API.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/country"
	"aldap/internal/directory"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// The controller serves the section to both APIs.
var (
	_ webapi.Privacy = (*controller)(nil)
	_ api.Privacy    = (*controller)(nil)
)

// basisFunc builds the basis of the automatic sections of the notice.
type basisFunc func(ctx context.Context) (privacy.Basis, error)

// openPrivacy creates the section of a store.
func (v *vaultState) openPrivacy(cfg *config.Config) error {
	p, err := privacy.New(privacy.Options{Store: v.st, Events: v.ev, Logger: v.log, Now: vaultClock, Basis: v.privacyBasis, Log: v.plog},
		privacyConfig(cfg))
	if err != nil {
		return fmt.Errorf("privacy: %w", err)
	}
	v.priv = p
	v.privOn.Store(cfg.PrivacySection())
	return nil
}

// section returns the personal data section; nil while it is off: in
// server.mode = proxy it works only while a profile checks a 2FA code
// before the password of the directory (SPEC §35.5).
func (v *vaultState) section() *privacy.Service {
	if v == nil || v.priv == nil || !v.privOn.Load() {
		return nil
	}
	return v.priv
}

// sectionOn reports whether the personal data section works.
func (v *vaultState) sectionOn() bool { return v.section() != nil }

// configureSection follows the configuration in force.
func (v *vaultState) configureSection(cfg *config.Config, log *slog.Logger) {
	if err := v.priv.Reload(privacyConfig(cfg)); err != nil {
		log.Error("[privacy] settings not applied", "err", err) // validated with the configuration
	}
	on := cfg.PrivacySection()
	if v.privOn.Swap(on) && !on {
		log.Warn("the personal data section is off: no profile asks for a 2FA code; the 2FA of people and the records of the section stay in the store")
	}
}

// privacyConfig maps the configuration to the section: without the
// group privacy of [web.admin] console_edit the values kept in the store
// do not apply (SPEC §32.11).
func privacyConfig(cfg *config.Config) privacy.Config {
	return privacy.Config{Mode: cfg.Server.Mode, Terms: cfg.Privacy, Fixed: !cfg.ConsoleMayEditGroup(config.GroupPrivacy)}
}

// privacyBasis builds the basis with the function the controller set.
func (v *vaultState) privacyBasis(ctx context.Context) (privacy.Basis, error) {
	f := v.basis.Load()
	if f == nil {
		return privacy.Basis{}, api.ErrUnavailable
	}
	return (*f)(ctx)
}

// privacyTerms returns [privacy] with the values kept in the store; the
// configuration alone while the store is locked.
func (v *vaultState) privacyTerms(cfg *config.Config) config.Privacy {
	p := v.section()
	if p == nil || v.st.Locked() {
		return cfg.Privacy
	}
	t, err := p.Terms()
	if err != nil {
		v.logger().Warn("stored personal data settings unreadable: the configuration applies", "err", err)
		return cfg.Privacy
	}
	return t
}

// configureDir gives the own directory the settings of cfg with the
// mass_guard and the term of the log of values in force.
func (v *vaultState) configureDir(cfg *config.Config) {
	if v.dir == nil {
		return
	}
	s := dirSettings(cfg)
	v.dirBase.Store(&s)
	v.applyDirTerms()
	v.noteOwn()
}

// applyDirTerms gives the own directory the mass_guard and the term of the
// log of values kept in the store, once it can be read; the values of the
// configuration until then.
func (v *vaultState) applyDirTerms() {
	base := v.dirBase.Load()
	if v.dir == nil || base == nil {
		return
	}
	s := *base
	if p := v.section(); p != nil && !v.st.Locked() {
		t, err := p.Terms()
		if err != nil {
			v.logger().Warn("stored personal data settings unreadable: the configuration applies", "err", err)
		} else {
			s.MassGuard, s.ValueDays = t.MassGuard, t.ChangeValuesDays
		}
	}
	v.dir.Configure(s)
}

// privacyStore returns the store with its section, or the error a call
// without the section or with a locked store gets.
func (c *controller) privacyStore() (*vaultState, *privacy.Service, error) {
	v, err := c.vault()
	if err != nil {
		return nil, nil, err
	}
	p := v.section()
	if p == nil {
		return nil, nil, api.ErrNotVault
	}
	if v.Locked() {
		return nil, nil, api.ErrStoreLocked
	}
	return v, p, nil
}

// privacyService is privacyStore for the calls that need the section
// alone.
func (c *controller) privacyService() (*privacy.Service, error) {
	_, p, err := c.privacyStore()
	return p, err
}

// privacyAPIError maps the store errors of the section; the sentinels of
// internal/privacy pass unchanged.
func privacyAPIError(err error) error {
	if errors.Is(err, store.ErrLocked) {
		return api.ErrStoreLocked
	}
	return err
}

// NoticeVersion implements webapi.Privacy.
func (c *controller) NoticeVersion() (*privacy.Version, error) {
	p, err := c.privacyService()
	if err != nil {
		return nil, err
	}
	v, err := p.Current()
	return v, privacyAPIError(err)
}

// NoticePending implements webapi.Privacy.
func (c *controller) NoticePending(key string) (int, error) {
	p, err := c.privacyService()
	if err != nil {
		return 0, err
	}
	n, err := p.Pending(key)
	return n, privacyAPIError(err)
}

// Acknowledge implements webapi.Privacy.
func (c *controller) Acknowledge(key, account string, n int) error {
	p, err := c.privacyService()
	if err != nil {
		return err
	}
	return privacyAPIError(p.Acknowledge(privacy.Account{Key: key, Name: account}, n))
}

// NoticeAdmin implements webapi.Privacy and api.Privacy.
func (c *controller) NoticeAdmin(ctx context.Context) (api.PrivacyNotice, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.PrivacyNotice{}, err
	}
	st, err := p.Notice(ctx)
	if err != nil {
		return api.PrivacyNotice{}, privacyAPIError(err)
	}
	out := api.PrivacyNotice{NoticeState: st}
	if out.Versions, err = p.Versions(); err != nil {
		return api.PrivacyNotice{}, privacyAPIError(err)
	}
	out.URL = c.daemon().cfg.Web.Portal.BaseURL
	return out, nil
}

// failureLocks reports whether wrong passwords and codes close a sign-in for
// a time: in an application, or on the pages, which always count them (SPEC
// §20.2).
func failureLocks(cfg *config.Config) bool {
	if cfg.Ratelimit.Enabled || len(cfg.Web.Clients) > 0 {
		return true
	}
	for _, p := range cfg.Profiles {
		if cfg.Ratelimit.With(p.Ratelimit).Enabled {
			return true
		}
	}
	return false
}

// lockdownAuto reports whether an attack closes the sign-in to an
// application by itself (SPEC §9): the lockdown is one for all of them, and
// only an application with the limits on heeds it.
func lockdownAuto(cfg *config.Config) bool {
	if !cfg.Ratelimit.Lockdown.Auto {
		return false
	}
	for _, p := range cfg.Profiles {
		if cfg.Ratelimit.With(p.Ratelimit).Enabled {
			return true
		}
	}
	return false
}

// noticeReaders are the people with access who can read the notice on the
// user page, whether or not they read it: an account of the copies, or of the
// own directory, that signs in there now (SPEC §47.7). outside counts the
// people with access who cannot sign in to it.
func (d *daemon) noticeReaders(v *vaultState) (readers []privacy.Reader, outside int) {
	for _, ca := range d.copyAccounts() {
		switch {
		case ca.lost != nil || !d.portalAllowed(v, &ca.acct):
		case ca.local || ca.codes || ca.admin && v.pw != nil:
			r := privacy.Reader{Key: ca.acct.Key(), Account: ca.acct.Name()}
			if v.dir != nil {
				r.Name = v.dir.ShownName(ca.acct.ID)
			}
			readers = append(readers, r)
		default:
			outside++
		}
	}
	return readers, outside
}

// NoticeUnread implements webapi.Privacy.
func (c *controller) NoticeUnread(_ context.Context, offset, limit int) (webapi.NoticeUnread, error) {
	v, p, err := c.privacyStore()
	if err != nil {
		return webapi.NoticeUnread{}, err
	}
	out := webapi.NoticeUnread{Items: []privacy.Reader{}, URL: c.daemon().cfg.Web.Portal.BaseURL}
	cur, err := p.Current()
	switch {
	case errors.Is(err, privacy.ErrNoNotice):
	case err != nil:
		return webapi.NoticeUnread{}, privacyAPIError(err)
	default:
		out.Version = cur.N
	}
	var readers []privacy.Reader
	readers, out.Outside = c.daemon().noticeReaders(v)
	list, err := p.Unread(readers)
	if err != nil {
		return webapi.NoticeUnread{}, privacyAPIError(err)
	}
	out.Total = len(list)
	lo := min(max(offset, 0), len(list))
	out.Items = append(out.Items, list[lo:min(lo+max(limit, 0), len(list))]...)
	return out, nil
}

// NoticeUnreadCSV implements webapi.Privacy and api.Privacy.
func (c *controller) NoticeUnreadCSV(ctx context.Context) ([]byte, int, error) {
	v, p, err := c.privacyStore()
	if err != nil {
		return nil, 0, err
	}
	readers, _ := c.daemon().noticeReaders(v)
	out, n, err := p.UnreadCSV(ctx, readers)
	return out, n, privacyAPIError(err)
}

// NoticeFile implements webapi.Privacy and api.Privacy.
func (c *controller) NoticeFile(lang string) ([]byte, int, error) {
	p, err := c.privacyService()
	if err != nil {
		return nil, 0, err
	}
	out, n, err := p.NoticeFile(lang)
	return out, n, privacyAPIError(err)
}

// SetNoticeDraft implements webapi.Privacy.
// Without the group privacy of console_edit the texts are only shown
// (SPEC §32.11).
func (c *controller) SetNoticeDraft(t privacy.Texts) error {
	p, err := c.privacyService()
	if err != nil {
		return err
	}
	if cfg := c.daemon().cfg; !cfg.ConsoleMayEditGroup(config.GroupPrivacy) {
		return notAllowed(cfg, `[web.admin] console_edit with "privacy"`)
	}
	_, err = p.SetDraft(t)
	return privacyAPIError(err)
}

// PublishNotice implements webapi.Privacy.
func (c *controller) PublishNotice(ctx context.Context, by string, n int) (privacy.VersionInfo, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.VersionInfo{}, err
	}
	v, err := p.Publish(ctx, by, n)
	return v, privacyAPIError(err)
}

// Acknowledgements implements webapi.Privacy. A person is found by the
// name the records keep and, while the account is in a copy of the
// directory, under its other names too.
func (c *controller) Acknowledgements(ctx context.Context, version int, account string) ([]byte, int, error) {
	p, err := c.privacyService()
	if err != nil {
		return nil, 0, err
	}
	f := privacy.AckFilter{Version: version, Account: account}
	if account != "" {
		_, f.Key = c.PortalName(account)
	}
	out, n, err := p.AcksCSV(ctx, f)
	return out, n, privacyAPIError(err)
}

// PrivacySettings implements api.Privacy.
func (c *controller) PrivacySettings() (api.PrivacySettings, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.PrivacySettings{}, err
	}
	stored, err := p.TermsOverride()
	if err != nil {
		return api.PrivacySettings{}, privacyAPIError(err)
	}
	return api.NewPrivacySettings(c.daemon().cfg.Privacy, stored, c.daemon().cfg.ConsoleMayEditGroup(config.GroupPrivacy)), nil
}

// SetPrivacySettings implements api.Privacy: the request is the full set
// of stored values of [privacy].
func (c *controller) SetPrivacySettings(o privacy.TermsOverride, by, ip string) (api.PrivacySettings, []string, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	v, p, err := c.privacyStore()
	if err != nil {
		return api.PrivacySettings{}, nil, err
	}
	keys, err := checkPrivacySettings(c.daemon().cfg, v, o)
	if err != nil {
		return api.PrivacySettings{}, nil, err
	}
	if err := notAllowedGroups(c.daemon().cfg, keys); err != nil {
		return api.PrivacySettings{}, nil, err
	}
	if len(keys) > 0 {
		before, err := v.readStored()
		if err != nil {
			return api.PrivacySettings{}, nil, err
		}
		if err := p.SetTermsOverride(o); err != nil {
			return api.PrivacySettings{}, nil, privacyAPIError(err)
		}
		v.applyDirTerms()
		v.noteLogDays()
		v.logStored(c.daemon().cfg, before, keys, by, ip)
	}
	out, err := c.PrivacySettings()
	return out, keys, err
}

// ownUserFields are the built-in fields of a user of the own directory,
// in the order the notice names them.
var ownUserFields = []string{"givenName", "sn", "cn", "displayName", "uid", "mail", "telephoneNumber", "mobile",
	"title", "departmentNumber", "o", "employeeNumber", "preferredLanguage", "dateOfBirth", "description", "parent", "memberOf"}

// privacyBasis builds the basis of the automatic sections (SPEC §27.2)
// from the running configuration, the own directory and the copies.
func (c *controller) privacyBasis(_ context.Context) (privacy.Basis, error) {
	v, _, err := c.privacyStore()
	if err != nil {
		return privacy.Basis{}, err
	}
	d := c.daemon()
	page, err := v.twofa.Page()
	if err != nil {
		return privacy.Basis{}, vaultAPIError(err)
	}
	b := privacy.Basis{OrgName: page.OrgName, People: 0, BackupDays: backupDays(d.cfg.Store.Backup), BrowserDays: d.cfg.Trusted.IdleDays()}
	var given []string
	b.Recipients, given = recipientsOf(d.cfg)
	if v.dir != nil {
		if b.Fields, err = ownFields(v.dir, d.cfg.Directory.Posix.Enabled); err != nil {
			return privacy.Basis{}, err
		}
		b.Linux = d.cfg.Directory.Posix.Enabled
	} else {
		// The data are those the profiles give out.
		b.Fields = uniqueFields(given)
	}
	labelRecipients(b.Recipients, b.Fields)
	b.AppPasswords = appPasswordsUsed(d.cfg)
	b.Notifiers = notifiersOf(d.cfg)
	b.InactivityNotifiers = inactivityNotifiersOf(d.cfg)
	b.InactivityLock, b.FailureLocks, b.Lockdown = v.inactive.On(), failureLocks(d.cfg), lockdownAuto(d.cfg)
	if b.Approvals = d.asksApproval(); b.Approvals {
		b.Systems = systemsOf(d.cfg)
	}
	b.Receivers, b.Places = receiversOf(d.cfg), placesOf(d.cfg)
	readers, _ := d.noticeReaders(v)
	b.People = len(readers)
	return b, nil
}

// openTokens are the tokens of the API that get what their scopes open:
// not those without a place (SPEC §47.5).
func openTokens(cfg *config.Config) []config.APIToken {
	return slices.DeleteFunc(slices.Clone(cfg.API.Tokens), func(t config.APIToken) bool {
		return cfg.Closed(config.RecipientToken, t.Name) != ""
	})
}

// namedScopes are the scopes a line of its own in the notice tells about:
// the notification systems and the systems that show sign-in requests.
var namedScopes = []string{"status:read", config.ScopePasswordsRead, config.ScopeInactivityRead, config.ScopeApprovalsRead, config.ScopeApprovalsDecide}

// receiversOf lists the receivers of events and the tokens that open more
// data of people than the other lines of the notice tell about.
func receiversOf(cfg *config.Config) []privacy.Receiver {
	var out []privacy.Receiver
	for _, r := range cfg.Recipients() {
		if kind := receiverKind(&r); kind != "" && r.Problem == "" {
			out = append(out, privacy.Receiver{Kind: kind, Name: receiverName(&r)})
		}
	}
	return slices.DeleteFunc(out, func(r privacy.Receiver) bool {
		return r.Kind == privacy.ReceiverToken && !slices.ContainsFunc(cfg.API.Tokens, func(t config.APIToken) bool {
			return t.Name == r.Name && slices.ContainsFunc(t.Scopes, func(s string) bool { return !slices.Contains(namedScopes, s) })
		})
	})
}

// receiverKind is the kind the notice gives a recipient that is neither an
// application nor the hosting provider, else "".
func receiverKind(r *config.Recipient) string {
	switch r.Table() {
	case "events.stdout":
		return privacy.ReceiverStdout
	case "events.syslog":
		return privacy.ReceiverSyslog
	case "events.webhook":
		return privacy.ReceiverWebhook
	case "api.token":
		return privacy.ReceiverToken
	}
	return ""
}

// receiverName is the name the administrator gave: the output of the server
// and the log server have none.
func receiverName(r *config.Recipient) string {
	if t := r.Table(); t == "events.stdout" || t == "events.syslog" {
		return ""
	}
	return r.Name
}

// placesOf lists the recipients that get data and keep it outside the
// servers of the organization, each with its country; which of them are
// abroad the notice tells itself.
func placesOf(cfg *config.Config) []privacy.Place {
	var out []privacy.Place
	for _, r := range cfg.Recipients() {
		if r.Country() == "" || r.Problem != "" {
			continue
		}
		kind := receiverKind(&r)
		switch r.Kind {
		case config.RecipientApp:
			kind = privacy.PlaceApp
		case config.RecipientHosting:
			kind = privacy.PlaceHosting
		}
		p := privacy.Place{Kind: kind, Name: receiverName(&r), Country: r.Location, Ground: !country.Adequate(r.Location)}
		if p.Ground {
			p.Basis = r.Basis
		}
		out = append(out, p)
	}
	return out
}

// notifiersOf lists the API tokens of an external notification system:
// those granted passwords:read (SPEC §31.9).
func notifiersOf(cfg *config.Config) []string {
	var out []string
	for _, t := range openTokens(cfg) {
		if slices.Contains(t.Scopes, config.ScopePasswordsRead) {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}

// inactivityNotifiersOf lists the API tokens of an external notification
// system of the lock for inactivity: those granted inactivity:read (SPEC
// §34.3).
func inactivityNotifiersOf(cfg *config.Config) []string {
	var out []string
	for _, t := range openTokens(cfg) {
		if slices.Contains(t.Scopes, config.ScopeInactivityRead) {
			out = append(out, t.Name)
		}
	}
	sort.Strings(out)
	return out
}

// appPasswordsUsed tells that a profile takes passwords of applications
// (SPEC §31.7): they are personal data of the notice and the register.
func appPasswordsUsed(cfg *config.Config) bool {
	for _, p := range cfg.Profiles {
		if takesAppPasswords(p) {
			return true
		}
	}
	return false
}

// recipientsOf lists the profiles that give data to applications, by name,
// with the attributes each gives; given holds those of all profiles in
// order, also of a closed one: it gets nothing, but its fields are read from
// the directory all the same (SPEC §47.5).
func recipientsOf(cfg *config.Config) (out []privacy.Recipient, given []string) {
	names := make([]string, 0, len(cfg.Profiles))
	for name, p := range cfg.Profiles {
		if p.Mode == "" || p.Mode == "proxy" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		r := privacy.Recipient{Name: name, Fields: []privacy.Field{}, Disabled: cfg.Profiles[name].IncludeDisabled}
		for _, a := range cfg.Profiles[name].Attrs.Allow {
			r.Fields = append(r.Fields, privacy.Field{Attr: a})
			given = append(given, a)
		}
		if cfg.Closed(config.RecipientApp, name) != "" {
			continue
		}
		out = append(out, r)
	}
	return out, given
}

// uniqueFields keeps the first of the attributes that differ only in case.
func uniqueFields(attrs []string) []privacy.Field {
	var out []privacy.Field
	seen := map[string]bool{}
	for _, a := range attrs {
		if k := strings.ToLower(a); !seen[k] {
			seen[k] = true
			out = append(out, privacy.Field{Attr: a})
		}
	}
	return out
}

// labelRecipients gives the fields of the recipients the labels of the
// custom fields with the same name.
func labelRecipients(rs []privacy.Recipient, fields []privacy.Field) {
	custom := map[string]privacy.Lang{}
	for _, f := range fields {
		if f.Labels != (privacy.Lang{}) {
			custom[strings.ToLower(f.Attr)] = f.Labels
		}
	}
	for i := range rs {
		for j, f := range rs[i].Fields {
			rs[i].Fields[j].Labels = custom[strings.ToLower(f.Attr)]
		}
	}
}

// ownFields are the fields of people the own directory keeps: the
// built-in ones and the custom fields marked as personal data.
func ownFields(dir *directory.Directory, posix bool) ([]privacy.Field, error) {
	out := make([]privacy.Field, 0, len(ownUserFields)+1)
	for _, a := range ownUserFields {
		out = append(out, privacy.Field{Attr: a})
	}
	if posix {
		out = append(out, privacy.Field{Attr: "sshPublicKey"})
	}
	fields, err := dir.Fields("user")
	if err != nil {
		return nil, fmt.Errorf("custom fields: %w", err)
	}
	for _, f := range fields {
		if f.Personal && f.Deleted == nil {
			out = append(out, privacy.Field{Attr: f.Name, Labels: privacy.Lang{EN: f.Labels.EN, UK: f.Labels.UK}})
		}
	}
	return out, nil
}
