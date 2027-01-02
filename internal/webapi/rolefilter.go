package webapi

// This file: what the answers of the console carry for each role (SPEC
// §42.1, §33.3). One filter stands between the calls and the console: for
// a role below admin it keeps the fields the list of the call names and
// drops every other one, so a new field is not shown until somebody lists
// it; for the role admin without the permission of the server it takes
// away the trap accounts and the texts of the checks of the configuration.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/browsers"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/vault"
)

// fields are the fields of an answer a role sees: the name of a field
// with the fields below it, nil for a plain value or a list of them; the
// name "*" stands for any. The items of a list have the fields of the
// list.
type fields map[string]fields

// fieldsOf reads a list of dotted paths, several in one string.
func fieldsOf(lists ...string) fields {
	out := fields{}
	for _, path := range strings.Fields(strings.Join(lists, " ")) {
		at := out
		segs := strings.Split(path, ".")
		for i, seg := range segs {
			next, ok := at[seg]
			if !ok {
				at[seg] = nil
			}
			if i == len(segs)-1 {
				break
			}
			if next == nil {
				next = fields{}
				at[seg] = next
			}
			at = next
		}
	}
	return out
}

// under puts the prefix before every path of the lists.
func under(prefix string, lists ...string) string {
	paths := strings.Fields(strings.Join(lists, " "))
	for i := range paths {
		paths[i] = prefix + "." + paths[i]
	}
	return strings.Join(paths, " ")
}

// keep returns what f shows of a decoded JSON value; ok is false when
// nothing of it is shown.
func (f fields) keep(v any) (out any, ok bool) {
	switch x := v.(type) {
	case map[string]any:
		if f == nil {
			return nil, false
		}
		m := make(map[string]any, len(x))
		for k, item := range x {
			sub, listed := f[k]
			if !listed {
				if sub, listed = f["*"]; !listed {
					continue
				}
			}
			if kept, ok := sub.keep(item); ok {
				m[k] = kept
			}
		}
		return m, true
	case []any:
		list := make([]any, 0, len(x))
		for _, item := range x {
			if kept, ok := f.keep(item); ok {
				list = append(list, kept)
			}
		}
		return list, true
	case nil:
		return nil, true
	}
	if f != nil {
		return nil, false
	}
	return v, true
}

// roleView is what the answer of one call shows to the roles below admin.
type roleView struct {
	// viewer are the fields of the role viewer, operator the ones the
	// role operator sees besides them.
	viewer, operator string
	// rows changes the answer before the fields are kept.
	rows func(v *reader, doc any) any
}

// reader is the session an answer is for.
type reader struct {
	s *Server
	// weak: the role sees the weak points of people.
	weak bool
	// roles remembers which account names have a role in the console, logins
	// which are the technical login of an application.
	roles, logins map[string]bool
}

// hasRole reports whether an account name denotes an account with a role
// in the console: only the role admin sees the state of its 2FA.
func (v *reader) hasRole(name string) bool {
	if name == "" || v.s.o.Directory == nil {
		return false
	}
	has, known := v.roles[name]
	if !known {
		_, key := v.s.o.Directory.AdminName(name)
		has = key != ""
		v.roles[name] = has
	}
	return has
}

// technical reports whether an account name is the technical login of an
// application: only the role admin sees these.
func (v *reader) technical(name string) bool {
	if v.s.o.Panel == nil || !strings.ContainsRune(name, '=') {
		return false
	}
	is, known := v.logins[name]
	if !known {
		is = v.s.o.Panel.TechnicalLogin(name)
		v.logins[name] = is
	}
	return is
}

// Fields that several calls answer with.
const (
	recordFields = `ts id seq event level profile client_ip account account_hash reason failures
		detail.app detail.count detail.last detail.others detail.scope detail.kind detail.by detail.decision detail.action`
	linkFields  = `purpose by created expires`
	blockFields = `account key dn reason by source created until admin_only`
	lockFields  = `target key until failures source reason profile scope admin_only`
	// rowFields are the fields of an account in the list and on the card.
	// Of the applications only the names are shown.
	rowFields = `account key dn upn profiles access left expires blocked own_password link.purpose link.by link.created link.expires
		locked locked_until inactive_account inactive_apps last_login last_failure password_set id restricted
		apps.profile apps.title fields.name fields.values`
	// rowWeakness are the weak points of a person: 2FA not connected.
	rowWeakness = `totp no_totp totp_link.purpose totp_link.by totp_link.created totp_link.expires`
	// inactiveFields are the entries of the lock for inactivity.
	inactiveFields = `account id kind profile state date restore`
	refFields      = `id kind dn deleted`
	changeFields   = `at by action fields`
	keyFields      = `type comment fingerprint added`
	dirUserFields  = `id dn uid givenName sn cn displayName mail telephoneNumber mobile title departmentNumber o employeeNumber description
		preferredLanguage dateOfBirth disabled expires uidNumber homeDirectory loginShell sshPublicKey fields.* parent deleted created modified version`
	dirGroupFields = `id dn cn description gidNumber fields.* parent deleted created modified version`
	dirFieldFields = `name kind labels.* type multi required unique max_length personal self_service deleted created modified version entries`
	bulkFields     = `id uid name dn parent`
	// errorFields are the fields of a refusal.
	errorFields = `error code field count`
	// sessionFields describe the session itself.
	sessionFields = `mode account kind role expires step_up_required version confirm_until directory_password step cause proof_in trusted.key trusted.until
		alerts.cause alerts.since`
)

// Views of the answers several calls give.
var (
	noAnswer  = roleView{}
	userFull  = strings.Join([]string{dirUserFields, under("groups", refFields), under("sshKeys", keyFields), under("history", changeFields)}, " ")
	groupFull = strings.Join([]string{dirGroupFields, under("groups", refFields), under("members", refFields), under("history", changeFields)}, " ")
	cardView  = strings.Join([]string{rowFields, `checked password.via password.required app_passwords.profile app_passwords.title app_passwords.kind
		app_passwords.set app_passwords.last app_passwords.unused app_passwords.required sign_ins_from`,
		under("block", blockFields), under("locks", lockFields), under("history", recordFields), under("sign_ins", recordFields),
		under("inactivity", inactiveFields)}, " ")
	cardWeakness = rowWeakness + ` totp_by_link password.must_change password.breached app_passwords.breached`
	linkView     = roleView{operator: `account code purpose expires url`}
	recordsView  = roleView{viewer: recordFields, rows: func(v *reader, doc any) any { return v.records(doc) }}
	dirUserView  = roleView{viewer: userFull}
)

// roleViews are the answers of the calls that a role below admin makes,
// by method and path. A call that is missing here answers such a role with
// a refusal (TestRoleViews_EveryCall).
var roleViews = map[string]roleView{
	"POST login":             {viewer: `session csrf ` + sessionFields, rows: oneOfEach},
	"GET session":            {viewer: sessionFields, rows: oneOfEach},
	"POST logout":            noAnswer,
	"POST step-up":           {viewer: sessionFields, rows: oneOfEach},
	"POST session/challenge": {viewer: `challenge key expires proof_in`},
	"POST session/proof":     {viewer: `session proof_in`},
	"GET account": {viewer: `password_applies password_set totp_origin min_length ` +
		under("sessions", `id current address browser system created seen`)},
	"POST account/password":     noAnswer,
	"POST account/sessions/end": noAnswer,

	"GET overview": {viewer: `mode version blocks locks lock_accounts lock_addresses users password_age.expiring password_age.expired
		password_marks.must_change inactivity.soon inactivity.locked`, operator: `with_password password_marks.breached`},
	"GET app-names": {viewer: `name title copy`},
	"GET users": {viewer: under("users", rowFields) + ` counts.all counts.blocked counts.disabled counts.locked counts.no_password counts.inactive total page per_page`,
		operator: under("users", rowWeakness) + ` counts.no_totp`, rows: func(v *reader, doc any) any { return v.list(doc, "users", v.account) }},
	"GET users/{account}": {viewer: cardView, operator: cardWeakness, rows: func(v *reader, doc any) any { return v.account(doc) }},

	"POST users/{account}/block":                     {operator: blockFields},
	"DELETE users/{account}/block":                   noAnswer,
	"POST users/{account}/link":                      linkView,
	"DELETE users/{account}/link":                    noAnswer,
	"POST users/{account}/totp-link":                 linkView,
	"DELETE users/{account}/totp-link":               noAnswer,
	"DELETE users/{account}/totp":                    noAnswer,
	"DELETE users/{account}/app-passwords":           {operator: `revoked`},
	"DELETE users/{account}/app-passwords/{profile}": {operator: `revoked`},
	"POST users/{account}/require-change":            noAnswer,
	"POST users/{account}/restore-access":            noAnswer,

	"GET locks":                   {viewer: lockFields, rows: func(v *reader, doc any) any { return each(doc, v.lock) }},
	"POST locks":                  {operator: lockFields},
	"DELETE locks/{target}/{key}": noAnswer,
	"GET blocks":                  {viewer: blockFields},
	"GET approvals":               {viewer: `id account profile client_ip requested expires`},
	"POST approvals/{id}/cancel":  {operator: `id account profile client_ip requested expires`},
	"GET events":                  recordsView,
	"GET sign-ins": {viewer: `source ` + under("records", recordFields),
		rows: func(v *reader, doc any) any { return v.field(doc, "records", v.records) }},
	"GET passwords/expiry": {viewer: `on expiring expired must_change passwords.account passwords.id passwords.kind passwords.profile passwords.state passwords.date`,
		operator: `breached passwords.breached`, rows: func(v *reader, doc any) any { return v.field(doc, "passwords", v.expiring) }},
	"GET inactivity":           {viewer: `on soon locked ` + under("entries", inactiveFields)},
	"POST apps/{profile}/sync": noAnswer,

	"GET dir/info":         {viewer: `base_dn grace_days posix.enabled`, operator: `mass_guard posix.primary_group posix.home posix.shell`},
	"GET dir/ous":          {viewer: `total items.id items.dn items.ou items.parent items.created items.modified items.version items.entries ` + under("items.history", changeFields)},
	"GET dir/entries":      {viewer: `total page per_page counts.* items.kind items.id items.name items.title items.disabled items.expires items.deleted items.modified`},
	"POST dir/users":       dirUserView,
	"PATCH dir/users/{id}": dirUserView,
	"GET dir/users/{id}": {viewer: strings.Join([]string{userFull, under("nested", refFields), `group_info.id group_info.cn group_info.description primary_gid`,
		under("account", cardView)}, " "), operator: under("account", cardWeakness), rows: func(v *reader, doc any) any { return v.field(doc, "account", v.account) }},
	"POST dir/users/{id}/groups": dirUserView,
	"POST dir/bulk/check":        {operator: `action confirm ` + under("users", bulkFields) + ` ` + under("unchanged", bulkFields)},
	"POST dir/bulk":              {operator: `action ` + under("changed", refFields) + ` ` + under("unchanged", refFields)},
	"GET dir/groups": {viewer: `total page per_page counts.* items.id items.cn items.description items.dn items.parent items.gidNumber items.users items.groups
		items.deleted items.modified items.nested_users`},
	"GET dir/groups/{id}": {viewer: strings.Join([]string{dirGroupFields, under("history", changeFields), `member_of.id member_of.cn member_of.description
		members.kind members.id members.name members.title users groups nested_users page per_page`}, " ")},
	"POST dir/groups/{id}/members": {operator: groupFull},
	"GET dir/fields":               {viewer: `total ` + under("items", dirFieldFields)},
	"GET dir/fields/{name}":        {viewer: dirFieldFields},
}

// compiledView is a roleView with its fields read.
type compiledView struct {
	viewer, operator fields
	rows             func(*reader, any) any
}

var compiledViews = func() map[string]compiledView {
	out := make(map[string]compiledView, len(roleViews))
	for call, v := range roleViews {
		out[call] = compiledView{viewer: fieldsOf(v.viewer), operator: fieldsOf(v.viewer, v.operator), rows: v.rows}
	}
	return out
}()

// refusalFields are the fields of a refusal for the roles below admin; a
// mass action answers with the list to confirm again.
var refusalFields = fieldsOf(errorFields, `check.action check.confirm`, under("check.users", bulkFields), under("check.unchanged", bulkFields))

// callOf names a call in roleViews.
func callOf(rt *route) string { return rt.Method + " " + strings.TrimPrefix(rt.Path, adminPrefix) }

// roleWriter holds the answer of a call until the filter has seen it.
type roleWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
	body   bytes.Buffer
}

func (w *roleWriter) WriteHeader(status int) {
	if !w.wrote {
		w.status, w.wrote = status, true
	}
}

func (w *roleWriter) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(b)
}

// callLogin is the call that opens a session: its answer is for the role
// of the session it opens.
const callLogin = "POST login"

// answer runs a call of the console and answers what the role and the
// level of its session see.
func (s *Server) answer(w http.ResponseWriter, r *http.Request, c *call, rt *route) {
	if c.sess == nil && callOf(rt) != callLogin || c.sess != nil && !s.filters(c, rt) {
		rt.h(s, w, r, c)
		return
	}
	rw := &roleWriter{ResponseWriter: w, status: http.StatusOK}
	rt.h(s, rw, r, c)
	body := rw.body.Bytes()
	if c.sess != nil && len(body) > 0 && s.filters(c, rt) {
		shown, err := s.shown(c, rt, rw.status, body)
		if err != nil {
			s.log.Error("the answer for the role was not made", "call", callOf(rt), "role", c.sess.role, "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "internal error")
			return
		}
		body = shown
	}
	w.WriteHeader(rw.status)
	_, _ = w.Write(body) //nolint:errcheck // the client may be gone
}

// filters reports whether the session sees less of the answer than the
// call gives.
func (s *Server) filters(c *call, rt *route) bool {
	return c.lowerRole() || withoutPermit[callOf(rt)] != nil && !c.sess.permitted(s.o.Now())
}

// shown is the body of an answer as the session of c sees it.
func (s *Server) shown(c *call, rt *route, status int, body []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	switch {
	case !c.lowerRole():
		if status < http.StatusBadRequest {
			doc = withoutPermit[callOf(rt)](doc)
		}
	case status >= http.StatusBadRequest:
		doc = refusal(doc, status)
	default:
		doc = s.roleAnswer(c, compiledViews[callOf(rt)], doc)
	}
	b, err := json.Marshal(doc)
	return append(b, '\n'), err
}

// roleAnswer is an answer as a role below admin sees it.
func (s *Server) roleAnswer(c *call, view compiledView, doc any) any {
	v := &reader{s: s, weak: c.seesWeakness(), roles: map[string]bool{}, logins: map[string]bool{}}
	if view.rows != nil {
		doc = view.rows(v, doc)
	}
	f := view.viewer
	if v.weak {
		f = view.operator
	}
	out, _ := f.keep(doc)
	return out
}

// refusal is a refusal as a role below admin sees it: a failure of the
// server names no cause, it is for the administrator.
func refusal(doc any, status int) any {
	if m, ok := doc.(map[string]any); ok && status >= http.StatusInternalServerError {
		m["error"] = strings.ToLower(http.StatusText(status))
	}
	out, _ := refusalFields.keep(doc)
	return out
}

// each changes every object of a list; an object that keep turns down is
// left out.
func each(doc any, keep func(map[string]any) bool) any {
	list, ok := doc.([]any)
	if !ok {
		return doc
	}
	out := make([]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok && keep(m) {
			out = append(out, m)
		}
	}
	return out
}

// field changes one field of an object.
func (v *reader) field(doc any, name string, change func(any) any) any {
	if m, ok := doc.(map[string]any); ok && m[name] != nil {
		m[name] = change(m[name])
	}
	return doc
}

// list changes every object of the list in one field of an object.
func (v *reader) list(doc any, name string, change func(any) any) any {
	return v.field(doc, name, func(items any) any {
		if l, ok := items.([]any); ok {
			for i := range l {
				l[i] = change(l[i])
			}
		}
		return items
	})
}

// oneOfEach keeps one alert of each cause, the oldest one, so a role below
// admin does not learn how many directories or applications there are.
func oneOfEach(v *reader, doc any) any {
	return v.field(doc, "alerts", func(list any) any {
		items, ok := list.([]any)
		if !ok {
			return nil
		}
		first := map[string]map[string]any{}
		out := make([]any, 0, len(items))
		for _, item := range items {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			cause := text(m, "cause")
			if have := first[cause]; have == nil {
				first[cause] = m
				out = append(out, m)
			} else if earlier(text(m, "since"), text(have, "since")) {
				have["since"] = m["since"]
			}
		}
		return out
	})
}

// earlier compares two times of an answer.
func earlier(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	return errA == nil && errB == nil && ta.Before(tb)
}

// credentialFields are the fields of an account with the state of its 2FA
// and its passwords.
var credentialFields = fieldsOf(`totp no_totp totp_link totp_by_link own_password password_set link password app_passwords`)

// account changes an account of the list or a card. The state of the 2FA
// and the passwords of an account with a role in the console is for the role
// admin only (SPEC §43.11); the mark restricted says that its actions are.
func (v *reader) account(doc any) any {
	m, ok := doc.(map[string]any)
	if !ok {
		return doc
	}
	if role := text(m, "panel_role"); role != "" {
		drop(m, credentialFields)
		m["restricted"] = true
	}
	for _, name := range []string{"history", "sign_ins"} {
		v.field(m, name, v.records)
	}
	v.field(m, "locks", func(l any) any { return each(l, v.lock) })
	return m
}

// drop removes the fields f names.
func drop(m map[string]any, f fields) {
	for name, sub := range f {
		if sub == nil {
			delete(m, name)
			continue
		}
		switch x := m[name].(type) {
		case map[string]any:
			drop(x, sub)
		case []any:
			for _, item := range x {
				if im, ok := item.(map[string]any); ok {
					drop(im, sub)
				}
			}
		}
	}
}

// lock leaves the reason and the source of a lock made by hand; a
// detector writes a code there that tells about an attack. The lock of a
// technical login is left out.
func (v *reader) lock(m map[string]any) bool {
	if v.technical(text(m, "key")) {
		return false
	}
	if src := text(m, "source"); src != ratelimit.SourcePanel && src != ratelimit.SourceAPI {
		delete(m, "source")
		delete(m, "reason")
	}
	return true
}

// expiring leaves out the passwords of the console: which accounts have
// one is for the role admin.
func (v *reader) expiring(doc any) any {
	return each(doc, func(m map[string]any) bool { return text(m, "kind") != vault.AgeConsole })
}

// records keeps the events about people with what their line needs. Of an
// account with a role in the console it leaves out what tells the state of
// its 2FA and its passwords.
func (v *reader) records(doc any) any {
	return each(doc, func(m map[string]any) bool {
		data, _ := m["data"].(map[string]any) //nolint:errcheck // absent in some records
		rec := personRecord{event: text(m, "event"), reason: text(m, "reason"), data: func(k string) string { return text(data, k) }}
		account := text(m, "account")
		role := v.hasRole(account)
		if !rec.shown(v.weak && !role) || role && credentialEvents[rec.event] || v.technical(account) {
			return false
		}
		switch class := reasonClasses[rec.reason]; {
		case rec.event == events.Lock || rec.event == events.Unlock:
			delete(m, "reason")
		case rec.reason == "" || class == reasonOrdinary:
		case class == reasonCode && v.weak && !role, class == reasonPassword && !role:
		default:
			m["reason"] = ReasonRefused
		}
		m["detail"] = data
		delete(m, "data")
		return true
	})
}

// text is a text of an object; "" for another value.
func text(m map[string]any, name string) string {
	s, _ := m[name].(string) //nolint:errcheck // "" for another value
	return s
}

// ReasonRefused stands in the answers to the roles below admin for a reason
// of a refused sign-in that is not for the role.
const ReasonRefused = "refused"

// reasonClass tells which roles below admin see a reason of a refused
// sign-in; the others get ReasonRefused.
type reasonClass int

const (
	// reasonUnknown: a reason the list does not name; nobody sees it.
	reasonUnknown reasonClass = iota
	// reasonOrdinary: every role sees it.
	reasonOrdinary
	// reasonCode is about the second factor: whether it is connected and
	// how it was refused. The role viewer gets ReasonRefused for all of
	// them, so that it does not tell who has no 2FA; of an account with a
	// role in the console the role operator gets it too.
	reasonCode
	// reasonPassword is about the state of a password. Of an account with a
	// role in the console only the role admin sees it.
	reasonPassword
)

// reasonClasses is the one list of the reasons; it names every reason of
// bind_fail, bind_blocked and web_login_fail (docs/events.schema.json).
var reasonClasses = map[string]reasonClass{
	"invalid_password": reasonOrdinary, "unknown_account": reasonOrdinary, "disabled": reasonOrdinary, "locked_in_ad": reasonOrdinary,
	"expired": reasonOrdinary, "anonymous": reasonOrdinary, "upstream_error": reasonOrdinary, "blocked_local": reasonOrdinary, "no_id": reasonOrdinary, "name_held": reasonOrdinary, "entry_gone": reasonOrdinary,
	"store_locked": reasonOrdinary, "busy": reasonOrdinary, "store_error": reasonOrdinary,
	"service_refused": reasonOrdinary, "not_member": reasonOrdinary, "account_inactive": reasonOrdinary, "app_inactive": reasonOrdinary,
	"recipient_closed": reasonOrdinary,
	"ip_locked":        reasonOrdinary, "account_locked": reasonOrdinary, "negative_cache": reasonOrdinary, "lockdown": reasonOrdinary, "rate_limited": reasonOrdinary,
	ReasonInvalid: reasonOrdinary, ReasonBlocked: reasonOrdinary, ReasonUnavailable: reasonOrdinary, ReasonNoAccess: reasonOrdinary,
	ReasonLinkInvalid: reasonOrdinary, ReasonConsoleRole: reasonOrdinary, "no_session_key": reasonOrdinary,

	ReasonNotEnrolled: reasonCode, ReasonTOTPRequired: reasonCode, ReasonTOTPInvalid: reasonCode, "totp_neighbor": reasonCode, "totp_replayed": reasonCode,
	ReasonStepUpInvalid: reasonCode, "approve_not_enrolled": reasonCode, "approve_timeout": reasonCode, "approve_denied": reasonCode, "approve_busy": reasonCode,
	"approve_paused": reasonCode, "approve_canceled": reasonCode, "approve_window_closed": reasonCode,

	"must_change": reasonPassword, "no_local_password": reasonPassword, "no_app_password": reasonPassword, "password_expired": reasonPassword,
	ReasonNoConsolePassword: reasonPassword,
}

// credentialEvents tell the state of the 2FA and the passwords of a person.
var credentialEvents = map[string]bool{
	events.PasswordSet: true, events.PasswordChanged: true, events.PasswordCaptured: true, events.PasswordRemoved: true,
	events.PasswordLinkCreated: true, events.PasswordLinkUsed: true, events.PasswordLinkRevoked: true, events.PasswordMustChange: true,
	events.AppPasswordSet: true, events.AppPasswordRevoked: true, events.SelfEnrolled: true,
	events.TOTPEnrolled: true, events.TOTPMerged: true, events.TOTPSelfEnrolled: true,
}

// personRecord is an event as the rule for the lower roles reads it.
type personRecord struct {
	event, reason string
	// data reads a text of the data; nil asks about the type alone.
	data func(name string) string
}

// shown reports whether a role below admin sees the event: one about
// people (events.SubjectOf) that is not about the console, whose accounts
// only the role admin sees, nor about the technical login of an
// application.
func (p *personRecord) shown(weak bool) bool {
	switch s, _ := events.SubjectOf(p.event); {
	case s == events.AboutPeople:
	case s == events.AboutWeakness && weak:
	default:
		return false
	}
	if p.data == nil {
		return true
	}
	return p.data("app") != AppAdmin && p.data("place") != browsers.PlaceConsole && p.data("purpose") != vault.PurposeConsole && p.data("kind") != vault.AgeConsole &&
		p.data("bind_kind") != string(listener.BindClient) && p.reason != ReasonConsoleRole && p.reason != ReasonNoConsolePassword
}

// personEvent is the rule for a record of the buffer or of the history, so
// a selection holds as many records as asked for.
func (s *Server) personEvent(weak bool) func(r *events.Record) bool {
	v := &reader{s: s, logins: map[string]bool{}}
	return func(r *events.Record) bool {
		p := personRecord{event: r.Event, reason: r.Reason, data: func(k string) string { return text(r.Data, k) }}
		return p.shown(weak) && !v.technical(r.Account)
	}
}

// lowerRole reports a session below the role admin.
func (c *call) lowerRole() bool { return roleRank[c.sess.role] < roleRank[admin] }

// seesWeakness reports whether the role sees the weak points of people.
func (c *call) seesWeakness() bool { return roleRank[c.sess.role] >= roleRank[operator] }

// withoutPermit takes away what only the permission of the server shows to
// the role admin (SPEC §33.3): the trap accounts and the texts of the
// checks of the configuration, which name files and values.
var withoutPermit = map[string]func(doc any) any{
	"POST login":           consoleTexts,
	"GET session":          consoleTexts,
	"POST step-up":         consoleTexts,
	"GET events":           plainRecords,
	"GET sign-ins":         func(doc any) any { return change(doc, "records", plainRecords) },
	"GET users/{account}":  plainCard,
	"GET dir/users/{id}":   func(doc any) any { return change(doc, "account", plainCard) },
	"GET locks":            plainLocks,
	"POST sign-ins/export": func(doc any) any { return change(doc, "records", plainRecords) },
	// The page names the server of the import; its address, base and
	// filters are the configuration.
	"GET dir/import":            plainImport,
	"PUT dir/import/capture":    plainImport,
	"DELETE dir/import/capture": plainImport,
	"GET indicators":            plainIndicators,
	"GET overview": func(doc any) any {
		change(doc, "warnings", func(l any) any {
			return each(l, func(m map[string]any) bool { delete(m, "message"); return true })
		})
		return change(doc, "events", plainRecords)
	},
}

// plainImport leaves out where the import reads from and with what filters.
func plainImport(doc any) any {
	return change(doc, "source", func(src any) any {
		m, ok := src.(map[string]any)
		if !ok {
			return src
		}
		for _, name := range []string{"url", "base_dn", "user_filter", "group_filter", "target_ou"} {
			m[name] = ""
		}
		m["hidden"] = true
		return m
	})
}

// change changes one field of an object.
func change(doc any, name string, f func(any) any) any {
	if m, ok := doc.(map[string]any); ok && m[name] != nil {
		m[name] = f(m[name])
	}
	return doc
}

// consoleTexts leaves the text of the checks out of the notice of the
// values that do not apply.
func consoleTexts(doc any) any {
	return change(doc, "console", func(ci any) any {
		return change(ci, "notice", func(n any) any {
			return change(n, "items", func(l any) any {
				return each(l, func(m map[string]any) bool { delete(m, "detail"); return true })
			})
		})
	})
}

func plainCard(doc any) any {
	change(doc, "locks", plainLocks)
	change(doc, "history", plainRecords)
	return change(doc, "sign_ins", plainRecords)
}

// plainLocks names a lock of a trap like any other lock of a detector.
func plainLocks(doc any) any {
	return each(doc, func(m map[string]any) bool { hideTrap(m); return true })
}

func hideTrap(m map[string]any) {
	for _, name := range []string{"source", "reason"} {
		if text(m, name) == ratelimit.SourceHoneytoken {
			m[name] = ratelimit.SourceIDs
		}
	}
}

// configTexts are the data of events with a text of the checks of the
// configuration.
var configTexts = map[string][]string{events.ConfigReload: {"errors"}, events.InsecureConfig: {"message"}}

// plainRecords leaves out the events of the traps, which name them, and
// the texts and values of the configuration.
func plainRecords(doc any) any {
	return each(doc, func(m map[string]any) bool {
		kind := text(m, "event")
		if kind == events.Honeytoken {
			return false
		}
		hideTrap(m)
		if data, ok := m["data"].(map[string]any); ok {
			hideTrap(data)
			// A search that touched a trap says so.
			delete(data, "honeytoken")
			for _, name := range configTexts[kind] {
				delete(data, name)
			}
		}
		return true
	})
}

// plainIndicators leaves out the traps: the account itself, and the sign
// of an address that touched one.
func plainIndicators(doc any) any {
	return each(doc, func(m map[string]any) bool {
		list, _ := m["reasons"].([]any) //nolint:errcheck // a list of texts
		i := slices.Index(list, any(events.Honeytoken))
		if i < 0 {
			return true
		}
		if text(m, "target") == ratelimit.TargetAccount {
			return false
		}
		if list[i] = "attack"; slices.Index(list, any("attack")) != i {
			list = slices.Delete(list, i, i+1)
		}
		m["reasons"] = list
		return true
	})
}
