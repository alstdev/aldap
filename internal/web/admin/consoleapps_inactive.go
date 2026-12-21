package admin

// This file: the lock for inactivity of an application of the
// configuration file on the form of its changes (profile.<name>.console =
// "edit", SPEC §34.5): after how many days without a sign-in the access
// is taken away, how long before that the person is warned, and who gives
// it back. An empty field takes the general value of the settings, 0
// turns the rule or the warning off for this application.

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web/core"
)

// Fields of the lock for inactivity of an application.
const (
	fInactiveAfter   = "inactive_after"
	fInactiveWarning = "inactive_warning"
	fInactiveRestore = "inactive_restore"
)

// Bounds of the fields in days, as the core checks them (87600h, 2160h).
const (
	inactiveMaxDays        = 3650
	inactiveWarningMaxDays = 90
)

// inactiveOff is the value of a key that turns the rule or the warning
// off.
const inactiveOff = "off"

// appRestores are the choices of who gives the access back, with their
// texts.
var appRestores = []struct{ value, key string }{
	{core.RestoreSelf, "capp.restore.self"}, {core.RestoreAdmin, "capp.restore.admin"},
}

// appInactiveView is the part of the form about the lock for inactivity.
type appInactiveView struct {
	After, Warning, Restore valueView
	RestoreOptions          []optionView
}

// inactiveDays writes a value of the key in days for the field: empty
// for the general value, 0 for off.
func inactiveDays(s string) string {
	switch s = strings.TrimSpace(s); s {
	case "":
		return ""
	case inactiveOff:
		return "0"
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	return strconv.FormatInt(int64(d/(24*time.Hour)), 10)
}

// inactiveText writes a value of the key in words.
func (p *panelPage) inactiveText(s string) string {
	switch s = strings.TrimSpace(s); s {
	case "":
		return p.T("capp.inactive.general")
	case inactiveOff:
		return p.T("settings.inactive.off")
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	return p.Catalog().Span(d)
}

// inactiveValue is a field of days of the form: the value typed, else
// the one sent, else the one the console sets, else that of the file.
func (p *panelPage) inactiveValue(file string, stored, sent *string, typed string, ok bool) valueView {
	v := valueView{Value: inactiveDays(file), Set: stored != nil, Hint: p.T("capp.from_file")}
	if stored != nil {
		v.Value = inactiveDays(*stored)
		v.Hint = p.T("capp.set_here", "value", p.inactiveText(file))
	}
	if sent != nil {
		v.Value = inactiveDays(*sent)
	}
	if ok {
		v.Value = typed
	}
	return v
}

// inactiveOf builds the part of the form about the lock for inactivity;
// typed holds the fields as they were typed in a refused form.
func (p *panelPage) inactiveOf(file, stored, sent core.AppValues, typed map[string]string) *appInactiveView {
	v := &appInactiveView{}
	after, afterTyped := typed[fInactiveAfter]
	warning, warningTyped := typed[fInactiveWarning]
	v.After = p.inactiveValue(strOr(file.InactiveAfter), stored.InactiveAfter, sent.InactiveAfter, after, afterTyped)
	v.Warning = p.inactiveValue(strOr(file.InactiveWarning), stored.InactiveWarning, sent.InactiveWarning, warning, warningTyped)
	v.Restore, v.RestoreOptions = p.choiceOf(orText(strOr(file.InactiveRestore), core.RestoreSelf), stored.InactiveRestore, sent.InactiveRestore, appRestores)
	return v
}

// inactiveKey turns a field of days into the value of the key: empty
// for the general value, off for 0. A number of days that writes the
// value in force keeps it, so that a value of the file that is not a
// whole number of days does not change by saving. false for a value
// that is not a whole number of days within the bounds.
func inactiveKey(typed, current string, maxDays int) (string, bool) {
	if typed == "" {
		return "", true
	}
	n, err := strconv.Atoi(typed)
	switch {
	case err != nil || n < 0 || n > maxDays:
		return "", false
	case n == 0:
		return inactiveOff, true
	case typed == inactiveDays(current):
		return current, true
	}
	return strconv.Itoa(n*24) + "h", true
}

// inactiveFrom reads the lock for inactivity of the form into req; cur
// are the values in force (the console over the file). The fields as
// they were typed are returned; errs names a field that is not a whole
// number of days within its bounds. false for a choice the form never
// offers.
func (p *panelPage) inactiveFrom(r *http.Request, req *core.AppValues, cur core.AppValues, errs map[string]string) (map[string]string, bool) {
	restore := r.PostForm.Get(fInactiveRestore)
	if restore != core.RestoreSelf && restore != core.RestoreAdmin {
		return nil, false
	}
	req.InactiveRestore = &restore
	typed := map[string]string{}
	for _, f := range []struct {
		name    string
		current string
		max     int
		to      **string
		msg     string
	}{
		{fInactiveAfter, strOr(cur.InactiveAfter), inactiveMaxDays, &req.InactiveAfter, "capp.error.inactive_after"},
		{fInactiveWarning, strOr(cur.InactiveWarning), inactiveWarningMaxDays, &req.InactiveWarning, "capp.error.inactive_warning"},
	} {
		s := strings.TrimSpace(r.PostForm.Get(f.name))
		typed[f.name] = s
		v, ok := inactiveKey(s, f.current, f.max)
		if !ok {
			errs[f.name] = p.T(f.msg, "max", p.Num(f.max))
			continue
		}
		*f.to = &v
	}
	return typed, true
}

// resetInactive returns one value of the lock for inactivity to that of
// the file.
func resetInactive(field string, req *core.AppValues, file core.AppValues) {
	switch field {
	case fInactiveAfter:
		req.InactiveAfter = file.InactiveAfter
	case fInactiveWarning:
		req.InactiveWarning = file.InactiveWarning
	case fInactiveRestore:
		req.InactiveRestore = file.InactiveRestore
	}
}

// overValues are the values in force: those the console sets over those
// of the file.
func overValues(file, stored core.AppValues) core.AppValues {
	out := file
	if stored.InactiveAfter != nil {
		out.InactiveAfter = stored.InactiveAfter
	}
	if stored.InactiveWarning != nil {
		out.InactiveWarning = stored.InactiveWarning
	}
	if stored.InactiveRestore != nil {
		out.InactiveRestore = stored.InactiveRestore
	}
	return out
}
