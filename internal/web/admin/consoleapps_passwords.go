package admin

// This file: the passwords an application of the configuration file
// takes, on the form of its changes (profile.<name>.console = "edit",
// SPEC §31.2, §31.9, §32.11): the main password, the password of the
// application or either of them; how the password of the application is
// set; its age.

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web/core"
)

// Fields of the passwords of an application.
const (
	fPassword    = "password"
	fAppPassword = "app_password"
	fAppAge      = "app_password_max_age"
)

// appAgeMaxDays bounds the age of the passwords of an application, in
// days, as the core checks it (87600h); 0 is no limit.
const appAgeMaxDays = 3650

// appTakes are the passwords an application may take, with their texts.
var appTakes = []struct{ value, key string }{
	{core.AppTakesMain, "capp.takes.main"}, {core.AppTakesPerProfile, "capp.takes.per_profile"},
	{core.AppTakesMainOrProfile, "capp.takes.main_or_per_profile"},
}

// takesMain are the choices with the Insigno password: the form warns that
// a program may keep it (SPEC §43.12).
var takesMain = []string{core.AppTakesMain, core.AppTakesMainOrProfile}

// appSetBy are the ways the password of an application is set, with
// their texts.
var appSetBy = []struct{ value, key string }{
	{core.AppGenerated, "capp.set_by.generated"}, {core.AppOwn, "capp.set_by.own"},
}

// passwordsView is the part of the form about the passwords an
// application takes.
type passwordsView struct {
	Password, AppPassword valueView
	PasswordOptions       []optionView
	AppOptions            []optionView
	// MaxAge is the age of the password of the application in days.
	MaxAge valueView
	// WarnValues are the choices the form warns about, by a space; Warned:
	// the choice shown is one of them.
	WarnValues string
	Warned     bool
}

// choiceOf is a value of a choice of the form: the one sent, else the one
// the console sets, else that of the file; the hint names the choice of
// the file.
func (p *panelPage) choiceOf(file string, stored, sent *string, choices []struct{ value, key string }) (valueView, []optionView) {
	label := func(value string) string {
		for _, c := range choices {
			if c.value == value {
				return p.T(c.key)
			}
		}
		return value
	}
	v := p.valueOf(label(file), stored, sent, p.T("capp.none"))
	current := file
	if stored != nil {
		current = *stored
	}
	if sent != nil {
		current = *sent
	}
	opts := make([]optionView, 0, len(choices))
	for _, c := range choices {
		opts = append(opts, optionView{Value: c.value, Label: p.T(c.key), Checked: c.value == current})
	}
	return v, opts
}

// ageText writes an age of passwords in seconds.
func (p *panelPage) ageText(seconds int64) string {
	if seconds <= 0 {
		return p.T("settings.age.none")
	}
	return p.Catalog().Span(time.Duration(seconds) * time.Second)
}

// passwordsOf builds the part of the form about the passwords; age is
// the age as it was typed, "" for the value of sent or in force.
func (p *panelPage) passwordsOf(file, stored, sent core.AppValues, age string) *passwordsView {
	v := &passwordsView{WarnValues: strings.Join(takesMain, " ")}
	v.Password, v.PasswordOptions = p.choiceOf(orText(strOr(file.Password), core.AppTakesMain), stored.Password, sent.Password, appTakes)
	v.AppPassword, v.AppOptions = p.choiceOf(orText(strOr(file.AppPassword), core.AppGenerated), stored.AppPassword, sent.AppPassword, appSetBy)
	v.Warned = slices.ContainsFunc(v.PasswordOptions, func(o optionView) bool { return o.Checked && slices.Contains(takesMain, o.Value) })
	var fileAge int64
	if file.AppPasswordMaxAgeS != nil {
		fileAge = *file.AppPasswordMaxAgeS
	}
	v.MaxAge = valueView{Value: daysOf(fileAge), Set: stored.AppPasswordMaxAgeS != nil, Hint: p.T("capp.from_file")}
	if s := stored.AppPasswordMaxAgeS; s != nil {
		v.MaxAge.Value = daysOf(*s)
		v.MaxAge.Hint = p.T("capp.set_here", "value", p.ageText(fileAge))
	}
	if s := sent.AppPasswordMaxAgeS; s != nil {
		v.MaxAge.Value = daysOf(*s)
	}
	if age != "" {
		v.MaxAge.Value = age
	}
	return v
}

// passwordsFrom reads the passwords of the form into req and returns the
// age as it was typed; req.AppPasswordMaxAgeS stays nil when the age is
// not a whole number of days within the bounds. false for a choice the
// form never offers.
func passwordsFrom(r *http.Request, req *core.AppValues) (string, bool) {
	known := func(value string, choices []struct{ value, key string }) bool {
		for _, c := range choices {
			if c.value == value {
				return true
			}
		}
		return false
	}
	takes, setBy := r.PostForm.Get(fPassword), r.PostForm.Get(fAppPassword)
	if !known(takes, appTakes) || !known(setBy, appSetBy) {
		return "", false
	}
	req.Password, req.AppPassword = &takes, &setBy
	age := strings.TrimSpace(r.PostForm.Get(fAppAge))
	if n, err := strconv.Atoi(age); err == nil && n >= 0 && n <= appAgeMaxDays {
		s := int64(n) * daySeconds
		req.AppPasswordMaxAgeS = &s
	}
	return age, true
}

// resetPasswords returns one value of the passwords to that of the file.
func resetPasswords(field string, req *core.AppValues, file core.AppValues) {
	switch field {
	case fPassword:
		req.Password = file.Password
	case fAppPassword:
		req.AppPassword = file.AppPassword
	case fAppAge:
		req.AppPasswordMaxAgeS = file.AppPasswordMaxAgeS
	}
}
