package admin

// This file: the fields of the texts of the user page the administrator
// chooses, what people call the password of the directory (SPEC §40.4) and
// the hint under the user name (SPEC §40.5).

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"aldap/internal/web/core"
)

// Names of the fields.
const (
	fieldPasswordName   = "password_name"
	fieldUsernameHint   = "username_hint"
	fieldUsernameHintUK = "username_hint_uk"
	fieldUsernameHintEN = "username_hint_en"
	fieldPageInstall    = "install"
	// fieldHintName repeats every user name the administrator was shown in
	// the text; fieldHintNamesOK confirms that they stay.
	fieldHintName    = "hint_name"
	fieldHintNamesOK = "hint_names_ok"
	// fieldHintUnused marks the text of a language typed without the choice
	// of an own text; the language follows.
	fieldHintUnused = "hint_unused_"
)

// hintNames are the user names the core found in the own hint; nil for
// any other refusal.
func hintNames(err error) []string {
	var refusal *core.Error
	if errors.As(err, &refusal) && refusal.Code == "confirm" {
		return refusal.Names
	}
	return nil
}

// confirmedNames are the user names the administrator keeps in the own
// hint: those the page showed, once confirmed.
func confirmedNames(r *http.Request) []string {
	if r.PostForm.Get(fieldHintNamesOK) == "" {
		return nil
	}
	return r.PostForm[fieldHintName]
}

// passwordName is the choice of the name of the password of the directory.
func (f settingFields) passwordName(effective, chosen string) settingView {
	v := f.item("settings.password_name.", fieldPasswordName, "")
	v.Kind = fieldChoice
	for _, name := range core.PasswordNames {
		o := optionView{Value: name, Label: f.p.T("password_name." + name + ".start"), Checked: name == chosen}
		if name == effective {
			v.Value = o.Label
		}
		v.Options = append(v.Options, o)
	}
	if f.refused[fieldPasswordName] {
		v.Error = f.p.T("settings.choice_error")
	}
	return v
}

// usernameHint is the choice of the hint under the user name and its own
// text in both languages. A ready hint is offered in the words the page
// shows. names are the user names the core found in the text.
func (f settingFields) usernameHint(e core.UserPageSettings, form settingsForm, names []string) []settingView {
	v := f.item("settings.username_hint.", fieldUsernameHint, "")
	v.Kind = fieldChoice
	for _, hint := range core.UsernameHints {
		prefix := "portal.username.hint."
		if hint == core.HintNone || hint == core.HintCustom {
			prefix = "settings.username_hint."
		}
		o := optionView{Value: hint, Label: f.p.T(prefix + hint), Checked: hint == form.usernameHint}
		if hint == e.UsernameHint {
			v.Value = o.Label
		}
		v.Options = append(v.Options, o)
	}
	if f.refused[fieldUsernameHint] {
		v.Error = f.p.T("settings.choice_error")
	}
	uk := f.hintText("settings.username_hint_uk.", fieldUsernameHintUK, e.UsernameHintUK, form.usernameHintUK)
	en := f.hintText("settings.username_hint_en.", fieldUsernameHintEN, e.UsernameHintEN, form.usernameHintEN)
	if len(names) > 0 {
		at := &uk
		if !hasName(form.usernameHintUK, names) && hasName(form.usernameHintEN, names) {
			at = &en
		}
		at.Error = f.p.T("settings.hint_text.names", "names", strings.Join(names, ", "))
		at.Confirm, at.Names = f.p.T("settings.hint_text.confirm"), names
	}
	return []settingView{v, uk, en}
}

// hintText is the own hint in one language.
func (f settingFields) hintText(prefix, name, effective, input string) settingView {
	v := f.text(prefix, name, effective, input, fieldText, core.UsernameHintMaxLen)
	v.Warning = f.p.T("settings.hint_text.warning")
	switch {
	case f.refused[fieldHintUnused+name]:
		v.Error = f.p.T("settings.hint_text.unused")
	case v.Error != "" && input == "":
		v.Error = f.p.T("settings.hint_text.empty")
	}
	return v
}

// hasName reports whether the text has one of the names.
func hasName(text string, names []string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc(names, func(n string) bool { return strings.Contains(text, n) })
}

// pageTexts turns the fields into the values the storage keeps. A text
// typed without the choice of an own text is refused, not dropped in
// silence; the text of the hint in force goes with the choice of another
// one.
func (f settingsForm) pageTexts(pg *core.PageSettings, out *core.UserPageOverride, bad map[string]bool) {
	e, c, st := pg.Effective, pg.Configured, pg.Stored
	if e.DirectoryPasswordName != "" {
		if !slices.Contains(core.PasswordNames, f.passwordName) {
			bad[fieldPasswordName] = true
		}
		out.DirectoryPasswordName = pick(f.passwordName, e.DirectoryPasswordName, c.DirectoryPasswordName, st.DirectoryPasswordName)
	}
	if !slices.Contains(core.UsernameHints, f.usernameHint) {
		bad[fieldUsernameHint] = true
	}
	out.UsernameHint = pick(f.usernameHint, e.UsernameHint, c.UsernameHint, st.UsernameHint)
	out.UsernameHintUK, out.UsernameHintEN = nil, nil
	for _, t := range []struct {
		name, typed, effective, configured string
		stored                             *string
		out                                **string
	}{
		{fieldUsernameHintUK, f.usernameHintUK, e.UsernameHintUK, c.UsernameHintUK, st.UsernameHintUK, &out.UsernameHintUK},
		{fieldUsernameHintEN, f.usernameHintEN, e.UsernameHintEN, c.UsernameHintEN, st.UsernameHintEN, &out.UsernameHintEN},
	} {
		switch {
		case f.usernameHint != core.HintCustom:
			if t.typed != "" && t.typed != t.effective {
				bad[fieldHintUnused+t.name] = true
			}
		case t.typed == "" || !oneLine(t.typed, core.UsernameHintMaxLen):
			bad[t.name] = true
		default:
			*t.out = pick(t.typed, t.effective, t.configured, t.stored)
		}
	}
}
