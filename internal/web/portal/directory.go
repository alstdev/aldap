package portal

// This file: the changes of the own entry in server.mode = standalone
// (SPEC §25.5, §25.6): the own SSH keys, when the settings allow it, and
// the details the person changes. Each change is confirmed with the
// current password and, when 2FA is connected, a code; the core checks
// both behind the sign-in limits.

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// Addresses of the changes of the own entry.
const (
	pathDetails   = "/details"
	pathKeyNew    = "/keys/new"
	pathKeyRemove = "/keys/remove"
)

// Bounds of the forms; the core checks the values themselves.
const (
	// maxKeyLine is the longest key line the core accepts.
	maxKeyLine = 8192
	// maxDetail bounds the value of one field of the form.
	maxDetail = 8192
	// maxFingerprint bounds a fingerprint of an address or a form.
	maxFingerprint = 128
	// maxDetailLines is the number of values of a field the core accepts.
	maxDetailLines = 10
	// detailDate is the form of the values of date fields.
	detailDate = "2006-01-02"
	// fieldPrefix starts the names of the fields of the form of details,
	// apart from the names of the confirmation.
	fieldPrefix = "f-"
)

// Values of a field of the type boolean.
const (
	valueTrue  = "TRUE"
	valueFalse = "FALSE"
)

// keyView is one SSH key as the pages show it.
type keyView struct {
	Type, Comment, Fingerprint, Added string
	// Href opens the removal of the key; RemoveLabel names the key for
	// screen readers.
	Href, RemoveLabel string
}

// detailView is one value of the account screen.
type detailView struct{ Label, Value string }

// confirmPage is a page whose form changes the own entry.
type confirmPage struct {
	*page
	// TOTP asks for the 2FA code besides the current password.
	TOTP bool
}

// detailField is one field of the form of the details.
type detailField struct {
	ID, Label, Hint, Value, Error, Type string
	Rows, Max                           int
	Checked, Focus                      bool
}

// Described lists the elements that describe the field.
func (f detailField) Described() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, f.ID+"-hint")
	}
	if f.Error != "" {
		ids = append(ids, f.ID+"-error")
	}
	return strings.Join(ids, " ")
}

// detailsPage is the form of the details the person changes.
type detailsPage struct {
	confirmPage
	Fields []detailField
	// Version is the version of the entry the form was filled from.
	Version int64
}

// keyNewPage is the form of a new SSH key.
type keyNewPage struct {
	confirmPage
	Value, KeyError string
}

// keyRemovePage asks to confirm the removal of a key.
type keyRemovePage struct {
	confirmPage
	Key keyView
}

// keyTypes are the texts of the types of SSH keys, by the type without the
// OpenSSH suffix of the security-key types.
var keyTypes = map[string]string{
	"ssh-ed25519": "dir.key.ed25519", "ssh-rsa": "dir.key.rsa",
	"ecdsa-sha2-nistp256": "dir.key.ecdsa", "ecdsa-sha2-nistp384": "dir.key.ecdsa", "ecdsa-sha2-nistp521": "dir.key.ecdsa",
	"sk-ssh-ed25519": "dir.key.sk_ed25519", "sk-ecdsa-sha2-nistp256": "dir.key.sk_ecdsa",
}

// keyView describes a key for the pages.
func (p *page) keyView(k core.DirSSHKey) keyView {
	v := keyView{Type: k.Type, Comment: k.Comment, Fingerprint: k.Fingerprint,
		Href: pathKeyRemove + "?key=" + url.QueryEscape(k.Fingerprint)}
	if key, ok := keyTypes[strings.SplitN(k.Type, "@", 2)[0]]; ok {
		v.Type = p.T(key)
	}
	if k.Added != nil {
		v.Added = p.T("portal.keys.added", "date", p.Catalog().Day(*k.Added, p.Now))
	}
	name := k.Comment
	if name == "" {
		name = k.Fingerprint
	}
	v.RemoveLabel = p.T("portal.keys.remove_label", "name", name)
	return v
}

// fieldLabel is the name of a field in the language of the page.
func fieldLabel(lang string, f *core.PortalField) string {
	label := f.Labels.EN
	if lang == ui.LangUK && f.Labels.UK != "" {
		label = f.Labels.UK
	}
	if label == "" {
		label = f.Name
	}
	return label
}

// detailValue writes the values of a field for the account screen.
func (p *page) detailValue(f *core.PortalField) string {
	if f.Type == core.FieldBoolean {
		if len(f.Values) > 0 && strings.EqualFold(f.Values[0], valueTrue) {
			return p.T("portal.details.yes")
		}
		return p.T("portal.details.no")
	}
	shown := make([]string, 0, len(f.Values))
	for _, v := range f.Values {
		if f.Type == core.FieldDate {
			if d, err := time.ParseInLocation(detailDate, v, time.Local); err == nil {
				v = p.Catalog().Day(d, p.Now)
			}
		}
		shown = append(shown, v)
	}
	if len(shown) == 0 {
		return p.T("portal.details.empty")
	}
	return strings.Join(shown, ", ")
}

// ownEntry returns the account and its own entry; it answers 404 for an
// account without one, or without the keys when keys is set.
func (h *Handler) ownEntry(w http.ResponseWriter, r *http.Request, who core.Caller, keys bool) (core.PortalAccount, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return acc, false
	}
	d := acc.Directory
	if d == nil || (keys && !d.Keys) || (!keys && len(d.Fields) == 0) {
		h.Fail(w, r, http.StatusNotFound)
		return acc, false
	}
	return acc, true
}

// startConfirm begins a page of a change of the own entry.
func (h *Handler) startConfirm(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, titleKey, back string) (confirmPage, bool) {
	base := h.start(w, r, titleKey)
	if !base.ready {
		h.Fail(w, r, http.StatusServiceUnavailable)
		return confirmPage{}, false
	}
	base.CSRF, base.Back = who.CSRF, back
	return confirmPage{page: base, TOTP: acc.TOTP}, true
}

// typedConfirm returns the current password and the code of a form; ok
// is false when one is missing, and the page then says so.
func (p *confirmPage) typedConfirm(r *http.Request) (current, otp string, ok bool) {
	current, otp = r.PostForm.Get("current"), otpField(r)
	if current == "" || len(current) > maxPassword || (p.TOTP && otp == "") {
		p.refuseConfirm()
		return "", "", false
	}
	return current, otp, true
}

// refuseConfirm says that the password or the code was not accepted.
func (p *confirmPage) refuseConfirm() {
	if p.TOTP {
		p.Error = p.T("portal.change.failed.code")
	} else {
		p.Error = p.T("portal.change.failed.password")
	}
}

// credentials reports a refused password or code.
func credentials(err error) bool {
	return errors.Is(err, core.ErrCredentials) || errors.Is(err, core.ErrCode)
}

// detailsOf builds the form of the details from the entry; values, when
// set, are what the person typed.
func (h *Handler) detailsOf(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, values map[string]string) (detailsPage, bool) {
	cp, ok := h.startConfirm(w, r, who, acc, "portal.details.title", pathDetails)
	if !ok {
		return detailsPage{}, false
	}
	p := detailsPage{confirmPage: cp, Version: acc.Directory.Version}
	for i := range acc.Directory.Fields {
		f := &acc.Directory.Fields[i]
		v := detailField{ID: fieldPrefix + f.Name, Label: fieldLabel(p.Lang, f), Type: detailTypes[f.Type], Max: f.MaxLength}
		if v.Type == "" {
			v.Type = "text"
		}
		value, typed := values[v.ID]
		if !typed {
			value = formValue(f)
		}
		switch {
		case v.Type == "check":
			v.Checked = value == valueTrue
		case f.Multi:
			v.Type, v.Rows, v.Hint, v.Value = "area", 3, p.T("portal.details.values_hint"), value
		case v.Type == "area":
			v.Rows, v.Value = 3, value
		default:
			v.Value = value
		}
		p.Fields = append(p.Fields, v)
	}
	return p, true
}

// detailTypes are the kinds of input of the types of custom fields.
var detailTypes = map[string]string{
	core.FieldString: "text", core.FieldText: "area", core.FieldInteger: "number", core.FieldBoolean: "check",
	core.FieldDate: "date", core.FieldEmail: "email", core.FieldPhone: "tel", core.FieldURL: "url",
}

// formValue is the value of a field as the form shows it.
func formValue(f *core.PortalField) string {
	if f.Type == core.FieldBoolean {
		if len(f.Values) > 0 && strings.EqualFold(f.Values[0], valueTrue) {
			return valueTrue
		}
		return ""
	}
	return strings.Join(f.Values, "\n")
}

// readDetails reads the form of the details: the values as typed, by
// the identifiers of the fields, and the change for the core. ok is false
// for a form the page never sends.
func readDetails(r *http.Request, fields []core.PortalField) (typed map[string]string, change map[string][]string, ok bool) {
	typed, change = map[string]string{}, map[string][]string{}
	for _, f := range fields {
		id := fieldPrefix + f.Name
		if f.Type == core.FieldBoolean {
			change[f.Name] = []string{valueFalse}
			if r.PostForm.Get(id) != "" {
				typed[id], change[f.Name] = valueTrue, []string{valueTrue}
			}
			continue
		}
		value := strings.TrimSpace(strings.ReplaceAll(r.PostForm.Get(id), "\r\n", "\n"))
		if len(value) > maxDetail {
			return nil, nil, false
		}
		typed[id] = value
		switch {
		case f.Multi:
			change[f.Name] = lines(value)
		case value != "":
			change[f.Name] = []string{value}
		default:
			change[f.Name] = []string{}
		}
	}
	return typed, change, true
}

// lines returns the lines of a value that are not empty.
func lines(v string) []string {
	out := []string{}
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// detailsPage is the page where the person changes the own details.
func (h *Handler) detailsPage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, ok := h.ownEntry(w, r, who, false)
	if !ok {
		return
	}
	if p, ok := h.detailsOf(w, r, who, &acc, nil); ok {
		h.render.Render(w, http.StatusOK, "details", p)
	}
}

// details saves the details. A refused value is named next to its field
// and the form keeps what was typed.
func (h *Handler) details(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	acc, ok := h.ownEntry(w, r, who, false)
	if !ok {
		return
	}
	typed, change, ok := readDetails(r, acc.Directory.Fields)
	version, err := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)
	if !ok || err != nil {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	p, ok := h.detailsOf(w, r, who, &acc, typed)
	if !ok {
		return
	}
	current, otp, ok := p.typedConfirm(r)
	if !ok {
		h.render.Render(w, http.StatusUnauthorized, "details", p)
		return
	}
	err = h.core.PortalDetails(r.Context(), who, change, version, current, otp)
	var ce *core.Error
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=details")
	case credentials(err):
		p.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "details", p)
	case errors.As(err, &ce) && ce.Code == "changed":
		// The form now carries the version it was refused for: a second
		// save stores what the person typed over the change.
		p.Error = p.T("portal.details.conflict")
		h.render.Render(w, http.StatusConflict, "details", p)
	case errors.As(err, &ce) && (ce.Code == "invalid" || ce.Code == "exists") && p.markField(ce):
		h.render.Render(w, http.StatusUnprocessableEntity, "details", p)
	default:
		h.refused(w, r, err)
	}
}

// markField names the refusal of the core next to its field; false when
// the refusal names no field of the form.
func (p *detailsPage) markField(ce *core.Error) bool {
	for i := range p.Fields {
		f := &p.Fields[i]
		if f.ID != fieldPrefix+ce.Field {
			continue
		}
		switch {
		case ce.Code == "exists":
			f.Error = p.T("portal.details.error.taken")
		case f.Value == "" && !f.Checked:
			f.Error = p.T("portal.details.error.required")
		case len(lines(f.Value)) > maxDetailLines:
			f.Error = p.T("portal.details.error.lines")
		default:
			f.Error = p.T("portal.details.error.invalid")
		}
		f.Focus = true
		p.Error = p.T("portal.details.not_saved", "field", f.Label)
		return true
	}
	return false
}

// keyNewPage is the form of a new SSH key.
func (h *Handler) keyNewPage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, ok := h.ownEntry(w, r, who, true)
	if !ok {
		return
	}
	if cp, ok := h.startConfirm(w, r, who, &acc, "portal.keys.new.title", pathKeyNew); ok {
		h.render.Render(w, http.StatusOK, "key_new", keyNewPage{confirmPage: cp})
	}
}

// keyNew adds an SSH key. A refused key is named next to the field and
// the form keeps it; the core uses no code up for it.
func (h *Handler) keyNew(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	acc, ok := h.ownEntry(w, r, who, true)
	if !ok {
		return
	}
	cp, ok := h.startConfirm(w, r, who, &acc, "portal.keys.new.title", pathKeyNew)
	if !ok {
		return
	}
	// A key copied from a terminal may arrive broken into lines.
	key := strings.Join(strings.Fields(r.PostForm.Get("key")), " ")
	p := keyNewPage{confirmPage: cp, Value: key}
	switch {
	case len(key) > maxKeyLine:
		p.Value, p.KeyError = "", p.T("portal.keys.error.invalid")
	case key == "":
		p.KeyError = p.T("portal.keys.error.empty")
	}
	if p.KeyError != "" {
		h.render.Render(w, http.StatusUnprocessableEntity, "key_new", p)
		return
	}
	current, otp, ok := p.typedConfirm(r)
	if !ok {
		h.render.Render(w, http.StatusUnauthorized, "key_new", p)
		return
	}
	err := h.core.PortalKeyAdd(r.Context(), who, key, current, otp)
	var ce *core.Error
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=key_added")
	case credentials(err):
		p.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "key_new", p)
	case errors.As(err, &ce) && ce.Code == "exists":
		p.KeyError = p.T("portal.keys.error.exists")
		h.render.Render(w, http.StatusConflict, "key_new", p)
	case errors.As(err, &ce) && ce.Code == "invalid":
		p.KeyError = p.T("portal.keys.error.invalid")
		h.render.Render(w, http.StatusUnprocessableEntity, "key_new", p)
	default:
		h.refused(w, r, err)
	}
}

// removedKey returns the key of the address or the form among the keys of
// the account; it answers 404 for a key the account does not have.
func (h *Handler) removedKey(w http.ResponseWriter, r *http.Request, who core.Caller, fp string) (core.PortalAccount, core.DirSSHKey, bool) {
	acc, ok := h.ownEntry(w, r, who, true)
	if !ok {
		return acc, core.DirSSHKey{}, false
	}
	if fp != "" && len(fp) <= maxFingerprint {
		for _, k := range acc.Directory.SSHKeys {
			if k.Fingerprint == fp {
				return acc, k, true
			}
		}
	}
	h.Fail(w, r, http.StatusNotFound)
	return acc, core.DirSSHKey{}, false
}

// keyRemoveOf builds the confirmation of the removal of a key.
func (h *Handler) keyRemoveOf(w http.ResponseWriter, r *http.Request, who core.Caller, acc *core.PortalAccount, k core.DirSSHKey) (keyRemovePage, bool) {
	cp, ok := h.startConfirm(w, r, who, acc, "portal.keys.remove.title", pathKeyRemove+"?key="+url.QueryEscape(k.Fingerprint))
	if !ok {
		return keyRemovePage{}, false
	}
	return keyRemovePage{confirmPage: cp, Key: cp.keyView(k)}, true
}

// keyRemovePage asks to confirm the removal of a key.
func (h *Handler) keyRemovePage(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.session(w, r, "")
	if !ok {
		return
	}
	acc, k, ok := h.removedKey(w, r, who, r.URL.Query().Get("key"))
	if !ok {
		return
	}
	if p, ok := h.keyRemoveOf(w, r, who, &acc, k); ok {
		h.render.Render(w, http.StatusOK, "key_remove", p)
	}
}

// keyRemove removes a key once the password and the code confirm it.
func (h *Handler) keyRemove(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	acc, k, ok := h.removedKey(w, r, who, r.PostForm.Get("key"))
	if !ok {
		return
	}
	p, ok := h.keyRemoveOf(w, r, who, &acc, k)
	if !ok {
		return
	}
	current, otp, ok := p.typedConfirm(r)
	if !ok {
		h.render.Render(w, http.StatusUnauthorized, "key_remove", p)
		return
	}
	err := h.core.PortalKeyRemove(r.Context(), who, k.Fingerprint, current, otp)
	switch {
	case err == nil:
		web.Redirect(w, pathHome+"?notice=key_removed")
	case credentials(err):
		p.refuseConfirm()
		h.render.Render(w, http.StatusUnauthorized, "key_remove", p)
	default:
		h.refused(w, r, err)
	}
}
