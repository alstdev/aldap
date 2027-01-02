package admin

// This file: the accounts with a name that belonged to another entry of the
// directory (SPEC §50.3). Nobody signs in with one until an administrator says
// whether it is the same person.

import (
	"errors"
	"net/http"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathHeld is the list of the accounts that wait for a decision.
const pathHeld = "/users/held"

// Bounds of the form.
const (
	// maxHeldPicked bounds the accounts of one decision, as the core does.
	maxHeldPicked = 200
	// heldShown bounds the rows of the page: a decision takes no more.
	heldShown = maxHeldPicked
)

// heldNameRow is an account that waits and one entry that had its name.
type heldNameRow struct {
	// Value carries both keys in the form.
	Value     string
	Pick      string
	Account   string
	Sub       string
	Href      string
	OpenLabel string
	Former    string
	// Gone says what the directory told about the former entry.
	Gone string
	// Kept are the lines about what the service keeps of the former entry.
	Kept  []string
	Since string
	ISO   string
}

// heldNamesPage is the data of the list.
type heldNamesPage struct {
	*panelPage
	Crumbs []crumb
	Rows   []heldNameRow
	// Only: there is one row, and it is chosen already.
	Only bool
	// More tells how many rows are not shown.
	More  string
	Error string
}

func (h *Handler) heldNames(w http.ResponseWriter, r *http.Request) {
	p, ok := h.panel(w, r, "held.title")
	if !ok {
		return
	}
	h.heldNamesPage(w, r, p, http.StatusOK, "")
}

// heldNamesPage writes the list; text is why a decision was not made.
func (h *Handler) heldNamesPage(w http.ResponseWriter, r *http.Request, base *panelPage, status int, text string) {
	list, err := h.core.AdminHeldNames(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	p := heldNamesPage{panelPage: base, Error: text}
	p.Crumbs = []crumb{{Href: pathUsers, Text: p.T("users.title")}, {Text: p.T("held.title")}}
	rest := 0
	for i := range list {
		for j := range list[i].Former {
			if len(p.Rows) == heldShown {
				rest++
				continue
			}
			p.Rows = append(p.Rows, p.heldRow(&list[i], &list[i].Former[j]))
		}
	}
	if rest > 0 {
		p.More = p.N("held.more", rest)
	}
	p.Only = len(p.Rows) == 1
	h.render.Render(w, status, "held", p)
}

// heldRow builds one row.
func (p *heldNamesPage) heldRow(n *core.HeldName, f *core.FormerEntry) heldNameRow {
	cat := p.Catalog()
	v := heldNameRow{Value: n.Key + ":" + f.Key, Account: n.Account, Sub: n.DN, Href: cardHref(n.DN), OpenLabel: p.T("users.open_label", "name", n.Account),
		Former: orText(f.Account, p.T("held.nameless")), Gone: p.T("held.gone"), Since: cat.DayTime(n.Since, p.Now), ISO: ui.ISO(n.Since)}
	if f.Unasked {
		v.Gone = p.T("held.unasked")
	}
	v.Pick = p.T("held.pick", "name", n.Account, "former", v.Former)
	if f.Blocked {
		text := p.T("held.kept.block", "reason", orText(f.Reason, "—"))
		if f.Until != nil {
			text = p.T("held.kept.block_until", "reason", orText(f.Reason, "—"), "date", cat.DayYear(*f.Until))
		}
		v.Kept = append(v.Kept, text)
	}
	if f.Inactive {
		v.Kept = append(v.Kept, p.T("held.kept.inactive"))
	}
	switch {
	case f.Password && f.TOTP:
		v.Kept = append(v.Kept, p.T("held.kept.both"))
	case f.Password:
		v.Kept = append(v.Kept, p.T("held.kept.password"))
	case f.TOTP:
		v.Kept = append(v.Kept, p.T("held.kept.totp"))
	case f.Erased:
		v.Kept = append(v.Kept, p.T("held.kept.erased"))
	}
	if f.Role != "" {
		role := f.Role
		if key, ok := roleKeys[f.Role]; ok {
			role = p.T(key)
		}
		v.Kept = append(v.Kept, p.T("held.kept.role", "role", role))
	}
	if len(v.Kept) == 0 {
		v.Kept = []string{p.T("held.kept.none")}
	}
	return v
}

// pickedNames reads the rows an administrator chose; false for a value the
// page never writes.
func pickedNames(values []string) ([]core.NamePair, bool) {
	if len(values) > maxHeldPicked {
		return nil, false
	}
	out := make([]core.NamePair, 0, len(values))
	for _, v := range values {
		key, former, ok := strings.Cut(v, ":")
		if !ok || key == "" || former == "" || len(v) > 2*128+1 {
			return nil, false
		}
		out = append(out, core.NamePair{Key: key, Former: former})
	}
	return out, true
}

func (h *Handler) heldNamesDecide(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "held.title")
	if !ok {
		return
	}
	as := r.PostForm.Get("as")
	names, ok := pickedNames(r.PostForm["names"])
	if !ok || as != core.NameSame && as != core.NameOther {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if len(names) == 0 {
		h.heldNamesPage(w, r, p, http.StatusUnprocessableEntity, p.T("held.choose"))
		return
	}
	var out core.NamesDecided
	var gone bool
	switch h.run(w, r, p, pathHeld, func() error {
		var err error
		out, err = h.core.AdminDecideNames(r.Context(), p.who, as, names)
		var refusal *core.Error
		if gone = errors.As(err, &refusal) && refusal.Code == "not_held"; gone {
			return nil // somebody else decided meanwhile
		}
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathHeld, heldNotice(out, gone, len(names))))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}

// heldNotice says what a decision about asked names did.
func heldNotice(out core.NamesDecided, gone bool, asked int) string {
	switch {
	case gone:
		return "changed"
	case len(out.Decided) < asked:
		return "held-partial"
	case len(out.Waiting) > 0:
		return "held-waiting"
	case len(out.Links) > 0:
		return "held-links"
	case out.As == core.NameSame:
		return "held-same"
	}
	return "held-other"
}
