package ui

import (
	"aldap/internal/useragent"
	"aldap/internal/web/core"
)

// SessionView is an open session of the signed-in person on the account
// page (SPEC §42.14).
type SessionView struct {
	// ID names the session in the form that ends it.
	ID string
	// Current marks the session of this browser; it has no «End».
	Current bool
	// Agent is the browser and its system, Address the address of the
	// last action, Times when it was opened and last used.
	Agent, Address, Times string
	// EndLabel names the button for a screen reader.
	EndLabel string
}

// Names of browsers and systems, written the same way in every language.
var (
	browserNames = map[string]string{
		useragent.Chrome: "Chrome", useragent.Edge: "Edge", useragent.Firefox: "Firefox",
		useragent.Opera: "Opera", useragent.Safari: "Safari", useragent.Samsung: "Samsung Internet",
	}
	systemNames = map[string]string{
		useragent.Android: "Android", useragent.ChromeOS: "ChromeOS", useragent.IOS: "iOS",
		useragent.Linux: "Linux", useragent.MacOS: "macOS", useragent.Windows: "Windows",
	}
)

// Session describes an open session for the pages.
func (p *Page) Session(s *core.OpenSession) SessionView {
	v := SessionView{ID: s.ID, Current: s.Current, Address: s.Address, Agent: browserNames[s.Browser],
		Times: p.T("sessions.times", "created", p.cat.ClockOrDay(s.Created, p.Now), "seen", p.cat.ClockOrDay(s.Seen, p.Now))}
	if v.Agent == "" {
		v.Agent = p.T("sessions.browser")
	}
	if system := systemNames[s.System]; system != "" {
		v.Agent += ", " + system
	}
	v.EndLabel = p.T("sessions.end_label", "browser", v.Agent, "address", v.Address)
	return v
}

// Sessions describes the open sessions; others reports that there is one
// besides that of this browser.
func (p *Page) Sessions(list []core.OpenSession) (views []SessionView, others bool) {
	for i := range list {
		views = append(views, p.Session(&list[i]))
		others = others || !list[i].Current
	}
	return views, others
}
