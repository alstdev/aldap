package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"aldap/internal/web/core"
)

// fakeBreaches is the journal of data breaches and the compliance page of
// the fake core.
type fakeBreaches struct {
	items      []core.Breach
	compliance core.Compliance
	// register is the answer of an export; exports records the
	// languages asked; marks counts the marks of the backup.
	register []byte
	exports  []string
	marks    int
}

// breachState returns a copy of what the panel asked of the journal and
// of the compliance page.
func (f *fakeCore) breachState() fakeBreaches {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.privacy.breaches
	return fakeBreaches{items: slices.Clone(b.items), exports: slices.Clone(b.exports), marks: b.marks}
}

func (f *fakeCore) AdminBreaches(_ context.Context, who core.Caller) (core.Breaches, error) {
	if err := f.privacyRead(who, "breaches"); err != nil {
		return core.Breaches{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return core.Breaches{Items: slices.Clone(f.privacy.breaches.items)}, nil
}

func (f *fakeCore) AdminBreach(_ context.Context, who core.Caller, id string) (core.Breach, error) {
	if err := f.privacyRead(who, "breach "+id); err != nil {
		return core.Breach{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.privacy.breaches.items {
		if b.ID == id {
			return b, nil
		}
	}
	return core.Breach{}, coreError(http.StatusNotFound, "not_found")
}

// checkFacts refuses the facts the core refuses.
func checkFacts(in *core.BreachFacts) error {
	if strings.TrimSpace(in.What) == "" || in.Found.IsZero() || in.Found.After(testNow.Add(time.Hour*24*365)) || in.People < 0 {
		return coreError(http.StatusBadRequest, "bad_request")
	}
	return nil
}

func (f *fakeCore) AdminBreachCreate(_ context.Context, who core.Caller, in core.BreachFacts) (core.Breach, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused breach-create")
		return core.Breach{}, err
	}
	if err := f.act(who, "breach-create", core.RoleAdmin, false); err != nil {
		return core.Breach{}, err
	}
	if err := checkFacts(&in); err != nil {
		return core.Breach{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	b := core.Breach{ID: fmt.Sprintf("%016x", len(f.privacy.breaches.items)+1), BreachFacts: in, Created: testNow, CreatedBy: testUser}
	f.privacy.breaches.items = append([]core.Breach{b}, f.privacy.breaches.items...)
	return b, nil
}

// breachAt returns the breach id of the fake; the caller holds f.mu.
func (f *fakeCore) breachAt(id string) *core.Breach {
	for i := range f.privacy.breaches.items {
		if f.privacy.breaches.items[i].ID == id {
			return &f.privacy.breaches.items[i]
		}
	}
	return nil
}

func (f *fakeCore) AdminBreachUpdate(_ context.Context, who core.Caller, id string, in core.BreachFacts) (core.Breach, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused breach-update")
		return core.Breach{}, err
	}
	if err := f.act(who, "breach-update "+id, core.RoleAdmin, false); err != nil {
		return core.Breach{}, err
	}
	if err := checkFacts(&in); err != nil {
		return core.Breach{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.breachAt(id)
	if b == nil {
		return core.Breach{}, coreError(http.StatusNotFound, "not_found")
	}
	at := testNow
	b.BreachFacts, b.Updated, b.UpdatedBy = in, &at, testUser
	return *b, nil
}

func (f *fakeCore) AdminBreachClose(_ context.Context, who core.Caller, id, summary string) (core.Breach, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused breach-close")
		return core.Breach{}, err
	}
	if err := f.act(who, "breach-close "+id, core.RoleAdmin, false); err != nil {
		return core.Breach{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.breachAt(id)
	switch {
	case b == nil:
		return core.Breach{}, coreError(http.StatusNotFound, "not_found")
	case !b.Open():
		return core.Breach{}, coreError(http.StatusConflict, "breach_closed")
	case strings.TrimSpace(summary) == "":
		return core.Breach{}, coreError(http.StatusBadRequest, "bad_request")
	}
	at := testNow
	b.Closed, b.ClosedBy, b.Summary = &at, testUser, summary
	return *b, nil
}

func (f *fakeCore) AdminRegister(_ context.Context, who core.Caller, lang, code string) ([]byte, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused register")
		return nil, err
	}
	if err := f.act(who, "register "+lang, core.RoleAdmin, false); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if code != testCode {
		return nil, coreError(http.StatusForbidden, "invalid_code")
	}
	f.privacy.breaches.exports = append(f.privacy.breaches.exports, lang)
	return f.privacy.breaches.register, nil
}

func (f *fakeCore) AdminCompliance(_ context.Context, who core.Caller) (core.Compliance, error) {
	if err := f.privacyRead(who, "compliance"); err != nil {
		return core.Compliance{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.privacy.breaches.compliance, nil
}

func (f *fakeCore) AdminRecipients(_ context.Context, who core.Caller) (core.Recipients, error) {
	if err := f.privacyRead(who, "recipients"); err != nil {
		return core.Recipients{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.privacy.recipients, nil
}

func (f *fakeCore) AdminMarkBackup(_ context.Context, who core.Caller) (core.Mark, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused backup")
		return core.Mark{}, err
	}
	if err := f.act(who, "backup", core.RoleAdmin, false); err != nil {
		return core.Mark{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := core.Mark{At: testNow, By: testUser}
	f.privacy.breaches.marks++
	for i := range f.privacy.breaches.compliance.Items {
		if it := &f.privacy.breaches.compliance.Items[i]; it.ID == core.CheckBackup {
			it.State, it.Marked = core.StateDone, &m
		}
	}
	return m, nil
}
