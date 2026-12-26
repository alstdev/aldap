package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
)

// TestStage38f_RefusedSearchKeepsLittle: a search refused for want of a bind
// leaves a short event behind, however much it asked for, and one no
// application sends is refused before anything keeps it.
func TestStage38f_RefusedSearchKeepsLittle(t *testing.T) {
	r := startDaemon(t, "")
	search := func(n, size int) error {
		attrs := make([]string, n)
		for i := range attrs {
			attrs[i] = fmt.Sprintf("a%d", i) + strings.Repeat("x", size)
		}
		_, err := r.ldaps(t).Search(ldap.NewSearchRequest(tUsersDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=user)", attrs, nil))
		return err
	}
	if err := search(2000, 240); !ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) {
		t.Fatalf("without a bind: %v", err)
	}
	r.d.state.bus.Flush()
	seen := 0
	for _, rec := range r.d.state.bus.Last(100) {
		if rec.Event != events.Search {
			continue
		}
		seen++
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) > 20<<10 || rec.Truncated {
			t.Errorf("the event holds %d bytes", len(b))
		}
	}
	if seen != 1 {
		t.Errorf("%d events search", seen)
	}
	for name, err := range map[string]error{"a long name": search(1, 1000), "too many names": search(2001, 1)} {
		if err == nil || ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r.d.state.bus.Flush()
	for _, rec := range r.d.state.bus.Last(100) {
		if rec.Event == events.Search {
			seen--
		}
	}
	if seen != 0 {
		t.Error("a refused request left an event search")
	}
}
