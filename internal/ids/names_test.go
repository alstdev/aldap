package ids

import (
	"strings"
	"testing"

	"aldap/internal/events"
)

// With events.hash_accounts what an anomaly observed names nobody, whatever
// it observed (SPEC §12.1): internal/events knows the reasons of this
// package.
func TestAnomaly_NamesNobody(t *testing.T) {
	t.Parallel()
	bus := events.NewBus(events.Options{Host: "h", BufferSize: 10, HashAccounts: true, Salt: []byte("salt")})
	t.Cleanup(bus.Close)
	for reason, observed := range map[string]string{
		AnomalyNewBase:   "cn=ann example,ou=people,dc=example,dc=org",
		AnomalyNewFilter: FilterShape("(&(objectclass=user)(samaccountname=ann))") + "(cn=ann example)",
	} {
		bus.Emit(events.Event{Event: events.Anomaly, Level: events.LevelMedium, Data: map[string]any{"reason": reason, "observed": observed}})
		recs := bus.Since(0, 0)
		if got, _ := recs[len(recs)-1].Data["observed"].(string); got == "" || strings.Contains(got, "ann") || !strings.Contains(got, "=") {
			t.Errorf("%s: %q", reason, got)
		}
	}
}
