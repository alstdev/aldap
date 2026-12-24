package metrics

import (
	"reflect"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// TestStage38b_EveryMetricServed: every metric of the struct is registered,
// so what is set is also served by /metrics.
func TestStage38b_EveryMetricServed(t *testing.T) {
	m := New("0.0.0", "none", "none")
	v := reflect.ValueOf(m).Elem()
	n := 0
	for i := range v.NumField() {
		if !v.Type().Field(i).IsExported() {
			continue
		}
		c, ok := v.Field(i).Interface().(prometheus.Collector)
		if !ok {
			continue
		}
		n++
		// Unregister reports whether the collector was registered.
		if !m.reg.Unregister(c) {
			t.Errorf("%s is not registered", v.Type().Field(i).Name)
		}
	}
	if n < 15 {
		t.Fatalf("%d metrics seen: the test proves nothing", n)
	}
}
