package egress

import "testing"

func TestRuleFor_Addresses(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		address string
		want    Rule
		ok      bool
	}{
		{"https://aldap:8637", Rule{Port: 8637, Names: true}, true},
		{"https://core.example.org", Rule{Port: 443, Names: true}, true},
		{"https://192.0.2.10:8637", Rule{Port: 8637}, true},
		{"https://[2001:db8::1]:8637", Rule{Port: 8637}, true},
		{"https://core.example.org:0", Rule{}, false},
		{"https://core.example.org:70000", Rule{}, false},
		{"https://", Rule{}, false},
		{"://", Rule{}, false},
	} {
		got, err := RuleFor(c.address)
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("%s: %+v, %v", c.address, got, err)
		}
	}
}

func TestState_Valid(t *testing.T) {
	t.Parallel()
	for s, want := range map[State]bool{All: true, TCP: true, None: true, "": false, "all": false, "tcp\n": false} {
		if s.Valid() != want {
			t.Errorf("%q: valid %v", s, !want)
		}
	}
}
