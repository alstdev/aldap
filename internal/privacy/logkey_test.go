package privacy

import "testing"

func TestSplitLogKey_Cases(t *testing.T) {
	for _, tt := range []struct{ key, account, after string }{
		{"k1\x00rest\x00more", "k1", "\x00rest\x00more"},
		{"\x00rest", "", "\x00rest"},
		{"plain", "", "plain"},
	} {
		if account, after := SplitLogKey(tt.key); account != tt.account || after != tt.after {
			t.Errorf("%q: %q, %q", tt.key, account, after)
		}
	}
}
