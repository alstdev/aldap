package listener

import (
	"net"
	"testing"
	"time"
)

// TestStage38f_PasswordChanged: a change of the password is noted for the
// account and the password the connection was opened with, and for no bind
// made meanwhile.
func TestStage38f_PasswordChanged(t *testing.T) {
	was := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	to := was.Add(time.Hour)
	for name, tt := range map[string]struct {
		key  string
		from time.Time
		want time.Time
	}{
		"as it was opened":     {"k1", was, to},
		"bound as another one": {"k2", was, was},
		"bound again":          {"k1", was.Add(-time.Hour), was},
	} {
		c := NewConn("c", "app", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 4000})
		c.SetBound(Bound{Kind: BindUser, Key: "k1", PasswordSet: was})
		c.PasswordChanged(tt.key, tt.from, to)
		if got := c.Bound().PasswordSet; !got.Equal(tt.want) {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}
