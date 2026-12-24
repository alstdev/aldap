package webapi

// This file: the trusted browsers in the mode «learn» (SPEC §39.2). The
// key the page creates at sign-in becomes the key of a trusted browser
// when the core records it: after a sign-in with the password and the 2FA
// code, and only once the person was informed (SPEC §39.10). The page
// learns it from the session and keeps the key; every other key goes with
// its session. Of a sign-in only the counter of its failures depends on
// it (places.go).

import (
	"time"

	"aldap/internal/browsers"
)

// Browsers records the trusted browsers. *browsers.Service implements it.
type Browsers interface {
	// Settings returns the settings in force.
	Settings() browsers.Settings
	// Learn records a sign-in with the password and the 2FA code from a
	// browser and returns until when it is kept; the zero time when
	// nothing was recorded.
	Learn(place string, acct browsers.Account, b browsers.Seen) (time.Time, error)
	// Knows reports whether the key with the thumbprint id is that of a
	// browser of the account.
	Knows(place, account, id string) bool
}

// TrustedBrowser tells the page that the key of its session is the key of
// a trusted browser: the page keeps it until Until and signs in with it
// again.
type TrustedBrowser struct {
	// Key is the thumbprint of the key, by which the page finds it.
	Key   string    `json:"key"`
	Until time.Time `json:"until"`
}

// learnDays is how many days a browser without sign-ins is kept at place;
// 0 where no browser is recorded: the mode is off, there is no store or no
// personal data section, whose notice, register and copies of data name
// the browsers.
func (s *Server) learnDays(place string) int {
	if s.o.Browsers == nil || s.section() == nil {
		return 0
	}
	set := s.o.Browsers.Settings()
	if !set.Learns(place) {
		return 0
	}
	return set.IdleDays()
}

// learnBrowser records the browser of a sign-in with the password and the
// 2FA code. A sign-in without a key of the browser, without a code or of
// the emergency administrator records nothing. A failure of the store
// changes nothing for the person.
func (s *Server) learnBrowser(c *call, sess *session, place string) {
	days := s.learnDays(place)
	if days == 0 || !sess.coded || !sess.guarded() || sess.key == "" || sess.kind == KindEmergency {
		return
	}
	if place == browsers.PlacePortal {
		// The user page tells people in the notice; the console, under
		// its sign-in form.
		switch informed, err := s.section().KnowsBrowsers(sess.key, days); {
		case err != nil:
			s.log.Warn("trusted browser not recorded: the acknowledgements could not be read", "err", err)
			return
		case !informed:
			return
		}
	}
	point, err := sess.pub.Bytes()
	if err != nil {
		s.log.Warn("trusted browser not recorded", "err", err)
		return
	}
	until, err := s.o.Browsers.Learn(place, browsers.Account{Key: sess.key, Name: sess.account}, browsers.Seen{ID: sess.keyID, Key: point, Agent: c.agent})
	if err != nil {
		s.log.Warn("trusted browser not recorded", "err", err)
		return
	}
	s.sessions.trust(sess, until)
}

// trustedBrowser is what the page is told of the key of a session; nil for
// a key that goes with its session.
func trustedBrowser(sess *session) *TrustedBrowser {
	if sess.trusted.IsZero() {
		return nil
	}
	return &TrustedBrowser{Key: sess.keyID, Until: sess.trusted.UTC()}
}
