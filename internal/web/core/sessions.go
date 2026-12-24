package core

import "time"

// OpenSession is a session of the signed-in person in this application
// (SPEC §42.14).
type OpenSession struct {
	// ID names the session in PortalSessionsEnd and AdminSessionsEnd; the
	// session of this browser has none.
	ID      string `json:"id,omitempty"`
	Current bool   `json:"current,omitempty"`
	// Address is the address of the last action.
	Address string `json:"address"`
	// Browser and System are codes of package useragent.
	Browser string    `json:"browser"`
	System  string    `json:"system"`
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"`
}

// sessionsEnd names the sessions to end: one, or all the others.
type sessionsEnd struct {
	Session string `json:"session,omitempty"`
	Others  bool   `json:"others,omitempty"`
}

func endOf(session string) sessionsEnd {
	return sessionsEnd{Session: session, Others: session == ""}
}
