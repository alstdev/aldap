package ui

import (
	"time"
)

// monthKeys are the keys of the short month names.
var monthKeys = [...]string{
	"time.month.1", "time.month.2", "time.month.3", "time.month.4", "time.month.5", "time.month.6",
	"time.month.7", "time.month.8", "time.month.9", "time.month.10", "time.month.11", "time.month.12",
}

// Clock writes the time of day, 10:42, in the time zone of the process.
func (c *Catalog) Clock(t time.Time) string { return t.Local().Format("15:04") }

// Day writes a date without the time: "2 Dec", with the year when it is
// not the year of now.
func (c *Catalog) Day(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	month := c.T(monthKeys[t.Month()-1])
	if t.Year() == now.Year() {
		return c.T("time.day", "day", t.Day(), "month", month)
	}
	return c.T("time.day_year", "day", t.Day(), "month", month, "year", t.Format("2006"))
}

// DayYear writes a date with its year always: "31 Dec 2026".
func (c *Catalog) DayYear(t time.Time) string {
	t = t.Local()
	return c.T("time.day_year", "day", t.Day(), "month", c.T(monthKeys[t.Month()-1]), "year", t.Format("2006"))
}

// DayTime writes a moment: "Today, 10:31" or "12 Sep, 09:40".
func (c *Catalog) DayTime(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if sameDay(t, now) {
		return c.T("time.today", "time", c.Clock(t))
	}
	return c.T("time.day_time", "day", c.Day(t, now), "time", c.Clock(t))
}

// ClockOrDay writes the time of day for a moment of today and the date
// with the time for any other day.
func (c *Catalog) ClockOrDay(t, now time.Time) string {
	if sameDay(t.Local(), now.Local()) {
		return c.Clock(t)
	}
	return c.DayTime(t, now)
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

// Ago writes how long ago something happened: "4 minutes ago".
func (c *Catalog) Ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return c.T("time.ago.now")
	case d < time.Hour:
		return c.N("time.ago.minutes", int(d/time.Minute))
	case d < 24*time.Hour:
		return c.N("time.ago.hours", int(d/time.Hour))
	case d < 31*24*time.Hour:
		return c.N("time.ago.days", int(d/(24*time.Hour)))
	case d < 365*24*time.Hour:
		return c.N("time.ago.months", int(d/(30*24*time.Hour)))
	default:
		return c.N("time.ago.years", int(d/(365*24*time.Hour)))
	}
}

// ISO writes a moment for the datetime attribute of a time element.
func ISO(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Span writes a length of time in the largest unit that holds it
// exactly: "30 minutes", "2 hours", "1 day".
func (c *Catalog) Span(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return c.N("time.span.days", int(d/(24*time.Hour)))
	case d >= time.Hour && d%time.Hour == 0:
		return c.N("time.span.hours", int(d/time.Hour))
	}
	return c.N("time.span.minutes", int(d.Round(time.Minute)/time.Minute))
}
