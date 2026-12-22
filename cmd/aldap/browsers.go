package main

import (
	"time"

	"aldap/internal/browsers"
	"aldap/internal/config"
	"aldap/internal/privacy"
)

// configureBrowsers follows [trusted_browsers] of cfg.
func (v *vaultState) configureBrowsers(cfg *config.Config) {
	t := cfg.Trusted
	v.browsers.Configure(browsers.Settings{Portal: t.Portal, Console: t.Console, Max: t.MaxPerAccount, Idle: time.Duration(t.Idle)})
}

// pruneBrowsers removes the browsers without a sign-in for
// [trusted_browsers] idle (a task of the pass of deletion).
func (v *vaultState) pruneBrowsers(time.Time) (int, error) { return v.browsers.Prune() }

// KnowsBrowsers implements webapi.Privacy.
func (c *controller) KnowsBrowsers(key string, days int) (bool, error) {
	p, err := c.privacyService()
	if err != nil {
		return false, err
	}
	ok, err := p.KnowsBrowsers(key, days)
	return ok, privacyAPIError(err)
}

// copyBrowsers reads the trusted browsers of the account key for the copy
// of its data (SPEC §39.10).
func (v *vaultState) copyBrowsers(key string, out *privacy.CopyData) error {
	lists, err := v.browsers.List(key)
	if err != nil {
		return err
	}
	out.BrowserDays = v.browsers.Settings().IdleDays()
	for place, page := range map[string]string{browsers.PlacePortal: privacy.SigninPagePortal, browsers.PlaceConsole: privacy.SigninPageConsole} {
		for _, b := range lists[place] {
			out.Browsers = append(out.Browsers, privacy.CopyBrowser{Page: page, Kind: b.Kind, System: b.System, Added: b.Added, Used: b.Used, Days: b.DayTimes()})
		}
	}
	return nil
}
