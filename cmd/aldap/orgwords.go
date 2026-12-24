package main

// This file: the words of the organization a new password must not
// contain (SPEC §42.13), collected from the settings in force.

import (
	"net/url"
	"slices"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// productNames are the names of the product itself.
var productNames = []string{"insigno", "aldap"}

// orgWords collects the words of the settings: cfg with the values of the
// console on top. The domains of a person are apart (vault.AccountWords).
func (v *vaultState) orgWords(cfg *config.Config) []vault.OrgWord {
	orgName := cfg.Web.Portal.OrgName
	if page, err := v.twofa.Page(); err == nil {
		orgName = page.OrgName
	}
	host := ""
	if u, err := url.Parse(cfg.Web.Portal.BaseURL); err == nil {
		host = u.Hostname()
	}
	return collectWords(cfg, orgName, v.privacyTerms(cfg).ControllerName, host)
}

func collectWords(cfg *config.Config, orgName, controller, host string) []vault.OrgWord {
	var out []vault.OrgWord
	at := map[string]int{}
	add := func(source string, words []string) {
		for _, w := range words {
			i, ok := at[w]
			if !ok {
				i = len(out)
				at[w] = i
				out = append(out, vault.OrgWord{Word: w})
			}
			if !slices.Contains(out[i].Sources, source) {
				out[i].Sources = append(out[i].Sources, source)
			}
		}
	}
	add(vault.SourceProduct, productNames)
	add(vault.SourceOrgName, config.WordsOf(orgName))
	add(vault.SourceController, config.WordsOf(controller))
	add(vault.SourcePageHost, config.WordsOfHost(host))
	if cfg.Server.Mode == "standalone" {
		add(vault.SourceBaseDN, config.WordsOfRoot(cfg.Directory.Local.BaseDN))
	}
	for _, name := range sortedKeys(cfg.Upstreams) {
		add(vault.SourceBaseDN, config.WordsOfRoot(cfg.Upstreams[name].BaseDN))
	}
	for _, name := range sortedKeys(cfg.Profiles) {
		add(vault.SourceProfile, config.WordsOf(name))
		add(vault.SourceProfile, config.WordsOf(cfg.Profiles[name].Title))
	}
	return out
}

// passwordAccount names an account for a new password, with the mail
// address a directory copy keeps: the password must not contain the words
// of its domain. Nothing is read from the directory for it.
func (d *daemon) passwordAccount(acct dirstate.Account) vault.Account {
	a := vaultAccount(acct)
	a.Mail = d.copiedFrom(d.profiles, a.Key, "mail")
	return a
}

// copiedFrom is the first value of an attribute of the account in the
// directory copies of the profiles.
func (d *daemon) copiedFrom(profiles []*servedProfile, key, name string) string {
	for _, sp := range profiles {
		data, _ := d.copyOf(sp.name)
		for _, a := range vdir.ReplicaUserFields(data, key, []string{name}) {
			if a.Values[0] != "" {
				return a.Values[0]
			}
		}
	}
	return ""
}

// PortalWords implements webapi.Portal.
func (c *controller) PortalWords(key string) []string {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return nil
	}
	words, err := v.pw.AccountWords(c.daemon().passwordAccount(u.acct))
	if err != nil {
		return nil
	}
	return words
}

// wordsView are the words of the organization the settings show.
func wordsView(v *vaultState) (api.OrgWordsSettings, error) {
	out := api.OrgWordsSettings{MaxWords: config.VaultMaxDenyWords, MinLength: config.VaultMinDenyWord, MaxLength: config.VaultMaxDenyWord}
	var err error
	if out.Words, err = v.pw.OrgWords(); err != nil {
		return out, vaultAPIError(err)
	}
	if out.Words == nil {
		out.Words = []vault.OrgWord{}
	}
	return out, nil
}
