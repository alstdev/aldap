package main

// This file: aldap check of the recipients of data of people (SPEC §47.5).
// The configuration file names some of them, the console may have others
// and other places: those are asked of the server that runs, also of one of
// an older version, before an update closes them.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
)

// placesTimeout bounds the questions to the running server.
const placesTimeout = 5 * time.Second

// checkPlaces reports the recipients that get no data. quick is the health
// check of a container: it asks nobody, and what one recipient lacks is a
// warning there, because the server works for all the others.
func checkPlaces(cfg *config.Config, quick bool, res *checkResult) {
	if quick {
		errs, warnings := cfg.PlaceIssues()
		res.Warnings = append(res.Warnings, slices.Concat(errs, warnings)...)
		return
	}
	in, made := cfg.Recipients(), map[string]bool(nil)
	if cfg.ClosesRecipients() && cfg.Store.Enabled() {
		ctx, cancel := context.WithTimeout(context.Background(), placesTimeout)
		defer cancel()
		running, apps, err := runningRecipients(ctx, cfg)
		if err != nil {
			res.Warnings = append(res.Warnings, config.Issue{Path: "web.admin", Msg: "the recipients of data set in the admin panel were not checked: " + err.Error()})
		} else {
			in, made = running, apps
		}
	}
	errs, warnings := cfg.IssuesOf(in)
	for _, list := range [][]config.Issue{errs, warnings} {
		for i := range list {
			if app := strings.TrimPrefix(list[i].Path, "profile."); made[app[:max(strings.LastIndexByte(app, '.'), 0)]] {
				list[i].Msg += "; the application was created in the admin panel: set its place there or with aldapctl app set --data-location"
			}
		}
	}
	res.Errors, res.Warnings = append(res.Errors, errs...), append(res.Warnings, warnings...)
}

// runningRecipients are the recipients of the file with what the console of
// the running server sets over it; made names the applications created
// there.
func runningRecipients(ctx context.Context, cfg *config.Config) (in []config.Recipient, made map[string]bool, err error) {
	var set []api.ConsoleValue
	if err := ipcGet(ctx, cfg.Server.IPCSocket, "/v1/console/values", &set); err != nil && !notThere(err) {
		return nil, nil, err
	}
	values := map[string]string{}
	for _, v := range set {
		if v.Applies && !v.Secret && ofRecipients(v.Key) {
			values[v.Key] = v.Value
		}
	}
	merged, err := cfg.WithConsoleValues(values)
	if err != nil {
		return nil, nil, fmt.Errorf("the values of the admin panel: %w", err)
	}
	in = merged.Recipients()
	apps, err := consoleRecipients(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	made = map[string]bool{}
	for _, a := range apps {
		made[a.Name] = cfg.Profiles[a.Name] == nil
		in = slices.DeleteFunc(in, func(r config.Recipient) bool { return r.Same(&a) })
		in = append(in, a)
	}
	return in, made, nil
}

// ofRecipients reports a key that says who the recipients are and where.
func ofRecipients(key string) bool {
	for _, table := range []string{"events.", "api.token", "privacy.hosting."} {
		if strings.HasPrefix(key, table) {
			return true
		}
	}
	return false
}

// consoleRecipients are the applications created in the console, and those
// of the file whose place the console sets. A server before the places has
// only the first, all without one.
func consoleRecipients(ctx context.Context, cfg *config.Config) ([]config.Recipient, error) {
	var out []config.Recipient
	var of api.Recipients
	err := ipcGet(ctx, cfg.Server.IPCSocket, "/v1/privacy/recipients", &of)
	if err == nil {
		if of.Unread {
			return nil, api.ErrStoreLocked
		}
		for i := range of.Items {
			if r := &of.Items[i]; r.Kind == config.RecipientApp && r.Console {
				out = append(out, r.Recipient)
			}
		}
		return out, nil
	}
	if !notThere(err) {
		return nil, err
	}
	var file struct {
		Profile map[string]any `toml:"profile"`
	}
	if err := ipcGet(ctx, cfg.Server.IPCSocket, "/v1/config", &file); err != nil {
		return nil, err
	}
	var apps []api.ProfileInfo
	if err := ipcGet(ctx, cfg.Server.IPCSocket, "/v1/profiles", &apps); err != nil {
		return nil, err
	}
	for i := range apps {
		if _, ok := file.Profile[apps[i].Name]; !ok {
			out = append(out, config.Recipient{Kind: config.RecipientApp, Name: apps[i].Name, Path: "profile." + apps[i].Name, Problem: config.PlaceMissing})
		}
	}
	return out, nil
}
