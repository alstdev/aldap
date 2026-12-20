package main

// This file: the permission of the server for the admin console (SPEC
// §33.3, §33.4). The requests live in the web API of the core; the IPC
// socket answers them through the controller, and the view of level 3
// comes from the configuration in force.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/webapi"
)

// webRequests returns the web API that holds the requests; without the
// web API there are none.
func (c *controller) webRequests() (*webapi.Server, error) {
	if w := c.daemon().state.web.Load(); w != nil {
		return w, nil
	}
	return nil, fmt.Errorf("the web API is not configured: %w", api.ErrNotFound)
}

// ServerRequests implements api.ServerRequests.
func (c *controller) ServerRequests() []api.ServerRequest {
	w, err := c.webRequests()
	if err != nil {
		return nil
	}
	return w.ServerRequests()
}

// ServerRequest implements api.ServerRequests.
func (c *controller) ServerRequest(code string) (api.ServerRequest, error) {
	w, err := c.webRequests()
	if err != nil {
		return api.ServerRequest{}, err
	}
	return w.ServerRequest(code)
}

// ApproveRequest implements api.ServerRequests.
func (c *controller) ApproveRequest(ctx context.Context, code string, d time.Duration, by string) (api.ServerRequest, error) {
	w, err := c.webRequests()
	if err != nil {
		return api.ServerRequest{}, err
	}
	return w.ApproveRequest(ctx, code, d, by)
}

// RejectRequest implements api.ServerRequests.
func (c *controller) RejectRequest(code, by string) error {
	w, err := c.webRequests()
	if err != nil {
		return err
	}
	return w.RejectRequest(code, by)
}

// RevokePermit implements api.ServerRequests.
func (c *controller) RevokePermit(code, by string) error {
	w, err := c.webRequests()
	if err != nil {
		return err
	}
	return w.RevokePermit(code, by)
}

// RevokeAll implements api.ServerRequests.
func (c *controller) RevokeAll(by string) int {
	w, err := c.webRequests()
	if err != nil {
		return 0
	}
	return w.RevokeAll(by)
}

// ConfigView implements webapi.Panel: every key of the configuration in
// force with its origin and the findings of the check aldap check makes
// (SPEC §33.3, §33.10). A secret shows only whether it is set.
func (c *controller) ConfigView() (webapi.ConfigView, error) {
	d := c.daemon()
	cfg, file := d.cfg, d.fileConfig()
	rep := config.Validator{Secrets: c.o.Secrets}.Validate(cfg)
	keys := cfg.ViewAll()
	for i := range keys {
		key, _, _ := strings.Cut(keys[i].Key, "[")
		if _, err := file.ConsoleKey(key); err == nil {
			keys[i].Edit = key
		}
	}
	return webapi.ConfigView{Keys: keys, Errors: rep.Errors, Warnings: rep.Warnings}, nil
}
