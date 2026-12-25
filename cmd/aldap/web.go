package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"aldap/internal/config"
	"aldap/internal/migrate"
	"aldap/internal/tlsutil"
	"aldap/internal/webapi"
)

// webRuntime is the API of the core for the web containers ([web], SPEC
// §20.2). Like the API it outlives reloads: the sessions live in it.
type webRuntime struct {
	srv    *webapi.Server
	tls    *liveTLS
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// listen is the transport the listener was opened with.
	listen webListen
	// addr is the bound address ("" without a listener).
	addr string
}

// webListen are the [web] keys that need a restart to change.
type webListen struct {
	Listen string
	TLS    config.WebTLS
}

func webListenOf(cfg *config.Config) webListen {
	return webListen{Listen: cfg.Web.Listen, TLS: cfg.Web.TLS}
}

// startWeb configures the web API and opens its listener when [web]
// listen is set. The emergency administrator needs neither the store nor
// an upstream; the sign-in counters go to the store when there is one.
func startWeb(ctx context.Context, d *daemon, ctl *controller) (*webRuntime, error) {
	st := d.state
	o := webapi.Options{Mode: d.cfg.Server.Mode, Version: version, Directory: ctl, Panel: ctl, Drafts: ctl, Portal: ctl, Events: st, Logger: d.log, Now: d.opts.WebNow}
	if st.vault != nil {
		o.Store = true
		o.Counters = st.vault.st
		o.Activity = st.vault.touch
		o.Browsers = st.vault.browsers
		o.Privacy, o.PrivacyOn = ctl, st.vault.sectionOn
		if st.vault.dir != nil {
			// Only server.mode = standalone has the own directory: elsewhere
			// the calls of its pages answer 404.
			o.Own = st.vault.dir
			o.Importer = st.vault.importer(func() *migrate.Source { return ctl.daemon().migrationSource() })
			o.ImportSource = func() *webapi.ImportSource { return ctl.daemon().importSource() }
			o.MovedPasswords = ctl.movedPasswords
			o.SetCapture = ctl.setCapture
		}
	}
	rt := &webRuntime{listen: webListenOf(d.cfg), srv: webapi.New(o)}
	if err := rt.srv.Configure(d.cfg.Web, d.cfg.Ratelimit, d.cfg.TOTP, d.opts.Secrets); err != nil {
		return nil, err
	}
	st.web.Store(rt.srv)
	ctx, rt.cancel = context.WithCancel(ctx)
	if d.cfg.Web.Listen == "" {
		return rt, nil
	}
	tlsCfg, err := rt.buildTLS(d)
	if err != nil {
		rt.stop()
		return nil, err
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", d.cfg.Web.Listen)
	if err != nil {
		rt.stop()
		return nil, fmt.Errorf("web.listen: %w", err)
	}
	rt.addr = ln.Addr().String()
	if err := rt.srv.Serve(ln, tlsCfg); err != nil {
		rt.stop()
		return nil, fmt.Errorf("web.listen: %w", err)
	}
	if rt.tls != nil {
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			d.certLoop(ctx, rt.tls)
		}()
	}
	return rt, nil
}

// buildTLS returns the TLS configuration of the web listener: the
// built-in CA (tls.builtin) or an external pair. There is no mode
// without TLS.
func (rt *webRuntime) buildTLS(d *daemon) (*tls.Config, error) {
	o, on := rt.tlsOptions(d)
	if !on {
		return nil, errors.New("web.tls: TLS is mandatory for the web listener")
	}
	l := &liveTLS{name: "web", log: d.log}
	if err := l.load(o); err != nil {
		return nil, fmt.Errorf("web.tls: %w", err)
	}
	rt.tls = l
	return l.config(), nil
}

// tlsOptions are the options of the certificate of the web listener with
// the paths it was opened with; false without TLS.
func (rt *webRuntime) tlsOptions(d *daemon) (tlsutil.Options, bool) {
	w := rt.listen
	o := tlsutil.Options{Profile: "web", KeyType: tlsutil.KeyType(d.cfg.TLS.KeyType), MinVersion: d.cfg.TLS.MinVersion, ClientAuth: "none",
		AutoRenewBefore: d.cfg.TLS.AutoRenewBefore.D(), ExpiryAlertBefore: d.cfg.TLS.ExpiryAlertBefore.D(), NoPersist: true, Metrics: d.state.metrics, Logger: d.log, Events: d.events}
	switch {
	case w.TLS.Builtin:
		o.Mode, o.CADir, o.AutoInit = "builtin-ca", d.cfg.TLS.CADir, d.cfg.TLS.AutoInit
		o.SANs = certSANs([]string{w.Listen}, d.cfg.TLS.SAN, d.hostname())
	case w.TLS.Cert != "":
		o.Mode, o.Cert, o.Key = "external", w.TLS.Cert, w.TLS.Key
	default:
		return o, false
	}
	return o, true
}

// reconfigure applies the reloaded web clients, the emergency
// administrator, the session lifetimes and the sign-in limits, and reads
// the files of the certificate again; a change of the listener needs a
// restart.
func (rt *webRuntime) reconfigure(d *daemon) {
	if err := rt.srv.Configure(d.cfg.Web, d.cfg.Ratelimit, d.cfg.TOTP, d.opts.Secrets); err != nil {
		d.log.Error("web clients and administrators not reloaded, keeping the previous ones", "err", err)
	}
	if rt.tls != nil {
		o, _ := rt.tlsOptions(d)
		if err := rt.tls.load(o); err != nil {
			d.log.Error("web certificate not loaded again, the previous one stays in force", "err", err)
		}
	}
	if webListenOf(d.cfg) != rt.listen {
		d.log.Warn("web listen or tls changed: takes effect after a restart")
	}
}

func (rt *webRuntime) stop() {
	if rt.cancel != nil {
		rt.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rt.srv.Shutdown(ctx)
	rt.wg.Wait()
}
