// Package app wires the Lookout HTTP handlers: the public app router and the
// internal listener.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/admin"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/invites"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/metrics"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/settings"
	"github.com/Battleroid/lookout/internal/version"
	"github.com/Battleroid/lookout/internal/web"
)

// App holds the two handlers cmd/lookout serves, and what they run on.
type App struct {
	router   *web.Router
	internal http.Handler
	db       *db.DB
	accounts *accounts.Service
	invites  *invites.Service
	queue    *mail.Queue // nil without SMTP
	sources  *Sources
	history  *history.Runner
	changes  *history.Store
	// streams is done once the server starts shutting down; open log tails
	// end with it.
	streams     context.Context
	stopStreams context.CancelFunc
}

type options struct {
	clock func() time.Time
	mail  mail.Sender
	oidc  *http.Client
}

// Option adjusts New.
type Option func(*options)

// WithClock replaces the clock sessions and the setup token use (tests).
func WithClock(now func() time.Time) Option { return func(o *options) { o.clock = now } }

// WithMail replaces the mail sender, bypassing SMTP and the queue (tests).
func WithMail(m mail.Sender) Option { return func(o *options) { o.mail = m } }

// WithOIDCClient replaces the HTTP client used to reach the OIDC provider (tests).
func WithOIDCClient(c *http.Client) Option { return func(o *options) { o.oidc = c } }

// New opens the database, then builds the CSP from cfg's origin, the assets,
// the renderer, the accounts service and the router. Close releases the
// database.
func New(cfg config.Config, log *slog.Logger, opts ...Option) (a *App, err error) {
	var o options
	for _, f := range opts {
		f(&o)
	}
	assets, err := web.NewAssets()
	if err != nil {
		return nil, err
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		return nil, err
	}
	for _, p := range cfg.TrustedProxies {
		if p.Bits() == 0 {
			log.Warn("LOOKOUT_TRUSTED_PROXIES trusts every address; X-Forwarded-For can be spoofed", "prefix", p.String())
			break
		}
	}
	if len(cfg.SecretKey) < 32 {
		return nil, errors.New("app: LOOKOUT_SECRET_KEY must be at least 32 bytes")
	}
	d, err := OpenDB(context.Background(), cfg, log)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = d.Close()
		}
	}()
	errs := &web.ErrorPages{R: rd}
	kinds := make([]string, 0, len(history.Kinds()))
	for _, k := range history.Kinds() {
		kinds = append(kinds, string(k))
	}
	m := metrics.New(metrics.BuildInfo{Version: version.Version, Commit: version.Short()}, inventory.SourceNames(), kinds)
	rt := web.NewRouter(log, web.NewCSP(cfg.Origin()), strings.HasPrefix(cfg.Origin(), "https://"),
		web.RouterOptions{Trusted: cfg.TrustedProxies, CSRF: web.NewCSRF(cfg.SecretKey), Observe: m.ObserveHTTP})
	rt.SetErrorPages(errs)
	var q *mail.Queue
	sender := o.mail
	switch {
	case sender != nil:
	case cfg.MailEnabled():
		q = mail.NewQueue(mail.NewSMTP(cfg.SMTP), log)
		sender = q
	default:
		sender = mail.Disabled{}
	}
	acc, err := accounts.New(accounts.Deps{Cfg: cfg, Log: log, DB: d, Render: rd, Errors: errs, Mail: sender, Clock: o.clock, OIDCClient: o.oidc})
	if err != nil {
		return nil, err
	}
	acc.Register(rt)
	inv := invites.New(invites.Deps{Cfg: cfg, Log: log, DB: d, Render: rd, Errors: errs, Accounts: acc, Mail: sender, Clock: o.clock})
	inv.Register(rt)
	admin.New(admin.Deps{Cfg: cfg, DB: d, Log: log, Render: rd, Errors: errs, Accounts: acc, Invites: inv, Mail: sender}).Register(rt)
	settings.New(settings.Deps{Cfg: cfg, Log: log, Render: rd, Errors: errs, Accounts: acc}).Register(rt)
	rt.SetAuthenticator(acc)
	clock := o.clock
	if clock == nil {
		clock = time.Now
	}
	// Change history: each inventory build is offered to the runner, which
	// diffs and stores it off the refresh goroutine.
	changes := history.NewStore(d, clock, log)
	changes.SetObserver(m)
	hist := history.NewRunner(changes, log)
	// Building the sources makes no network calls; Run starts them.
	src, err := NewSources(cfg, log, func(snap inventory.Snapshot) {
		hist.Offer(snap)
		observeSnapshot(m, snap)
	}, m.ObserveBuild)
	if err != nil {
		return nil, err
	}
	links, err := grafana.New(cfg.Sources.Grafana)
	if err != nil {
		return nil, fmt.Errorf("LOOKOUT_GRAFANA_URL: %w", err)
	}
	streams, stopStreams := context.WithCancel(context.Background())
	pd := pages.Deps{Render: rd, Errors: errs, Inv: src.Inv, Readings: src.Readings, Grafana: links, Logs: src.Logs, History: changes, Shutdown: streams, LogsObs: m}
	// A nil source stays a nil interface: a typed nil pointer would look configured.
	if src.AM != nil {
		pd.Silences = src.AM
	}
	if src.Prom != nil {
		pd.Rules = src.Prom
	}
	rd.SetNav(pages.NavFunc(src.Inv))
	pages.New(pd).Register(rt)
	registerInventoryAPI(rt, src.Inv)
	rt.Handle(web.Route{Pattern: "GET /static/", Access: web.AccessPublic, Handler: assets.Handler()})
	rt.Handle(web.Route{Pattern: "/", Access: web.AccessPublic, Handler: http.HandlerFunc(errs.NotFound)})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("GET /metrics", m.Handler(cfg.MetricsToken))
	return &App{router: rt, internal: mux, db: d, accounts: acc, invites: inv, queue: q, sources: src, history: hist, changes: changes, streams: streams, stopStreams: stopStreams}, nil
}

// Run does the app's background work until ctx ends: the accounts service
// (the setup token, session last-seen writes and the sweep), the sources and
// inventory, the change history runner, and the mail queue, which spends up
// to ten seconds delivering what is left. It returns once all have stopped,
// so Close never closes the database under one of them.
func (a *App) Run(ctx context.Context) {
	// The queue is stopped only after the accounts service has returned, so
	// mail that service sends while shutting down (a late reset notice) is
	// still delivered or drained.
	qctx, stopQueue := context.WithCancel(context.WithoutCancel(ctx))
	defer stopQueue()
	var wg sync.WaitGroup
	if a.queue != nil {
		wg.Add(1)
		go func() { defer wg.Done(); a.queue.Run(qctx) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); a.sources.Run(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); a.history.Run(ctx) }()
	a.accounts.Run(ctx)
	stopQueue()
	wg.Wait()
}

// StopStreams ends the open log tails, so a graceful shutdown doesn't wait
// for them. serve registers it with the app server's RegisterOnShutdown.
func (a *App) StopStreams() { a.stopStreams() }

// Close ends any log tails still open and closes the database. Call it after
// Run has returned.
func (a *App) Close() error {
	a.stopStreams()
	return a.db.Close()
}

// Accounts is the accounts service.
func (a *App) Accounts() *accounts.Service { return a.accounts }

// Invites is the invites service.
func (a *App) Invites() *invites.Service { return a.invites }

// DB is the app's database.
func (a *App) DB() *db.DB { return a.db }

// History is the change history store the runner writes; pages read it.
func (a *App) History() *history.Store { return a.changes }

// Inventory is the inventory the pages read (tests walk its snapshot).
func (a *App) Inventory() *inventory.Inventory { return a.sources.Inv }

// Handler is the app router.
func (a *App) Handler() http.Handler { return a.router }

// InternalHandler serves GET /healthz, and GET /metrics (behind the bearer
// token, if one is set). Neither is ever on the app router.
func (a *App) InternalHandler() http.Handler { return a.internal }

// Routes lists the app router's routes.
func (a *App) Routes() []web.Route { return a.router.Routes() }

// observeSnapshot reports a build's size and each enabled source's state. The
// _unmanaged pseudo-stack is not a stack; its containers still count.
func observeSnapshot(m *metrics.Metrics, snap inventory.Snapshot) {
	stacks, containers := 0, len(snap.Unmanaged)
	for _, st := range snap.Stacks {
		if st.Name != inventory.UnmanagedStack {
			stacks++
			containers += len(st.Containers)
		}
	}
	m.SetInventory(stacks, containers)
	up := map[string]bool{}
	for _, st := range snap.Sources {
		if st.State != inventory.StateDisabled {
			up[st.Name] = st.State == inventory.StateOK
		}
	}
	m.SetSources(up)
}
