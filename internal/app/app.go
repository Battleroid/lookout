// Package app wires the Lookout HTTP handlers: the public app router and the
// internal listener.
package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/web"
)

// App holds the two handlers cmd/lookout serves, and what they run on.
type App struct {
	router   *web.Router
	internal http.Handler
	db       *db.DB
	accounts *accounts.Service
}

type options struct {
	clock func() time.Time
}

// Option adjusts New.
type Option func(*options)

// WithClock replaces the clock sessions and the setup token use (tests).
func WithClock(now func() time.Time) Option { return func(o *options) { o.clock = now } }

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
	rt := web.NewRouter(log, web.NewCSP(cfg.Origin()), strings.HasPrefix(cfg.Origin(), "https://"),
		web.RouterOptions{Trusted: cfg.TrustedProxies, CSRF: web.NewCSRF(cfg.SecretKey)})
	rt.SetErrorPages(errs)
	acc, err := accounts.New(accounts.Deps{Cfg: cfg, Log: log, DB: d, Render: rd, Errors: errs, Clock: o.clock})
	if err != nil {
		return nil, err
	}
	acc.Register(rt)
	rt.SetAuthenticator(acc)
	rt.Handle(web.Route{Pattern: "GET /{$}", Access: web.AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rd.Page(w, r, http.StatusOK, "home/index", web.View{Path: r.URL.Path})
	})})
	rt.Handle(web.Route{Pattern: "GET /static/", Access: web.AccessPublic, Handler: assets.Handler()})
	rt.Handle(web.Route{Pattern: "/", Access: web.AccessPublic, Handler: http.HandlerFunc(errs.NotFound)})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return &App{router: rt, internal: mux, db: d, accounts: acc}, nil
}

// Run does the app's background work until ctx ends (the accounts service:
// the setup token, session last-seen writes and the sweep).
func (a *App) Run(ctx context.Context) { a.accounts.Run(ctx) }

// Close closes the database. Call it after Run has returned.
func (a *App) Close() error { return a.db.Close() }

// Accounts is the accounts service.
func (a *App) Accounts() *accounts.Service { return a.accounts }

// DB is the app's database.
func (a *App) DB() *db.DB { return a.db }

// Handler is the app router.
func (a *App) Handler() http.Handler { return a.router }

// InternalHandler serves GET /healthz only.
func (a *App) InternalHandler() http.Handler { return a.internal }

// Routes lists the app router's routes.
func (a *App) Routes() []web.Route { return a.router.Routes() }
