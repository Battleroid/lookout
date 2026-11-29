// Package app wires the Lookout HTTP handlers: the public app router and the
// internal listener.
package app

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/web"
)

// App holds the two handlers cmd/lookout serves.
type App struct {
	router   *web.Router
	internal http.Handler
}

// New builds the CSP from cfg's origin, the assets, the renderer and the router.
func New(cfg config.Config, log *slog.Logger) (*App, error) {
	assets, err := web.NewAssets()
	if err != nil {
		return nil, err
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		return nil, err
	}
	rt := web.NewRouter(log, web.NewCSP(cfg.Origin()), strings.HasPrefix(cfg.Origin(), "https://"))
	rt.Handle(web.Route{Pattern: "GET /{$}", Access: web.AccessPublic, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rd.Page(w, http.StatusOK, "home/index", web.View{Path: r.URL.Path})
	})})
	rt.Handle(web.Route{Pattern: "GET /static/", Access: web.AccessPublic, Handler: assets.Handler()})
	rt.Handle(web.Route{Pattern: "/", Access: web.AccessPublic, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rd.Page(w, http.StatusNotFound, "core/notfound", web.View{Title: "Not found", Path: r.URL.Path})
	})})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return &App{router: rt, internal: mux}, nil
}

// Handler is the app router.
func (a *App) Handler() http.Handler { return a.router }

// InternalHandler serves GET /healthz only.
func (a *App) InternalHandler() http.Handler { return a.internal }

// Routes lists the app router's routes.
func (a *App) Routes() []web.Route { return a.router.Routes() }
