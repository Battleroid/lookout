// Package pages serves the host, stack and container pages: the read-only
// views of the inventory and its readings.
package pages

import (
	"log/slog"
	"net/http"
	"regexp"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/web"
)

// InventoryReader is the inventory as the pages see it.
type InventoryReader interface {
	Snapshot() inventory.Snapshot
}

// Deps are the pages' dependencies.
type Deps struct {
	Log      *slog.Logger
	Render   *web.Renderer
	Errors   *web.ErrorPages
	Inv      InventoryReader
	Readings *readings.Reader // nil when Prometheus is not configured
}

// Pages serves the pages.
type Pages struct{ d Deps }

// New builds the pages.
func New(d Deps) *Pages { return &Pages{d: d} }

// loadingRefresh is how often the loading page reloads itself, in seconds.
const loadingRefresh = 5

// containerNameRE bounds a requested container name.
var containerNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)

// Register adds the pages' routes, all for signed-in readers.
func (p *Pages) Register(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /{$}", Access: web.AccessReader, Handler: http.HandlerFunc(p.host)})
	r.Handle(web.Route{Pattern: "GET /stacks/{name}", Access: web.AccessReader, Handler: http.HandlerFunc(p.stack)})
	r.Handle(web.Route{Pattern: "GET /stacks/{name}/c/{container}", Access: web.AccessReader, Handler: http.HandlerFunc(p.container)})
}

// built returns the snapshot, or answers with the loading page and reports
// false while the first build has not finished.
func (p *Pages) built(w http.ResponseWriter, r *http.Request) (inventory.Snapshot, bool) {
	snap := p.d.Inv.Snapshot()
	if snap.BuiltAt.IsZero() {
		p.d.Render.Page(w, r, http.StatusOK, "pages/loading", web.View{Path: r.URL.Path, Refresh: loadingRefresh})
		return snap, false
	}
	return snap, true
}

func (p *Pages) host(w http.ResponseWriter, r *http.Request) {
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	p.d.Render.Page(w, r, http.StatusOK, "pages/host", web.View{Path: r.URL.Path, Data: HostView(snap, p.d.Readings.Read(r.Context()))})
}

func (p *Pages) stack(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validStack(name) {
		p.d.Errors.NotFound(w, r)
		return
	}
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	sp, found := StackView(snap, p.d.Readings.Read(r.Context()), name)
	if !found {
		p.d.Errors.NotFound(w, r)
		return
	}
	p.d.Render.Page(w, r, http.StatusOK, "pages/stack", web.View{Title: name, Path: r.URL.Path, Data: stackView{
		StackPage: sp, Crumbs: stackCrumbs(name, ""), Down: downSources(snap),
	}})
}

func (p *Pages) container(w http.ResponseWriter, r *http.Request) {
	name, cname := r.PathValue("name"), r.PathValue("container")
	if !validStack(name) || !containerNameRE.MatchString(cname) {
		p.d.Errors.NotFound(w, r)
		return
	}
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	st, found := snap.Stack(name)
	if !found {
		p.d.Errors.NotFound(w, r)
		return
	}
	for _, c := range st.Containers {
		if c.Name == cname {
			p.d.Render.Page(w, r, http.StatusOK, "pages/container", web.View{Title: c.Name, Path: r.URL.Path, Data: containerView{
				Name: c.Name, Crumbs: stackCrumbs(st.Name, c.Name), Down: downSources(snap),
			}})
			return
		}
	}
	p.d.Errors.NotFound(w, r)
}

// validStack accepts a compose stack name or the _unmanaged pseudo-stack.
func validStack(name string) bool {
	return name == inventory.UnmanagedStack || inventory.ValidStackName(name)
}
