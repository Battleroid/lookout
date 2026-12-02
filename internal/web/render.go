package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/version"
)

//go:embed all:templates
var templateFS embed.FS

// View is what a handler passes to Renderer.Page.
type View struct {
	Title string // <title> prefix; empty shows only the site name
	Path  string // the request path, for aria-current in the navigation
	// Refresh, when above zero, asks the browser to reload the page after that
	// many seconds (the loading page).
	Refresh int
	Data    any
}

// pageData is what templates see: the View's fields plus the request's
// principal (nil when signed out), its CSRF token, the site name, and whether
// the page uses the centred auth layout.
type pageData struct {
	View
	P    *auth.Principal
	CSRF string
	Site string
	Auth bool
	// Full says the page is an AppShell page for a full principal: signed
	// in, with no password change or two-factor setup still owed. Only then
	// does it show the firing count and the command palette; the gate would
	// refuse a gated session's /api/search anyway.
	Full bool
	// Nav is the navigation's live numbers; the zero Nav unless Full.
	Nav Nav
}

// Nav is what the main navigation shows besides its links. Firing is the
// number of firing alerts; the Alerts item shows it when above zero.
type Nav struct{ Firing int }

// Renderer executes page templates.
type Renderer struct {
	pages  map[string]*template.Template
	assets *Assets
	log    *slog.Logger
	nav    func() Nav
}

// SetNav sets the function Page calls for the navigation's numbers, only for
// AppShell pages with a principal. Call it once, before serving.
func (rd *Renderer) SetNav(f func() Nav) { rd.nav = f }

// NewRenderer parses every template. templates/_layout holds the document and
// its frame; every other templates/<feature>/<page>.html is a page, named
// "<feature>/<page>", that defines "content".
func NewRenderer(a *Assets, log *slog.Logger) (*Renderer, error) {
	sub, err := fs.Sub(templateFS, "templates")
	if err != nil {
		return nil, err
	}
	rd := &Renderer{pages: map[string]*template.Template{}, assets: a, log: log}
	base, err := template.New("").Funcs(rd.funcs()).ParseFS(sub, "_layout/*.html", "pages/_partials.html")
	if err != nil {
		return nil, fmt.Errorf("parse _layout: %w", err)
	}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") || strings.HasPrefix(path.Base(p), "_") || strings.HasPrefix(p, "_") {
			return err
		}
		t, err := base.Clone()
		if err != nil {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		if err != nil {
			return err
		}
		if _, err := t.New(p).Parse(string(b)); err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		rd.pages[strings.TrimSuffix(p, ".html")] = t
		return nil
	})
	return rd, err
}

// Page renders a full page, reading the principal and CSRF token from r. Pages
// under auth/ and core/ use the centred auth layout; the rest use the AppShell.
// A render failure (an unknown page or asset) is a plain 500 and nothing
// partial is sent.
func (rd *Renderer) Page(w http.ResponseWriter, r *http.Request, status int, page string, v View) {
	t, ok := rd.pages[page]
	if !ok {
		rd.log.Error("render: unknown page", "page", page)
		http.Error(w, "template missing: "+page, http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	d := pageData{
		View: v,
		P:    auth.FromContext(r.Context()),
		CSRF: csrfTokenFrom(r.Context()),
		Site: "Lookout",
		Auth: strings.HasPrefix(page, "auth/") || strings.HasPrefix(page, "core/"),
	}
	d.Full = d.P != nil && !d.Auth && !d.P.MustEnrollMFA && !d.P.MustChangePassword
	if rd.nav != nil && d.Full {
		d.Nav = rd.nav()
	}
	if err := t.ExecuteTemplate(&buf, "base", d); err != nil {
		rd.log.Error("render failed", "page", page, "err", err)
		http.Error(w, "render failed", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (rd *Renderer) funcs() template.FuncMap {
	return template.FuncMap{
		"asset":   func(p string) (string, error) { return rd.assets.URL(p) },
		"version": func() string { return version.Version },
		// date shows a time in UTC; the machine-readable form goes in datetime=.
		"date":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"iso":    func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"commit": version.Short,
		// bytes, pct, cores and num show a reading, or "—" when it is missing
		// or not finite. Each takes a float64, a *float64 or a readings.Series.
		"bytes": formatBytes,
		"pct":   formatPct,
		"cores": formatCores,
		"num":   formatNum,
		// spark and sparkArea give the d= of a sparkline's line and its fill,
		// or "" when the series has fewer than two finite points.
		"spark":     func(v any, w, h float64) string { return SparkPath(seriesPoints(v), w, h) },
		"sparkArea": func(v any, w, h float64) string { return SparkArea(seriesPoints(v), w, h) },
		// dict builds the map a partial takes more than one value in.
		"dict": dict,
	}
}

// dict pairs its arguments as key, value, key, value. A key that is not a
// string, or a missing last value, is an error the render reports.
func dict(kv ...any) (map[string]any, error) {
	if len(kv)%2 != 0 {
		return nil, errors.New("dict: odd number of arguments")
	}
	m := make(map[string]any, len(kv)/2)
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			return nil, fmt.Errorf("dict: key %d is not a string", i/2)
		}
		m[k] = kv[i+1]
	}
	return m, nil
}
