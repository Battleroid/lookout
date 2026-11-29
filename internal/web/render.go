package web

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/Battleroid/lookout/internal/version"
)

//go:embed all:templates
var templateFS embed.FS

// View is what a handler passes to Renderer.Page.
type View struct {
	Title string // <title> prefix; empty shows only the site name
	Path  string // the request path, for aria-current in the navigation
	Data  any
}

// Renderer executes page templates.
type Renderer struct {
	pages  map[string]*template.Template
	assets *Assets
	log    *slog.Logger
}

// NewRenderer parses every template. templates/_layout holds the document and
// its frame; every other templates/<feature>/<page>.html is a page, named
// "<feature>/<page>", that defines "content".
func NewRenderer(a *Assets, log *slog.Logger) (*Renderer, error) {
	sub, err := fs.Sub(templateFS, "templates")
	if err != nil {
		return nil, err
	}
	rd := &Renderer{pages: map[string]*template.Template{}, assets: a, log: log}
	base, err := template.New("").Funcs(rd.funcs()).ParseFS(sub, "_layout/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse _layout: %w", err)
	}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") || strings.HasPrefix(p, "_") {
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

// Page renders a full page. A render failure (an unknown page or asset) is a
// plain 500 and nothing partial is sent.
func (rd *Renderer) Page(w http.ResponseWriter, status int, page string, v View) {
	t, ok := rd.pages[page]
	if !ok {
		rd.log.Error("render: unknown page", "page", page)
		http.Error(w, "template missing: "+page, http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "base", v); err != nil {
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
		"commit":  version.Short,
	}
}
