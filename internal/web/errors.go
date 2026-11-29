package web

import (
	"net/http"
	"net/url"
)

// ErrorPages answers errors as a page, or as JSON under /api/.
type ErrorPages struct {
	R *Renderer // nil: plain text
}

// Error writes an error response. code is the API error code.
func (e *ErrorPages) Error(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	if IsAPI(r) {
		APIError(w, status, code, msg)
		return
	}
	if e == nil || e.R == nil {
		http.Error(w, msg, status)
		return
	}
	e.R.Page(w, r, status, "core/error", View{
		Title: http.StatusText(status),
		Path:  r.URL.Path,
		Data:  map[string]string{"Title": http.StatusText(status), "Message": msg},
	})
}

// NotFound writes a 404.
func (e *ErrorPages) NotFound(w http.ResponseWriter, r *http.Request) {
	e.Error(w, r, http.StatusNotFound, "not_found", "Nothing lives at this address.")
}

// Forbidden writes a 403.
func (e *ErrorPages) Forbidden(w http.ResponseWriter, r *http.Request) {
	e.Error(w, r, http.StatusForbidden, "forbidden", "You don't have access to this.")
}

// BadRequest writes a 400 with msg.
func (e *ErrorPages) BadRequest(w http.ResponseWriter, r *http.Request, msg string) {
	e.Error(w, r, http.StatusBadRequest, "bad_request", msg)
}

// Unauthenticated sends browsers to sign in and everything else a 401.
func (e *ErrorPages) Unauthenticated(w http.ResponseWriter, r *http.Request) {
	if !IsAPI(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/login?next="+url.QueryEscape(SafeNext(r.URL.RequestURI())), http.StatusSeeOther)
		return
	}
	e.Error(w, r, http.StatusUnauthorized, "unauthenticated", "Sign in first.")
}
