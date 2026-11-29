package web

import (
	"net/http"
	"reflect"

	"github.com/Battleroid/lookout/internal/auth"
)

// Authenticator resolves the request's session to a principal. A nil
// principal with a nil error is an anonymous request.
type Authenticator interface {
	Authenticate(r *http.Request) (*auth.Principal, error)
}

// SetAuthenticator replaces the deny-by-default access decision with the
// principal-aware one.
// A typed nil pointer counts as no authenticator.
func (r *Router) SetAuthenticator(a Authenticator) {
	if a != nil {
		if v := reflect.ValueOf(a); v.Kind() == reflect.Pointer && v.IsNil() {
			a = nil
		}
	}
	r.authn = a
}

// SetErrorPages sets how the router renders its own errors.
func (r *Router) SetErrorPages(e *ErrorPages) { r.errors = e }

// fail answers an error as the error pages do.
func (r *Router) fail(w http.ResponseWriter, req *http.Request, status int, code, msg string) {
	r.errors.Error(w, req, status, code, msg)
}

// gate redirects pages to path, or answers APIs a 403 with code.
func (r *Router) gate(w http.ResponseWriter, req *http.Request, path, code, msg string) {
	if IsAPI(req) {
		r.fail(w, req, http.StatusForbidden, code, msg)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, req, path, http.StatusSeeOther)
}

// serve runs the access decision for one route, then its handler.
func (r *Router) serve(route Route, w http.ResponseWriter, req *http.Request) {
	if route.Redact { // the URL carries a secret: never leak it in a Referer
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	// Body limits come first, on every route: anything that reads the body
	// (a CSRF check reading the csrf form field, say) must come after this,
	// or it would parse an anonymous, unbounded multipart upload.
	if !r.limitBody(route, w, req) {
		return
	}
	if r.authn == nil {
		if !r.authorize(req, route.Access) {
			r.errors.Forbidden(w, req)
			return
		}
		route.Handler.ServeHTTP(w, req)
		return
	}
	p, err := r.authn.Authenticate(req)
	if err != nil {
		r.log.ErrorContext(req.Context(), "authenticate", "err", err)
		if route.Access != AccessPublic {
			r.fail(w, req, http.StatusInternalServerError, "internal", "Something went wrong.")
			return
		}
		p = nil
	}
	if p != nil {
		req = req.WithContext(withCSRFToken(auth.WithPrincipal(req.Context(), p), r.csrfToken(p)))
		// Every route, public ones included: a session makes the request
		// ambient authority, so an unsafe method must prove it came from a page.
		if unsafeMethod(req.Method) && !r.csrfOK(p, req) {
			r.fail(w, req, http.StatusForbidden, "csrf", "Your session could not be verified. Reload the page and try again.")
			return
		}
	}
	if route.Access != AccessPublic {
		switch {
		case p == nil:
			r.errors.Unauthenticated(w, req)
			return
		case p.MustChangePassword && !route.PasswordChange:
			r.gate(w, req, "/password", "password_change_required", "Change your password first.")
			return
		case p.MustEnrollMFA && !route.MFASetup && (!route.PasswordChange || !p.MustChangePassword):
			r.gate(w, req, "/settings#2fa", "mfa_required", "Set up two-factor sign-in first.")
			return
		case route.Access == AccessAdmin && !p.IsAdmin():
			r.errors.Forbidden(w, req)
			return
		}
	}
	route.Handler.ServeHTTP(w, req)
}

func (r *Router) csrfToken(p *auth.Principal) string {
	if r.csrf == nil {
		return ""
	}
	return r.csrf.Token(p.SessionID)
}

// csrfOK reports whether the request carries the session's token. Without a
// CSRF key configured nothing can be verified, so it fails closed.
func (r *Router) csrfOK(p *auth.Principal, req *http.Request) bool {
	return r.csrf != nil && r.csrf.Valid(p.SessionID, requestToken(req))
}
