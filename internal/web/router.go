package web

import (
	"fmt"
	"log/slog"
	"net/http"
)

// Access is who may use a route. Until sign-in exists (M2), routes declared
// AccessReader or AccessAdmin answer 403 and never run their handler.
type Access int

const (
	accessUnset Access = iota // the zero value: a route must choose
	AccessPublic
	AccessReader
	AccessAdmin
)

// Route is one registered pattern. Pattern is a Go 1.22 ServeMux pattern, for
// example "GET /{$}".
type Route struct {
	Pattern string
	Access  Access
	Handler http.Handler

	Redact         bool // the URL carries a secret; declared for the request log (which never logs paths today)
	PasswordChange bool // reachable while the password must be changed
	MFASetup       bool // reachable while two-factor must be set up
	LargeBody      bool // exempt from the default body limits
}

// Router wraps http.ServeMux. Every route must declare its access. Requests
// pass through the security headers, the request log and recover, outermost
// first.
type Router struct {
	mux     *http.ServeMux
	routes  []Route
	seen    map[string]bool
	handler http.Handler
	// authorize decides whether a request may use a route of the given
	// access. It defaults to allowing only AccessPublic, so AccessReader and
	// AccessAdmin routes answer 403 until milestone 2 installs real sign-in.
	authorize func(*http.Request, Access) bool
	// authn, when set, replaces authorize with the principal-aware decision.
	authn  Authenticator
	errors *ErrorPages
	log    *slog.Logger
}

// NewRouter creates a router that sends csp on every response, and
// Strict-Transport-Security when hsts is set (an https origin). Order,
// outermost first: security headers, request log, recover, static guard, mux. The request
// log wraps recover so a panic is logged with its 500 status.
func NewRouter(log *slog.Logger, csp string, hsts bool) *Router {
	rt := &Router{mux: http.NewServeMux(), seen: map[string]bool{}, authorize: publicOnly, errors: &ErrorPages{}, log: log}
	rt.handler = securityHeaders(csp, hsts, requestLog(log, recoverPanic(log, staticGuard(rt.mux))))
	return rt
}

// Handle registers rt.Handler for rt.Pattern. It panics when the access is
// unset or the pattern is already registered.
func (r *Router) Handle(rt Route) {
	if rt.Access == accessUnset {
		panic(fmt.Sprintf("web: route %q must declare access", rt.Pattern))
	}
	if r.seen[rt.Pattern] {
		panic(fmt.Sprintf("web: route %q registered twice", rt.Pattern))
	}
	r.seen[rt.Pattern] = true
	r.routes = append(r.routes, rt)
	r.mux.HandleFunc(rt.Pattern, func(w http.ResponseWriter, req *http.Request) { r.serve(rt, w, req) })
}

// publicOnly is the default authorizer: deny everything but public routes.
func publicOnly(_ *http.Request, a Access) bool { return a == AccessPublic }

// Routes lists the registered routes, for tests that audit access.
func (r *Router) Routes() []Route { return append([]Route(nil), r.routes...) }

// ServeHTTP implements http.Handler.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.handler.ServeHTTP(w, req) }
