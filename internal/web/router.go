package web

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/Battleroid/lookout/internal/clientip"
)

// Access is who may use a route. Without an Authenticator, routes declared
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

	Redact         bool // the URL carries a secret: the response gets Referrer-Policy: no-referrer, and the request log never records the path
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
	// AccessAdmin routes answer 403 until an Authenticator is set.
	authorize func(*http.Request, Access) bool
	// authn, when set, replaces authorize with the principal-aware decision.
	authn  Authenticator
	errors *ErrorPages
	csrf   *CSRF
	log    *slog.Logger
}

// RouterOptions configures NewRouter.
type RouterOptions struct {
	Trusted []netip.Prefix // proxies whose X-Forwarded-For is believed
	CSRF    *CSRF          // checks session-bound requests; nil refuses them
	// Observe, if set, gets every request once it is answered: the matched
	// route pattern ("other" when none, or the catch-all), the method, the
	// status and the duration. The route comes from the registered patterns,
	// never from the URL.
	Observe func(route, method string, status int, d time.Duration)
}

// NewRouter creates a router that sends csp on every response, and
// Strict-Transport-Security when hsts is set (an https origin). Order,
// outermost first: security headers, client ip, request id, request log,
// recover, static guard, cross-origin protection, mux. The request log wraps
// recover so a panic is logged with its 500 status. The session-bound CSRF
// check needs the principal, so it runs inside the mux, in serve.
func NewRouter(log *slog.Logger, csp string, hsts bool, opts RouterOptions) *Router {
	rt := &Router{mux: http.NewServeMux(), seen: map[string]bool{}, authorize: publicOnly, errors: &ErrorPages{}, csrf: opts.CSRF, log: log}
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.fail(w, r, http.StatusForbidden, "cross_origin", "Cross-origin request refused.")
	}))
	h := cop.Handler(rt.mux)
	h = staticGuard(h)
	h = recoverPanic(log, h)
	h = requestLog(log, opts.Observe, h)
	h = requestID(h)
	h = clientip.Resolver{Trusted: opts.Trusted}.Middleware(h)
	rt.handler = securityHeaders(csp, hsts, h)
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
