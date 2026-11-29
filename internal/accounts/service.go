// Package accounts implements user accounts: password sign-in, browser
// sessions, the first-run admin setup and the audit log. Service is the
// request Authenticator.
package accounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/ratelimit"
	"github.com/Battleroid/lookout/internal/web"
)

// SessionCookie is the session cookie's name. The __Host- prefix needs
// Secure, Path=/ and no Domain, and Lookout always sets those.
const SessionCookie = "__Host-lookout_session"

// Deps are the service's dependencies.
type Deps struct {
	Cfg    config.Config
	Log    *slog.Logger
	DB     *db.DB
	Render *web.Renderer
	Errors *web.ErrorPages
	Mail   mail.Sender      // nil: mail.Disabled{}
	Clock  func() time.Time // nil: time.Now; tests move it
	// OIDCClient is the HTTP client for the OIDC provider. Nil uses a client
	// with a 15 second timeout; tests inject one that trusts the stub provider.
	OIDCClient *http.Client
}

// Service is the accounts feature: the Authenticator plus its routes.
type Service struct {
	d        Deps
	store    *Store
	sessions *Sessions
	lim      limits
	oidc     *oidcFlow // nil when SSO is not configured
	invites  Invites   // noInvites until SetInvites

	resetMu      sync.Mutex     // guards resetClosing, the semaphore and resetWG.Add
	resetSem     chan struct{}  // bounds the background password-reset work
	resetWG      sync.WaitGroup // in-flight reset work
	resetClosing bool           // Run is shutting down: no new reset work

	setupMu sync.Mutex // serializes writes and removal of the setup token file

	passkeys bool                      // passkeys work here: BASE_URL names a domain
	totpSeal *auth.Sealer              // seals authenticator-app secrets at rest
	totpAt   atomic.Pointer[time.Time] // tests fix the time codes are checked against
}

type limits struct {
	loginIP      *ratelimit.Limiter // attempts per client address
	loginAccount *ratelimit.Limiter // failed attempts per (typed login, address), whether or not the account exists
	setup        *ratelimit.Limiter
	password     *ratelimit.Limiter // current-password checks per signed-in user
	// mfa: second-factor codes per (account, client address), a budget of
	// its own: a correct password never refills it.
	mfa          *ratelimit.Limiter
	passkeyBegin *ratelimit.Limiter // passkey ceremonies started, per client address
	oidc         *ratelimit.Limiter // SSO starts and callbacks, per client address
	resetIP      *ratelimit.Limiter // password-reset requests, per client address
	resetEmail   *ratelimit.Limiter // password-reset requests, per address typed
}

// New builds the service. Call Register to add its routes.
func New(d Deps) (*Service, error) {
	if d.Clock == nil {
		d.Clock = time.Now
	}
	if d.Mail == nil {
		d.Mail = mail.Disabled{}
	}
	if d.Log == nil || d.DB == nil || d.Render == nil || d.Errors == nil {
		return nil, errors.New("accounts: Log, DB, Render and Errors are required")
	}
	if len(d.Cfg.SecretKey) < 32 {
		return nil, errors.New("accounts: LOOKOUT_SECRET_KEY must be at least 32 bytes")
	}
	svc := &Service{
		d:        d,
		store:    NewStore(d.DB, d.Clock),
		sessions: NewSessions(d.DB, d.Clock),
		totpSeal: auth.NewSealer(totpSealLabel, d.Cfg.SecretKey),
		lim: limits{
			loginIP:      ratelimit.New(10, time.Minute, 10),
			loginAccount: ratelimit.New(5, 15*time.Minute, 5),
			setup:        ratelimit.New(10, time.Minute, 10),
			password:     ratelimit.New(5, 15*time.Minute, 5),
			mfa:          ratelimit.New(5, 15*time.Minute, 5),
			passkeyBegin: ratelimit.New(30, time.Minute, 30),
			oidc:         ratelimit.New(20, time.Minute, 20),
			resetIP:      ratelimit.New(5, 15*time.Minute, 5),
			resetEmail:   ratelimit.New(3, time.Hour, 3),
		},
		invites:  noInvites{},
		resetSem: make(chan struct{}, 4),
	}
	if d.Cfg.OIDCEnabled() {
		var err error
		if svc.oidc, err = newOIDCFlow(d.Cfg, d.OIDCClient, d.Clock); err != nil {
			return nil, err
		}
		if len(d.Cfg.OIDC.AllowedUsers) == 0 {
			d.Log.Info("LOOKOUT_OIDC_ALLOWED_USERS is empty: only invited people can sign in with " + d.Cfg.OIDC.Name)
		}
	}
	svc.passkeys = svc.passkeysAvailable()
	return svc, nil
}

// Store returns the account store.
func (s *Service) Store() *Store { return s.store }

// Sessions returns the session store.
func (s *Service) Sessions() *Sessions { return s.sessions }

// Register adds the accounts routes. There is deliberately no GET /logout:
// signing out is a POST that passes the CSRF check.
func (s *Service) Register(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /login", Access: web.AccessPublic, Handler: http.HandlerFunc(s.loginPage)})
	r.Handle(web.Route{Pattern: "POST /login", Access: web.AccessPublic, Handler: http.HandlerFunc(s.login)})
	r.Handle(web.Route{Pattern: "POST /logout", Access: web.AccessReader, PasswordChange: true, MFASetup: true, Handler: http.HandlerFunc(s.logout)})
	r.Handle(web.Route{Pattern: "GET /setup", Access: web.AccessPublic, Handler: http.HandlerFunc(s.setupPage)})
	r.Handle(web.Route{Pattern: "POST /setup", Access: web.AccessPublic, Handler: http.HandlerFunc(s.setupSubmit)})
	r.Handle(web.Route{Pattern: "GET /password", Access: web.AccessReader, PasswordChange: true, Handler: http.HandlerFunc(s.passwordPage)})
	r.Handle(web.Route{Pattern: "POST /password", Access: web.AccessReader, PasswordChange: true, Handler: http.HandlerFunc(s.passwordSubmit)})
	r.Handle(web.Route{Pattern: "GET /password/forgot", Access: web.AccessPublic, Handler: http.HandlerFunc(s.forgotPage)})
	r.Handle(web.Route{Pattern: "POST /password/forgot", Access: web.AccessPublic, Handler: http.HandlerFunc(s.forgotSubmit)})
	r.Handle(web.Route{Pattern: "GET /password/reset/{token}", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.resetPage)})
	r.Handle(web.Route{Pattern: "POST /password/reset/{token}", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.resetSubmit)})
	s.registerMe(r)
	s.registerMFA(r)
	s.registerSSO(r)
}

// OIDCEnabled reports whether single sign-on is configured.
func (s *Service) OIDCEnabled() bool { return s.oidc != nil }

// Run does the background work until ctx ends: it makes the first-run setup
// token, writes batched session last-seen times every minute and sweeps dead
// sessions and expired sign-in challenges hourly. On shutdown it flushes once more before returning.
func (s *Service) Run(ctx context.Context) {
	if err := s.EnsureSetupToken(ctx); err != nil {
		s.d.Log.Error("setup token", "err", err)
	}
	flush := time.NewTicker(time.Minute)
	sweep := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			s.resetMu.Lock()
			s.resetClosing = true
			s.resetMu.Unlock()
			s.resetWG.Wait() // reset mail still being made
			if err := s.sessions.Flush(context.WithoutCancel(ctx)); err != nil {
				s.d.Log.Warn("session flush", "err", err)
			}
			return
		case <-flush.C:
			if err := s.sessions.Flush(ctx); err != nil {
				s.d.Log.Warn("session flush", "err", err)
			}
		case <-sweep.C:
			if err := s.sessions.Flush(ctx); err != nil {
				s.d.Log.Warn("session flush", "err", err)
			}
			if err := s.sessions.Sweep(ctx); err != nil {
				s.d.Log.Warn("session sweep", "err", err)
			}
			if err := s.sweepChallenges(ctx); err != nil {
				s.d.Log.Warn("challenge sweep", "err", err)
			}
		}
	}
}

// Authenticate resolves the session cookie to a principal; nil, nil is
// anonymous. It runs before the CSRF check, so it only reads: no database
// write, no cookie. MustEnrollMFA is set for a password session of a user
// LOOKOUT_REQUIRE_MFA covers who has no second factor yet; passkey and SSO
// sessions are never held. The factor check is part of the session lookup.
func (s *Service) Authenticate(r *http.Request) (*auth.Principal, error) {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil //nolint:nilerr // no cookie: anonymous
	}
	p, hasFactor, err := s.sessions.lookup(r.Context(), c.Value)
	if errors.Is(err, ErrNotFound) {
		return nil, nil // a stale or unknown cookie is just anonymous
	}
	if err != nil {
		return nil, err
	}
	p.MustEnrollMFA = p.Method == auth.MethodPassword && !hasFactor && s.policyCovers(p.Role)
	return p, nil
}

// SignIn starts a fresh session for the user in this browser and sets the
// cookie. method is auth.MethodPassword, MethodPasskey or MethodSSO. A session
// the browser already had is ended first, so there is no fixation and no
// stacking. The caller redirects.
func (s *Service) SignIn(w http.ResponseWriter, r *http.Request, userID, method string) error {
	return s.signIn(w, r, userID, method, method)
}

// signIn is SignIn with the audit and mail label of the sign-in, which names
// the second step too ("password+totp").
func (s *Service) signIn(w http.ResponseWriter, r *http.Request, userID, method, label string) error {
	switch method {
	case auth.MethodPassword, auth.MethodPasskey, auth.MethodSSO:
	default:
		return fmt.Errorf("accounts: unknown sign-in method %q", method)
	}
	ctx := r.Context()
	u, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return err
	}
	if !u.Active() {
		return errors.New("accounts: account is disabled")
	}
	if c, err := r.Cookie(SessionCookie); err == nil {
		if err := s.sessions.Delete(ctx, c.Value); err != nil {
			return err
		}
	}
	actor := RequestActor(r)
	actor.UserID = u.ID
	var raw string
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if raw, err = s.sessions.Create(ctx, tx, u.ID, actor.IP, r.UserAgent(), method); err != nil {
			return err
		}
		if err := s.store.touchLoginTx(ctx, tx, u.ID); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "auth.login", userTarget(u.ID), map[string]any{"method": label}, s.d.Clock())
	})
	if err != nil {
		return err
	}
	s.setSessionCookie(w, raw)
	s.notifySignIn(ctx, u, clientip.From(ctx).String(), label)
	return nil
}

// SiteName is the product name in mail.
const SiteName = "Lookout"

// notify renders template kind for u and hands it to the mail queue. It runs
// after the change is committed and never holds a transaction; a user with no
// email, or mail turned off, gets nothing, and a failure is only logged.
func (s *Service) notify(ctx context.Context, u User, kind string, d mail.Data) {
	s.sendMail(ctx, u, kind, d)
}

// Notify is notify for other packages (the admin pages): call it after the
// change is committed.
func (s *Service) Notify(ctx context.Context, u User, kind string, d mail.Data) {
	s.sendMail(ctx, u, kind, d)
}

// sendMail is notify that says whether the message was handed to the sender.
func (s *Service) sendMail(ctx context.Context, u User, kind string, d mail.Data) bool {
	if u.Email == "" || !s.d.Mail.Enabled() {
		return false
	}
	d.SiteName, d.BaseURL, d.Username = SiteName, s.d.Cfg.BaseURL, u.Username
	if d.When == "" {
		d.When = s.d.Clock().UTC().Format("2006-01-02 15:04 UTC")
	}
	m, err := mail.Render(kind, d)
	if err != nil {
		s.d.Log.ErrorContext(ctx, "accounts: render mail", "kind", kind, "err", err)
		return false
	}
	m.To = []string{u.Email}
	if err := s.d.Mail.Send(ctx, m); err != nil {
		s.d.Log.WarnContext(ctx, "accounts: mail not queued", "kind", kind, "err", err)
		return false
	}
	return true
}

// notifySignIn tells the user about a new sign-in.
func (s *Service) notifySignIn(ctx context.Context, u User, ip, method string) {
	s.notify(ctx, u, "new_signin", mail.Data{
		IP: ip, Method: method, Link: mail.URL(s.d.Cfg.BaseURL, "/password"),
	})
}

func (s *Service) setSessionCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: raw, Path: "/", MaxAge: int(SessionAbsolute.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// allow takes a token from l for the client address.
func (s *Service) allow(l *ratelimit.Limiter, r *http.Request) (bool, time.Duration) {
	return l.Allow(clientip.LimitKey(clientip.From(r.Context())))
}

func (s *Service) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
	s.d.Errors.Error(w, r, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Try again in "+humanWait(wait)+".")
}

// auditReq writes an audit entry for the request's actor; a failure is only
// logged, as the action it records has already happened or been refused.
func (s *Service) auditReq(ctx context.Context, r *http.Request, action, target string, details map[string]any) {
	if err := s.store.Audit(ctx, RequestActor(r), action, target, details); err != nil {
		s.d.Log.WarnContext(ctx, "audit write failed", "action", action, "err", err)
	}
}

// apiError answers an /api/ request with the API's error shape.
func (s *Service) apiError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.d.Errors.Error(w, r, status, apiErrorCode(status), msg)
}

// apiErrorCode is the API error code for an HTTP status.
func apiErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnprocessableEntity:
		return "invalid"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusServiceUnavailable:
		return "unavailable"
	}
	return "internal"
}

func (s *Service) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.d.Log.ErrorContext(r.Context(), "accounts", "route", r.Pattern, "err", err)
	s.d.Errors.Error(w, r, http.StatusInternalServerError, "internal", "Something went wrong.")
}

// redirect sends the browser to a same-origin path; to is checked again here.
func redirect(w http.ResponseWriter, r *http.Request, to string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, web.SafeNext(to), http.StatusSeeOther) // #nosec G710 -- web.SafeNext keeps it a relative path
}

func humanWait(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes())+1)
	default:
		return "an hour"
	}
}

func (s *Service) setupTokenPath() string { return filepath.Join(s.d.Cfg.DataDir, setupTokenFile) }
