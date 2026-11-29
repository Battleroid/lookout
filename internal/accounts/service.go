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
}

// Service is the accounts feature: the Authenticator plus its routes.
type Service struct {
	d        Deps
	store    *Store
	sessions *Sessions
	lim      limits

	setupMu sync.Mutex // serializes writes and removal of the setup token file
}

type limits struct {
	loginIP      *ratelimit.Limiter // attempts per client address
	loginAccount *ratelimit.Limiter // failed attempts per (account, address); unknown names per (name, address)
	setup        *ratelimit.Limiter
	password     *ratelimit.Limiter // current-password checks per signed-in user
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
	return &Service{
		d:        d,
		store:    NewStore(d.DB, d.Clock),
		sessions: NewSessions(d.DB, d.Clock),
		lim: limits{
			loginIP:      ratelimit.New(10, time.Minute, 10),
			loginAccount: ratelimit.New(5, 15*time.Minute, 5),
			setup:        ratelimit.New(10, time.Minute, 10),
			password:     ratelimit.New(5, 15*time.Minute, 5),
		},
	}, nil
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
}

// Run does the background work until ctx ends: it makes the first-run setup
// token, writes batched session last-seen times every minute and sweeps dead
// sessions hourly. On shutdown it flushes once more before returning.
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
		}
	}
}

// Authenticate resolves the session cookie to a principal; nil, nil is
// anonymous. It runs before the CSRF check, so it only reads: no database
// write, no cookie. MustEnrollMFA stays false until the factor check lands.
func (s *Service) Authenticate(r *http.Request) (*auth.Principal, error) {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil //nolint:nilerr // no cookie: anonymous
	}
	p, err := s.sessions.Principal(r.Context(), c.Value)
	if errors.Is(err, ErrNotFound) {
		return nil, nil //nolint:nilerr // a stale or unknown cookie is just anonymous
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// SignIn starts a fresh session for the user in this browser and sets the
// cookie. method is auth.MethodPassword, MethodPasskey or MethodSSO. A session
// the browser already had is ended first, so there is no fixation and no
// stacking. The caller redirects.
func (s *Service) SignIn(w http.ResponseWriter, r *http.Request, userID, method string) error {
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
		return auditTx(ctx, tx, actor, "auth.login", userTarget(u.ID), map[string]any{"method": method}, s.d.Clock())
	})
	if err != nil {
		return err
	}
	s.setSessionCookie(w, raw)
	s.notifySignIn(ctx, u, clientip.From(ctx).String(), method)
	return nil
}

// SiteName is the product name in mail.
const SiteName = "Lookout"

// notify renders template kind for u and hands it to the mail queue. It runs
// after the change is committed and never holds a transaction; a user with no
// email, or mail turned off, gets nothing, and a failure is only logged.
func (s *Service) notify(ctx context.Context, u User, kind string, d mail.Data) {
	if u.Email == "" || !s.d.Mail.Enabled() {
		return
	}
	d.SiteName, d.BaseURL, d.Username = SiteName, s.d.Cfg.BaseURL, u.Username
	if d.When == "" {
		d.When = s.d.Clock().UTC().Format("2006-01-02 15:04 UTC")
	}
	m, err := mail.Render(kind, d)
	if err != nil {
		s.d.Log.ErrorContext(ctx, "accounts: render mail", "kind", kind, "err", err)
		return
	}
	m.To = []string{u.Email}
	if err := s.d.Mail.Send(ctx, m); err != nil {
		s.d.Log.WarnContext(ctx, "accounts: mail not queued", "kind", kind, "err", err)
	}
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
