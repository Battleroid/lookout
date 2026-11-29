// Package admin serves the admin pages (/admin/users, /admin/audit) and their
// API: roles, disabling, removal, two-factor reset and the test mail. Account
// rules (the last admin, session revocation) live in internal/accounts; this
// package maps them to HTTP and sends the notices.
package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/ids"
	"github.com/Battleroid/lookout/internal/invites"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/ratelimit"
	"github.com/Battleroid/lookout/internal/web"
)

// Deps are the service's dependencies.
type Deps struct {
	Cfg      config.Config
	DB       *db.DB
	Log      *slog.Logger
	Render   *web.Renderer
	Errors   *web.ErrorPages
	Accounts *accounts.Service
	Invites  *invites.Service
	Mail     mail.Sender // nil: mail.Disabled{}
}

// Service is the admin feature.
type Service struct {
	d        Deps
	mailTest *ratelimit.Limiter // test mails per admin
}

// New builds the service.
func New(d Deps) *Service {
	if d.Mail == nil {
		d.Mail = mail.Disabled{}
	}
	return &Service{d: d, mailTest: ratelimit.New(3, time.Minute, 3)}
}

// Register adds the routes. Every one is admin-only.
func (s *Service) Register(r *web.Router) {
	adm := func(pattern string, h http.HandlerFunc) {
		r.Handle(web.Route{Pattern: pattern, Access: web.AccessAdmin, Handler: h})
	}
	adm("GET /admin", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/admin/users", http.StatusSeeOther)
	})
	adm("GET /admin/users", s.usersPage)
	adm("GET /admin/audit", s.auditPage)
	adm("POST /api/admin/users/{id}/role", s.setRole)
	adm("POST /api/admin/users/{id}/status", s.setStatus)
	adm("DELETE /api/admin/users/{id}", s.remove)
	adm("POST /api/admin/users/{id}/reset-mfa", s.resetMFA)
	adm("POST /api/admin/mail/test", s.testMail)
}

func (s *Service) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.d.Log.ErrorContext(r.Context(), "admin", "route", r.Pattern, "err", err)
	s.d.Errors.Error(w, r, http.StatusInternalServerError, "internal", "Something went wrong.")
}

func (s *Service) lastAdmin(w http.ResponseWriter, r *http.Request) {
	s.d.Errors.Error(w, r, http.StatusConflict, "last_admin", "That is the last active admin. Promote someone else first.")
}

// target loads the user named by the path, or answers 404.
func (s *Service) target(w http.ResponseWriter, r *http.Request) (accounts.User, bool) {
	id := r.PathValue("id")
	if !ids.Valid(id) {
		s.d.Errors.NotFound(w, r)
		return accounts.User{}, false
	}
	u, err := s.d.Accounts.Store().UserByID(r.Context(), id)
	switch {
	case errors.Is(err, accounts.ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such user.")
		return u, false
	case err != nil:
		s.serverError(w, r, err)
		return u, false
	}
	return u, true
}

// setRole handles POST /api/admin/users/{id}/role {"role"}. A demotion ends
// the user's sessions (the store does it). The user is told by mail when the
// role changed. Demoting the last active admin, yourself included, is 409
// last_admin.
func (s *Service) setRole(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	if in.Role != auth.RoleAdmin && in.Role != auth.RoleReader {
		s.d.Errors.Error(w, r, http.StatusUnprocessableEntity, "invalid", "Role must be admin or reader.")
		return
	}
	changed, err := s.d.Accounts.Store().SetRoleChanged(r.Context(), u.ID, in.Role, accounts.RequestActor(r))
	switch {
	case errors.Is(err, accounts.ErrLastAdmin):
		s.lastAdmin(w, r)
		return
	case errors.Is(err, accounts.ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such user.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if changed {
		s.d.Accounts.Notify(r.Context(), u, "role_changed", mail.Data{Role: in.Role})
	}
	web.JSON(w, http.StatusOK, map[string]string{"role": in.Role})
}

// isLastAdmin reports whether u is the only active admin, for the self checks.
func (s *Service) isLastAdmin(r *http.Request, u accounts.User) (bool, error) {
	if u.Role != auth.RoleAdmin || !u.Active() {
		return false, nil
	}
	n, err := s.d.Accounts.Store().OtherActiveAdmins(r.Context(), u.ID)
	return n == 0, err
}

// setStatus handles POST /api/admin/users/{id}/status {"status":"active|disabled"}.
// Disabling ends the user's sessions at once (the store does). You can't
// disable yourself.
func (s *Service) setStatus(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	var in struct {
		Status string `json:"status"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	st := s.d.Accounts.Store()
	actor := accounts.RequestActor(r)
	var err error
	switch in.Status {
	case accounts.StatusActive:
		err = st.Enable(r.Context(), u.ID, actor)
	case accounts.StatusDisabled:
		if u.ID == actor.UserID {
			if last, lerr := s.isLastAdmin(r, u); lerr != nil {
				s.serverError(w, r, lerr)
				return
			} else if last {
				s.lastAdmin(w, r)
				return
			}
			s.d.Errors.Error(w, r, http.StatusConflict, "self_disable", "You can't disable your own account.")
			return
		}
		err = st.Disable(r.Context(), u.ID, actor)
	default:
		s.d.Errors.Error(w, r, http.StatusUnprocessableEntity, "invalid", "Status must be active or disabled.")
		return
	}
	switch {
	case errors.Is(err, accounts.ErrLastAdmin):
		s.lastAdmin(w, r)
	case errors.Is(err, accounts.ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such user.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		web.JSON(w, http.StatusOK, map[string]string{"status": in.Status})
	}
}

// remove handles DELETE /api/admin/users/{id}. You can't remove yourself;
// the only admin asking gets 409 last_admin. The user is told by mail once
// the account is gone (the address was read first).
func (s *Service) remove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	actor := accounts.RequestActor(r)
	if u.ID == actor.UserID {
		if last, err := s.isLastAdmin(r, u); err != nil {
			s.serverError(w, r, err)
			return
		} else if last {
			s.lastAdmin(w, r)
			return
		}
		s.d.Errors.Error(w, r, http.StatusConflict, "self_remove", "You can't remove your own account.")
		return
	}
	switch err := s.d.Accounts.Store().Remove(r.Context(), u.ID, actor); {
	case errors.Is(err, accounts.ErrLastAdmin):
		s.lastAdmin(w, r)
		return
	case errors.Is(err, accounts.ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such user.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.d.Accounts.Notify(r.Context(), u, "account_removed", mail.Data{})
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// resetMFA handles POST /api/admin/users/{id}/reset-mfa with the admin's own
// proof (accounts.Proof): the user's factors and sessions go.
func (s *Service) resetMFA(w http.ResponseWriter, r *http.Request) {
	u, ok := s.target(w, r)
	if !ok {
		return
	}
	var pr accounts.Proof
	if !web.DecodeJSON(w, r, &pr) {
		return
	}
	if err := s.d.Accounts.ConfirmOwner(w, r, pr); err != nil {
		var re *accounts.ReauthError
		if errors.As(err, &re) {
			s.d.Errors.Error(w, r, re.Status, "reauth", re.Msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	switch err := s.d.Accounts.Store().ResetMFA(r.Context(), u.ID, accounts.RequestActor(r)); {
	case errors.Is(err, accounts.ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such user.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.d.Accounts.Notify(r.Context(), u, "mfa_changed", mail.Data{IP: clientip.From(r.Context()).String()})
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// testMail handles POST /api/admin/mail/test: a test message to the admin's
// own address, so the mail settings can be checked.
func (s *Service) testMail(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if !s.d.Mail.Enabled() {
		s.d.Errors.Error(w, r, http.StatusConflict, "mail_disabled", "Mail isn't set up: set LOOKOUT_SMTP_HOST.")
		return
	}
	if ok, wait := s.mailTest.Allow(p.UserID); !ok {
		w.Header().Set("Retry-After", "60")
		s.d.Errors.Error(w, r, http.StatusTooManyRequests, "rate_limited", "Too many test mails. Try again in "+wait.Round(time.Second).String()+".")
		return
	}
	u, err := s.d.Accounts.Store().UserByID(r.Context(), p.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if u.Email == "" {
		s.d.Errors.Error(w, r, http.StatusConflict, "no_email", "Your account has no email address to send the test to.")
		return
	}
	m, err := mail.Render("test", mail.Data{SiteName: accounts.SiteName, BaseURL: s.d.Cfg.BaseURL, Username: u.Username})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	m.To = []string{u.Email}
	if err := mail.SendNow(r.Context(), s.d.Mail, m); err != nil {
		s.d.Log.WarnContext(r.Context(), "test mail not sent", "err", err)
		s.d.Errors.Error(w, r, http.StatusBadGateway, "mail_failed", "The test mail could not be sent. Check the mail settings.")
		return
	}
	if err := s.d.Accounts.Store().Audit(r.Context(), accounts.RequestActor(r), "mail.test", "user:"+u.ID, nil); err != nil {
		s.d.Log.WarnContext(r.Context(), "audit write failed", "action", "mail.test", "err", err)
	}
	web.JSON(w, http.StatusOK, map[string]string{"sentTo": u.Email})
}
