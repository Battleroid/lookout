package invites

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/ratelimit"
	"github.com/Battleroid/lookout/internal/web"
)

// Deps are the service's dependencies.
type Deps struct {
	Cfg      config.Config
	Log      *slog.Logger
	DB       *db.DB
	Render   *web.Renderer
	Errors   *web.ErrorPages
	Accounts *accounts.Service
	Mail     mail.Sender      // nil: mail.Disabled{}
	Clock    func() time.Time // nil: time.Now
}

// Service is the invites feature.
type Service struct {
	d     Deps
	store *Store
	lim   *ratelimit.Limiter // redeem requests per client address
}

// New builds the service and wires its store into accounts (the SSO path).
func New(d Deps) *Service {
	if d.Mail == nil {
		d.Mail = mail.Disabled{}
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	s := &Service{d: d, store: NewStore(d.DB, d.Accounts.Store(), d.Clock), lim: ratelimit.New(20, time.Minute, 20)}
	d.Accounts.SetInvites(s.store)
	return s
}

// Store returns the invite store (the admin page reads it).
func (s *Service) Store() *Store { return s.store }

// MailEnabled reports whether invites are mailed. Without mail the admin
// gets the link instead.
func (s *Service) MailEnabled() bool { return s.d.Mail.Enabled() }

// Register adds the routes.
func (s *Service) Register(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /api/admin/invites", Access: web.AccessAdmin, Handler: http.HandlerFunc(s.list)})
	r.Handle(web.Route{Pattern: "POST /api/admin/invites", Access: web.AccessAdmin, Handler: http.HandlerFunc(s.create)})
	r.Handle(web.Route{Pattern: "DELETE /api/admin/invites/{id}", Access: web.AccessAdmin, Handler: http.HandlerFunc(s.revoke)})

	r.Handle(web.Route{Pattern: "GET /invite/{token}", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.page)})
	r.Handle(web.Route{Pattern: "POST /invite/{token}", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.redeem)})
	r.Handle(web.Route{Pattern: "GET /invite/{token}/sso", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.sso)})
}

func (s *Service) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.d.Log.ErrorContext(r.Context(), "invites", "route", r.Pattern, "err", err)
	s.d.Errors.Error(w, r, http.StatusInternalServerError, "internal", "Something went wrong.")
}

// --- admin API --------------------------------------------------------------

// list handles GET /api/admin/invites: {"invites":[...],"mail":bool}.
func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	in, err := s.store.List(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"invites": in, "mail": s.MailEnabled()})
}

// create handles POST /api/admin/invites {"email","role"?:"reader|admin"}. It
// answers 201 {"invite"}. With mail disabled the answer also has the link,
// this once, and the invite's sentAt stays null; with mail enabled the link
// only goes by mail.
func (s *Service) create(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	role := in.Role
	if role == "" {
		role = auth.RoleReader
	}
	if role != auth.RoleReader && role != auth.RoleAdmin {
		s.d.Errors.Error(w, r, http.StatusUnprocessableEntity, "invalid", "Role must be reader or admin.")
		return
	}
	email, err := accounts.NormalizeEmail(strings.TrimSpace(in.Email))
	if err != nil {
		s.d.Errors.Error(w, r, http.StatusUnprocessableEntity, "invalid", "That email address doesn't look right.")
		return
	}
	ctx := r.Context()
	switch _, err := s.d.Accounts.Store().UserByEmail(ctx, email); {
	case err == nil:
		s.d.Errors.Error(w, r, http.StatusConflict, "conflict", "An account here already uses that email address.")
		return
	case !errors.Is(err, accounts.ErrNotFound):
		s.serverError(w, r, err)
		return
	}
	actor := accounts.RequestActor(r)
	inv, token, err := s.store.Create(ctx, email, role, actor)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	link := mail.URL(s.d.Cfg.BaseURL, "/invite/"+token)
	if !s.MailEnabled() {
		web.JSON(w, http.StatusCreated, map[string]any{"invite": inv, "link": link})
		return
	}
	// A refusal is reported here and no invite is kept.
	if err := s.sendInvite(ctx, r, inv, link); err != nil {
		s.d.Log.WarnContext(ctx, "invite mail not sent", "invite", inv.ID, "err", err)
		if derr := s.store.Delete(context.WithoutCancel(ctx), inv.ID); derr != nil {
			s.d.Log.ErrorContext(ctx, "invite not removed after a refused mail", "invite", inv.ID, "err", derr)
		}
		s.d.Errors.Error(w, r, http.StatusBadGateway, "mail_failed", "The invite email could not be sent. Check the mail settings.")
		return
	}
	// The mail is out (the server accepted it), so the invite is live whatever happens next: answer 201.
	if err := s.store.MarkSent(ctx, inv.ID, actor); err != nil {
		s.d.Log.ErrorContext(ctx, "invite sent but not marked", "invite", inv.ID, "err", err)
	} else if fresh, err := s.store.Get(ctx, inv.ID); err != nil {
		s.d.Log.ErrorContext(ctx, "invite sent but not re-read", "invite", inv.ID, "err", err)
	} else {
		inv = fresh
	}
	web.JSON(w, http.StatusCreated, map[string]any{"invite": inv})
}

func (s *Service) sendInvite(ctx context.Context, r *http.Request, inv *Invite, link string) error {
	by := "An admin"
	if p := auth.FromContext(r.Context()); p != nil {
		by = p.Username
	}
	m, err := mail.Render("invite", mail.Data{
		SiteName: accounts.SiteName, BaseURL: s.d.Cfg.BaseURL, Username: by, Link: link,
		Role: inv.Role, Expires: "7 days",
	})
	if err != nil {
		return err
	}
	m.To = []string{inv.Email}
	return mail.SendNow(ctx, s.d.Mail, m)
}

// revoke handles DELETE /api/admin/invites/{id}.
func (s *Service) revoke(w http.ResponseWriter, r *http.Request) {
	switch err := s.store.Revoke(r.Context(), r.PathValue("id"), accounts.RequestActor(r)); {
	case errors.Is(err, ErrNotFound):
		s.d.Errors.Error(w, r, http.StatusNotFound, "not_found", "No such invite.")
	case errors.Is(err, ErrNotPending):
		s.d.Errors.Error(w, r, http.StatusConflict, "conflict", "That invite was already used or revoked.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// --- redeeming --------------------------------------------------------------

const msgGone = "This invite is no longer valid. Ask an admin for a new one."

func (s *Service) allow(w http.ResponseWriter, r *http.Request) bool {
	ok, wait := s.lim.Allow(clientip.LimitKey(clientip.From(r.Context())))
	if !ok {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		s.d.Errors.Error(w, r, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Try again in a minute.")
	}
	return ok
}

func (s *Service) gone(w http.ResponseWriter, r *http.Request) {
	s.d.Errors.Error(w, r, http.StatusGone, "gone", msgGone)
}

// lookup finds the pending invite behind the path's token, or answers.
func (s *Service) lookup(w http.ResponseWriter, r *http.Request) (*Invite, string, bool) {
	if !s.allow(w, r) {
		return nil, "", false
	}
	token := r.PathValue("token")
	inv, err := s.store.Lookup(r.Context(), token)
	switch {
	case errors.Is(err, accounts.ErrInviteInvalid):
		s.gone(w, r)
		return nil, "", false
	case err != nil:
		s.serverError(w, r, err)
		return nil, "", false
	}
	return inv, token, true
}

func (s *Service) form(w http.ResponseWriter, r *http.Request, status int, inv *Invite, token, username, msg string) {
	s.d.Render.Page(w, r, status, "auth/invite", web.View{Title: "You're invited", Path: r.URL.Path, Data: map[string]any{
		"Token": token, "Email": inv.Email, "Role": inv.Role, "Username": username, "Error": msg,
		"SSO": s.d.Accounts.OIDCEnabled(), "SSOName": s.d.Cfg.OIDC.Name,
	}})
}

// page handles GET /invite/{token}.
func (s *Service) page(w http.ResponseWriter, r *http.Request) {
	inv, token, ok := s.lookup(w, r)
	if !ok {
		return
	}
	s.form(w, r, http.StatusOK, inv, token, "", "")
}

// sso handles GET /invite/{token}/sso: it starts the OIDC flow for the invite.
func (s *Service) sso(w http.ResponseWriter, r *http.Request) {
	_, token, ok := s.lookup(w, r)
	if !ok {
		return
	}
	s.d.Accounts.StartInviteSSO(w, r, token)
}

// redeem handles POST /invite/{token} (form username, password): the account
// is made, the invite used and the browser signed in, in one transaction
// and then a session; a refused form leaves the invite unused. The address
// is the invite's, whatever the form says. A password account still sets up
// its second factor, as the policy says, once signed in.
func (s *Service) redeem(w http.ResponseWriter, r *http.Request) {
	inv, token, ok := s.lookup(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	username := strings.TrimSpace(r.PostFormValue("username"))
	fail := func(status int, msg string) { s.form(w, r, status, inv, token, username, msg) }
	if err := accounts.ValidUsername(username); err != nil {
		fail(http.StatusUnprocessableEntity, "Usernames are 1–32 letters, digits, dots, dashes or underscores, starting with a letter or digit.")
		return
	}
	password := r.PostFormValue("password")
	if err := auth.CheckPassword(password); err != nil { // PrepareUser takes an empty password as none
		fail(http.StatusUnprocessableEntity, "Use a password of at least 10 characters.")
		return
	}
	pu, err := accounts.PrepareUser(ctx, accounts.NewUser{
		Username: username, Email: inv.Email, EmailVerified: true, Password: password, Role: inv.Role,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var uid string
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		claim, err := s.store.ClaimTx(ctx, tx, token, s.d.Clock())
		if err != nil {
			return err
		}
		// The address and role come from the claim, not the earlier read.
		if uid, err = s.d.Accounts.Store().CreateUserTx(ctx, tx, pu.ForInvite(claim.Email, claim.Role)); err != nil {
			return err
		}
		if err := s.store.UsedByTx(ctx, tx, claim.ID, uid); err != nil {
			return err
		}
		a := accounts.RequestActor(r)
		a.UserID = uid
		return s.d.Accounts.Store().AuditTx(ctx, tx, a, "invite.redeem", "invite:"+claim.ID, map[string]any{"user": uid, "method": "password"})
	})
	switch {
	case errors.Is(err, accounts.ErrInviteInvalid):
		s.gone(w, r)
		return
	case errors.Is(err, accounts.ErrUsernameTaken):
		fail(http.StatusConflict, "That username is taken. Pick another.")
		return
	case errors.Is(err, accounts.ErrEmailTaken):
		s.d.Errors.Error(w, r, http.StatusConflict, "conflict", "An account here already uses this address. Ask an admin for help.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if err := s.d.Accounts.SignIn(w, r, uid, auth.MethodPassword); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
