// Package settings serves the signed-in user's /settings page: account,
// two-factor, single sign-on and sessions. The changes themselves go through
// the /api/me/* routes in internal/accounts.
package settings

import (
	"log/slog"
	"net/http"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/web"
)

// Deps are the service's dependencies.
type Deps struct {
	Cfg      config.Config
	Render   *web.Renderer
	Errors   *web.ErrorPages
	Accounts *accounts.Service
	Log      *slog.Logger
}

// Service is the settings page.
type Service struct{ d Deps }

// New builds the service.
func New(d Deps) *Service { return &Service{d: d} }

// Register adds GET /settings. It is reachable while two-factor must be set
// up first: that is where it is set up.
func (s *Service) Register(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /settings", Access: web.AccessReader, MFASetup: true, Handler: http.HandlerFunc(s.page)})
}

// SSOView is the single sign-on section.
type SSOView struct {
	Enabled bool
	Name    string
	Linked  *accounts.Identity
}

func (s *Service) page(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	fail := func(err error) {
		s.d.Log.Error("settings", "err", err)
		s.d.Errors.Error(w, r, http.StatusInternalServerError, "internal", "Something went wrong.")
	}
	u, err := s.d.Accounts.Store().UserByID(ctx, p.UserID)
	if err != nil {
		fail(err)
		return
	}
	mfa, err := s.d.Accounts.MFAStatus(ctx, p.UserID)
	if err != nil {
		fail(err)
		return
	}
	ids, err := s.d.Accounts.Store().Identities(ctx, p.UserID)
	if err != nil {
		fail(err)
		return
	}
	factors, err := s.d.Accounts.Store().Factors(ctx, p.UserID)
	if err != nil {
		fail(err)
		return
	}
	sessions, err := s.d.Accounts.Sessions().List(ctx, p.UserID, p.SessionID)
	if err != nil {
		fail(err)
		return
	}
	sso := SSOView{Enabled: s.d.Accounts.OIDCEnabled(), Name: s.d.Cfg.OIDC.Name}
	if sso.Name == "" {
		sso.Name = "single sign-on"
	}
	if len(ids) > 0 {
		sso.Linked = &ids[0]
	}
	s.d.Render.Page(w, r, http.StatusOK, "settings/settings", web.View{Title: "Settings", Path: r.URL.Path, Data: map[string]any{
		"User": u, "Factors": factors, "MFA": mfa, "SSO": sso, "MustEnrollMFA": p.MustEnrollMFA, "Sessions": sessions,
	}})
}
