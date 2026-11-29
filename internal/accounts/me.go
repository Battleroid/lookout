package accounts

// The signed-in user's own account API: email, password and sessions
// (/api/me/*). The two-factor and single sign-on routes are in mfaapi.go and
// ssolink.go.

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/web"
)

func (s *Service) registerMe(r *web.Router) {
	me := func(pattern string, h http.HandlerFunc) {
		r.Handle(web.Route{Pattern: pattern, Access: web.AccessReader, Handler: h})
	}
	me("POST /api/me/password", s.passwordAPI)
	me("POST /api/me/email", s.emailChange)
	me("GET /api/me/sessions", s.sessionList)
	me("DELETE /api/me/sessions", s.sessionRevokeOthers)
	me("DELETE /api/me/sessions/{id}", s.sessionRevoke)
}

// emailChange handles POST /api/me/email {"email", Proof}. The address is
// the way back into the account (password reset), so changing it asks "confirm
// it's you". The pending reset links of the old address die in the same
// transaction. 204.
func (s *Service) emailChange(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil || p.SessionID == "" {
		s.apiError(w, r, http.StatusForbidden, "This needs a browser session.")
		return
	}
	var in struct {
		Proof
		Email string `json:"email"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	before, err := s.store.UserByID(r.Context(), p.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	email, err := NormalizeEmail(strings.TrimSpace(in.Email))
	if err != nil {
		s.apiError(w, r, http.StatusUnprocessableEntity, "That email address doesn't look right.")
		return
	}
	if err := s.ConfirmOwner(w, r, in.Proof); err != nil {
		s.reauthFail(w, r, err)
		return
	}
	switch err := s.store.SetEmail(r.Context(), p.UserID, email, RequestActor(r)); {
	case errors.Is(err, ErrEmailTaken):
		s.apiError(w, r, http.StatusConflict, "That email address is in use.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		// The old address learns of it: whoever took the session may be
		// redirecting the account's reset mail.
		if before.Email != "" && !strings.EqualFold(before.Email, email) {
			s.notify(r.Context(), before, "email_changed", mail.Data{IP: clientip.From(r.Context()).String(), Address: maskEmail(email)})
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// maskEmail shows the first character and the domain: n***@example.com.
func maskEmail(e string) string {
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" {
		return "***"
	}
	r := []rune(local)
	return string(r[:1]) + "***@" + domain
}

// sessionList handles GET /api/me/sessions: {"sessions":[...]}.
func (s *Service) sessionList(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	list, err := s.sessions.List(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"sessions": list})
}

// sessionRevoke handles DELETE /api/me/sessions/{id}: 204; 404 for a session
// that isn't the caller's; 409 for the caller's own (that is signing out).
func (s *Service) sessionRevoke(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	id := strings.ToLower(r.PathValue("id"))
	if id == p.SessionID {
		s.apiError(w, r, http.StatusConflict, "That is this browser's session. Sign out instead.")
		return
	}
	switch err := s.sessions.RevokeOwned(r.Context(), p.UserID, id); {
	case errors.Is(err, ErrNotFound):
		s.apiError(w, r, http.StatusNotFound, "No such session.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		s.auditReq(r.Context(), r, "session.revoke", userTarget(p.UserID), nil)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// sessionRevokeOthers handles DELETE /api/me/sessions: every session but this one. 204.
func (s *Service) sessionRevokeOthers(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	n, err := s.sessions.RevokeOthers(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.auditReq(r.Context(), r, "session.revoke_others", userTarget(p.UserID), map[string]any{"count": n})
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
