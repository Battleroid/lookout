package accounts

// Linking and unlinking an SSO account from the account page. A signed-in
// user proves it is them (ConfirmOwner: the password and a second factor, or a
// recent sign-in for an account with no password), goes to the provider with a
// "link" state, and the callback attaches the identity to their own account.
// An identity that already belongs to someone else is refused, never moved,
// and the provider username must be allowlisted like at any SSO sign-in.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/web"
)

const intentLink = "link"

func (s *Service) registerSSO(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /login/sso", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.oidcStart)})
	r.Handle(web.Route{Pattern: "GET /login/sso/callback", Access: web.AccessPublic, Redact: true, Handler: http.HandlerFunc(s.oidcCallback)})
	r.Handle(web.Route{Pattern: "POST /api/me/sso/link", Access: web.AccessReader, Handler: http.HandlerFunc(s.ssoLinkStart)})
	r.Handle(web.Route{Pattern: "POST /api/me/sso/unlink", Access: web.AccessReader, Handler: http.HandlerFunc(s.ssoUnlink)})
}

// ssoUserProof loads the signed-in browser session's user and checks the
// request's Proof with ConfirmOwner. The body is {"current"?,"code"?,
// "passkey"?,"provider"?}; provider is only read by unlink.
func (s *Service) ssoUserProof(w http.ResponseWriter, r *http.Request) (User, *auth.Principal, string, bool) {
	p := auth.FromContext(r.Context())
	if p == nil || p.SessionID == "" {
		s.apiError(w, r, http.StatusForbidden, "This needs a browser session.")
		return User{}, nil, "", false
	}
	var in struct {
		Proof
		Provider string `json:"provider"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return User{}, nil, "", false
	}
	u, err := s.store.UserByID(r.Context(), p.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return User{}, nil, "", false
	}
	if err := s.ConfirmOwner(w, r, in.Proof); err != nil {
		s.reauthFail(w, r, err)
		return User{}, nil, "", false
	}
	return u, p, in.Provider, true
}

// ssoLinkStart handles POST /api/me/sso/link with a Proof: it answers
// {"url"}, the provider's authorize URL, and sets the state cookie with the
// link intent bound to this user and session. The browser goes there next.
func (s *Service) ssoLinkStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		s.apiError(w, r, http.StatusNotFound, "Single sign-on isn't set up on this server.")
		return
	}
	if ok, wait := s.allow(s.lim.oidc, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	u, p, _, ok := s.ssoUserProof(w, r)
	if !ok {
		return
	}
	ids, err := s.store.Identities(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, id := range ids {
		if id.Provider == s.oidc.issuer {
			s.apiError(w, r, http.StatusConflict, "Your account already has a "+s.d.Cfg.OIDC.Name+" account linked. Unlink it first.")
			return
		}
	}
	url, err := s.beginOIDC(w, r, oidcState{Intent: intentLink, User: u.ID, Session: p.SessionID})
	if err != nil {
		s.oidcUnavailable(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	web.JSON(w, http.StatusOK, map[string]string{"url": url})
}

// completeLink finishes a link: the callback must come back on the session
// that started it, and the identity must be free (or already this user's).
func (s *Service) completeLink(w http.ResponseWriter, r *http.Request, st *oidcState, prof ssoProfile) error {
	ctx := r.Context()
	name := s.d.Cfg.OIDC.Name
	p := auth.FromContext(ctx)
	if p == nil || st.User == "" || p.UserID != st.User || p.SessionID != st.Session {
		return ssoFail(http.StatusForbidden, "Linking "+name+" was started by another sign-in. Start again from your account page.")
	}
	allowed, byName := s.allowedBy(prof)
	if !allowed {
		return &ssoError{http.StatusForbidden, "Your " + name + " account isn't allowed to sign in here.", "link: username not allowed"}
	}
	ident, err := s.store.IdentityBySubject(ctx, prof.Provider, prof.Subject)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if ident != nil && ident.UserID != p.UserID {
		return ssoFail(http.StatusConflict, "That "+name+" account is already linked to another account here.")
	}
	refused := false
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.store.now()
		if byName {
			var err error
			if refused, err = s.bindOrRefuseTx(ctx, tx, r, prof, p.UserID, false); err != nil || refused {
				return err
			}
		}
		if ident != nil {
			return updateIdentityTx(ctx, tx, ident.ID, prof, now)
		}
		if err := linkIdentityTx(ctx, tx, p.UserID, prof, now); err != nil {
			return err
		}
		return auditTx(ctx, tx, RequestActor(r), "sso.link", userTarget(p.UserID),
			map[string]any{"provider": prof.Provider, "subject": prof.Subject}, now)
	})
	switch {
	case err == nil && refused:
		return s.errNameBound()
	case errors.Is(err, ErrIdentityTaken):
		return ssoFail(http.StatusConflict, "That "+name+" account is already linked to another account here.")
	case errors.Is(err, ErrUserLinked):
		return ssoFail(http.StatusConflict, "Your account already has a "+name+" account linked. Unlink it first.")
	}
	if err != nil {
		return err
	}
	// Back to the account page's single sign-on section. web.SafeNext would
	// drop the fragment, so the fixed, same-origin Location is set directly.
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/settings#sso", http.StatusSeeOther)
	return nil
}

// ErrLastSignIn refuses to unlink the only way an account signs in.
var ErrLastSignIn = errors.New("accounts: the only way to sign in")

// ssoUnlink handles POST /api/me/sso/unlink {"provider"?, Proof}: the
// identity from that provider (the configured one when empty) is removed, if
// the account still signs in another way (a password, a passkey, or another identity).
// 204; 404 when nothing is linked; 409 for the last way in.
func (s *Service) ssoUnlink(w http.ResponseWriter, r *http.Request) {
	u, _, provider, ok := s.ssoUserProof(w, r)
	if !ok {
		return
	}
	if provider == "" && s.oidc != nil {
		provider = s.oidc.issuer
	}
	err := s.unlinkIdentity(r.Context(), u, provider, RequestActor(r))
	switch {
	case errors.Is(err, ErrNotFound):
		s.apiError(w, r, http.StatusNotFound, "No single sign-on account is linked.")
	case errors.Is(err, ErrLastSignIn):
		s.apiError(w, r, http.StatusConflict, "This is the only way your account signs in. Set a password, or link another account, before you unlink it.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

// unlinkIdentity removes u's identity from provider, unless it is the
// account's only way to sign in (ErrLastSignIn). ErrNotFound when there is none.
func (s *Service) unlinkIdentity(ctx context.Context, u User, provider string, actor Actor) error {
	return s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM user_identities WHERE user_id = ? AND provider = ?`, u.ID, provider).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var others int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_identities WHERE user_id = ? AND id != ?`, u.ID, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 && !u.HasPassword() {
			// A passkey signs in without a password, so it is a way in too.
			f, err := factorsQ(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			if f.Passkeys == 0 {
				return ErrLastSignIn
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_identities WHERE id = ?`, id); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "sso.unlink", userTarget(u.ID), map[string]any{"provider": provider}, s.store.now())
	})
}
