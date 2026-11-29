package accounts

// Re-authentication: the proof asked for before a sensitive change to how an
// account signs in.

import (
	"errors"
	"net/http"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
)

// ReauthWindow is how recent a sign-in must be to stand in for the current
// password of an account that has none (SSO only) and no second factor.
const ReauthWindow = 10 * time.Minute

// Proof is what a confirm-it's-you request carries (JSON): the current
// password and, once the user has a second factor, an authenticator-app or
// recovery code, or a passkey assertion against this browser's reauth
// challenge (PublicKeyCredential.toJSON(), as a JSON string).
type Proof struct {
	Current string `json:"current"`
	Code    string `json:"code"`
	Passkey string `json:"passkey"`
}

// ReauthError is a failed re-authentication: the person making the request
// is not shown to be the account's owner. Msg is for the client.
type ReauthError struct {
	Status int
	Msg    string
}

func (e *ReauthError) Error() string { return e.Msg }

// recentAuth reports whether this browser's session signed in within ReauthWindow.
func (s *Service) recentAuth(r *http.Request) bool {
	p := auth.FromContext(r.Context())
	if p == nil || p.SessionID == "" {
		return false
	}
	at := s.sessions.CreatedAt(r.Context(), p.SessionID)
	return !at.IsZero() && s.sessions.now().Sub(at) <= ReauthWindow
}

// ConfirmOwner checks that the signed-in person making a sensitive change is
// the account's owner: the current password (an account without one: a
// sign-in within ReauthWindow). A user with a second factor must also give
// one in the same request: "code" (an authenticator-app or recovery code)
// or "passkey" (an assertion with user verification against this browser's
// reauth challenge). It returns a *ReauthError when they are not the owner;
// any other error is a server failure. w is where a used challenge's cookie
// is cleared.
//
// Wrong passwords spend the sign-in budget of (account, address), and codes
// the second step's budget, so neither is a way around the limits of
// POST /login and /login/2fa.
func (s *Service) ConfirmOwner(w http.ResponseWriter, r *http.Request, pr Proof) error {
	p := auth.FromContext(r.Context())
	if p == nil || p.SessionID == "" {
		return &ReauthError{http.StatusForbidden, "This needs a browser session."}
	}
	u, err := s.store.UserByID(r.Context(), p.UserID)
	if err != nil {
		return err
	}
	return s.confirmOwner(w, r, u, pr)
}

func (s *Service) confirmOwner(w http.ResponseWriter, r *http.Request, u User, pr Proof) error {
	ctx := r.Context()
	f, err := s.store.Factors(ctx, u.ID)
	if err != nil {
		return err
	}
	if !u.HasPassword() {
		// A recent sign-in stands in for the password, never for a factor.
		if f.Any() {
			return s.confirmFactor(w, r, u, pr)
		}
		if s.recentAuth(r) {
			return nil
		}
		name := "single sign-on"
		if s.d.Cfg.OIDCEnabled() {
			name = s.d.Cfg.OIDC.Name
		}
		return &ReauthError{http.StatusForbidden, "Sign in with " + name + " again first: this needs a sign-in from the last 10 minutes."}
	}
	if pr.Current == "" {
		return &ReauthError{http.StatusUnprocessableEntity, "Enter your current password."}
	}
	key := loginKey(u.Username, clientip.LimitKey(clientip.From(ctx)))
	if ok, wait := s.lim.loginAccount.Allow(key); !ok {
		return &ReauthError{http.StatusTooManyRequests, "Too many attempts. Try again in " + humanWait(wait) + "."}
	}
	match, _, err := auth.VerifyPassword(ctx, u.PasswordHash, pr.Current)
	if err != nil && !errors.Is(err, auth.ErrMalformedHash) {
		s.lim.loginAccount.Refund(key)
		return err
	}
	if !match {
		return &ReauthError{http.StatusUnprocessableEntity, "That is not your current password."}
	}
	s.lim.loginAccount.Reset(key)
	if f.Any() {
		return s.confirmFactor(w, r, u, pr)
	}
	return nil
}

// confirmFactor checks the second factor sent with a sensitive change by a
// user who has one.
func (s *Service) confirmFactor(w http.ResponseWriter, r *http.Request, u User, pr Proof) error {
	var err error
	switch {
	case pr.Passkey != "":
		err = s.checkPasskeyProof(w, r, u, pr.Passkey)
	case pr.Code != "":
		err = s.checkCodeProof(r, u, pr.Code)
	default:
		return &ReauthError{http.StatusUnprocessableEntity, "Enter a code from your authenticator app or a recovery code, or use a passkey."}
	}
	var re *ReauthError
	if errors.As(err, &re) {
		return re
	}
	if err != nil {
		return &ReauthError{http.StatusUnprocessableEntity, "That code or passkey didn't work."}
	}
	return nil
}
