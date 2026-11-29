package accounts

// The invite path of SSO. Site invites (internal/invites, a later task) make
// accounts outside /setup: the invite page's "Continue with SSO" button
// starts the OIDC flow with StartInviteSSO, which carries the invite token in
// the signed state cookie. The callback then provisions and links the
// identity here (completeInviteSSO), whatever LOOKOUT_OIDC_ALLOWED_USERS
// says: the invite is the admin's say-so. Until an Invites is set, nothing is
// ever a valid invite.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// ErrInviteInvalid is an invite token that is unknown, used, revoked or
// expired. The invite pages never say which.
var ErrInviteInvalid = errors.New("invite is not valid")

// InviteClaim is an invite being redeemed.
type InviteClaim struct {
	ID    string
	Kind  string // "link" or "email"
	Email string // "" none; for "email" invites, the address it was sent to
	Role  string // auth.RoleAdmin or auth.RoleReader
	Next  string // where the new user lands; "" home
}

// Invites is what accounts needs from the invite store.
type Invites interface {
	// ClaimTx marks the invite with this raw token used, inside tx, only
	// if it is unused, unrevoked and unexpired; ErrInviteInvalid otherwise.
	// A rolled-back tx leaves the invite as it was.
	ClaimTx(ctx context.Context, tx *sql.Tx, token string, now time.Time) (*InviteClaim, error)
	// UsedByTx records the account the claimed invite made.
	UsedByTx(ctx context.Context, tx *sql.Tx, inviteID, uid string) error
}

// noInvites is the default: no token is ever valid.
type noInvites struct{}

func (noInvites) ClaimTx(context.Context, *sql.Tx, string, time.Time) (*InviteClaim, error) {
	return nil, ErrInviteInvalid
}
func (noInvites) UsedByTx(context.Context, *sql.Tx, string, string) error { return ErrInviteInvalid }

// SetInvites wires the invite store in. nil restores the default, where
// nothing is ever a valid invite and the SSO invite path is off.
func (s *Service) SetInvites(i Invites) {
	if i == nil {
		i = noInvites{}
	}
	s.invites = i
}

// StartInviteSSO redirects to the OIDC provider like GET /login/sso, with the
// invite token in the signed state. The caller has checked the token.
func (s *Service) StartInviteSSO(w http.ResponseWriter, r *http.Request, token string) {
	if _, none := s.invites.(noInvites); s.oidc == nil || none {
		s.d.Errors.NotFound(w, r)
		return
	}
	st := oidcState{
		State:    randomString(),
		Nonce:    randomString(),
		Verifier: oauth2.GenerateVerifier(),
		Invite:   token,
		Expires:  s.oidc.now().Add(oidcStateTTL).Unix(),
	}
	p, err := s.oidc.discover(r.Context())
	if err != nil {
		s.oidcUnavailable(w, r, err)
		return
	}
	s.setOIDCCookie(w, s.oidc.seal(st))
	u := s.oidc.oauth(p).AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u, http.StatusFound) // #nosec G710 -- the authorize URL comes from the configured issuer's discovery document
}

var errInviteGone = ssoFail(http.StatusGone, "This invite is no longer valid. Ask an admin for a new one.")

// completeInviteSSO provisions an account for an SSO identity no account has
// yet, from the invite in the state. A known identity has signed in instead
// (its invite stays unused). The role is the invite's, or admin for a sub in
// LOOKOUT_OIDC_ADMIN_SUBS.
func (s *Service) completeInviteSSO(w http.ResponseWriter, r *http.Request, st *oidcState, prof ssoProfile) error {
	ctx := r.Context()
	var uid, next string
	err := s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		claim, err := s.invites.ClaimTx(ctx, tx, st.Invite, s.store.now())
		if err != nil {
			return err
		}
		next = claim.Next
		// The address the invite was mailed to is proven; a link invite's
		// pre-fill proves nothing, and the provider's verified one is tried
		// when the invite names none.
		email, verified := "", false
		switch {
		case claim.Kind == "email" && claim.Email != "":
			email, verified = claim.Email, true
		case prof.EmailVerified && prof.Email != "":
		case claim.Email != "":
			email = claim.Email
		}
		uid, err = s.provisionTx(ctx, tx, r, prof, s.ssoRole(prof.Subject, claim.Role), email, verified, "invite", map[string]any{"invite": claim.ID})
		if err != nil {
			return err
		}
		if err := s.invites.UsedByTx(ctx, tx, claim.ID, uid); err != nil {
			return err
		}
		return auditTx(ctx, tx, s.ssoActor(r, uid), "invite.redeem", "invite:"+claim.ID, map[string]any{"user": uid, "method": "sso"}, s.store.now())
	})
	switch {
	case errors.Is(err, ErrInviteInvalid):
		return errInviteGone
	case errors.Is(err, ErrIdentityTaken):
		return ssoFail(http.StatusConflict, "This "+s.d.Cfg.OIDC.Name+" account is already linked to an account here. Sign in with it instead.")
	case err != nil:
		return err
	}
	return s.ssoSignIn(w, r, uid, next)
}
