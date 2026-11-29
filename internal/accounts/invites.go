package accounts

// The invite path of SSO. Site invites (internal/invites) make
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
)

// ErrInviteInvalid is an invite token that is unknown, used, revoked or
// expired. The invite pages never say which.
var ErrInviteInvalid = errors.New("invite is not valid")

// InviteClaim is an invite being redeemed.
type InviteClaim struct {
	ID    string
	Kind  string // "email"
	Email string // the address the invite was sent to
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
	if ok, wait := s.allow(s.lim.oidc, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	u, err := s.beginOIDC(w, r, oidcState{Invite: token})
	if err != nil {
		s.oidcUnavailable(w, r, err)
		return
	}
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
		// While /setup is pending the first account is the operator's to make.
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errSetupPending
		}
		claim, err := s.invites.ClaimTx(ctx, tx, st.Invite, s.store.now())
		if err != nil {
			return err
		}
		// Another account has the invited address: refuse, and the rollback
		// leaves the invite pending (as the password path does).
		if claim.Email != "" {
			var taken bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = ?)`, claim.Email).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return ErrEmailTaken
			}
		}
		next = claim.Next
		// The name the provider presents is bound to this subject, as for
		// an allowlisted sign-in. A name another subject holds rolls the
		// claim back, so the invite stays unused.
		if prof.Username != "" {
			if err := bindNameTx(ctx, tx, prof.Provider, prof.Username, prof.Subject, s.store.now()); err != nil {
				return err
			}
		}
		// The address the invite was mailed to is proven.
		email, verified := claim.Email, claim.Email != ""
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
	case errors.Is(err, errNameBound):
		if aerr := s.store.Audit(ctx, s.ssoActor(r, ""), "sso.refused", "", map[string]any{
			"provider": prof.Provider, "subject": prof.Subject, "username": prof.Username, "reason": "name_bound", "invite": true}); aerr != nil {
			s.d.Log.WarnContext(ctx, "audit write failed", "action", "sso.refused", "err", aerr)
		}
		return s.errNameBound()
	case errors.Is(err, ErrEmailTaken):
		return ssoFail(http.StatusConflict, "An account here already uses the address this invite was sent to. Ask an admin for help.")
	case errors.Is(err, ErrIdentityTaken), errors.Is(err, ErrUserLinked):
		return ssoFail(http.StatusConflict, "This "+s.d.Cfg.OIDC.Name+" account is already linked to an account here. Sign in with it instead.")
	case err != nil:
		return err
	}
	return s.ssoSignIn(w, r, uid, next)
}
