package accounts

// The two-factor API (/api/me/*) and the routes of every factor. Every change
// needs ConfirmOwner (the password and, once the user has one, a second
// factor); setup secrets wait in this browser's register challenge until a
// code from them works; the challenge is taken before anything is stored, and
// attempts are charged before codes are checked (a challenge at its attempt
// limit is gone, and a replayed cookie opens nothing).

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/web"
)

// registerMFA adds the second-factor routes. Every /api/me route is a
// reader route reachable while LOOKOUT_REQUIRE_MFA makes a session set a
// factor up first (MFASetup): adding one is the way out of that state.
func (s *Service) registerMFA(r *web.Router) {
	if !s.passkeys {
		s.d.Log.Warn("passkeys are unavailable: LOOKOUT_BASE_URL must name a domain, not an IP address")
	}
	public := func(pattern string, h http.HandlerFunc) {
		r.Handle(web.Route{Pattern: pattern, Access: web.AccessPublic, Handler: h})
	}
	me := func(pattern string, h http.HandlerFunc) {
		r.Handle(web.Route{Pattern: pattern, Access: web.AccessReader, MFASetup: true, Handler: h})
	}
	public("GET /login/2fa", s.mfaPage)
	public("POST /login/2fa", s.mfaCode)
	public("POST /login/2fa/passkey/begin", s.mfaPasskeyBegin)
	public("POST /login/2fa/passkey/finish", s.mfaPasskeyFinish)
	public("POST /login/passkey/begin", s.passkeyLoginBegin)
	public("POST /login/passkey/finish", s.passkeyLoginFinish)

	me("GET /api/me/mfa", s.mfaStatus)
	me("POST /api/me/mfa/reauth/passkey", s.reauthPasskeyBegin)
	me("POST /api/me/mfa/totp", s.totpBegin)
	me("POST /api/me/mfa/totp/confirm", s.totpConfirm)
	me("POST /api/me/mfa/totp/remove", s.totpRemove)
	me("POST /api/me/mfa/recovery", s.recoveryNew)
	me("POST /api/me/passkeys/begin", s.passkeyAddBegin)
	me("POST /api/me/passkeys/finish", s.passkeyAddFinish)
	me("PATCH /api/me/passkeys/{id}", s.passkeyRename)
	me("DELETE /api/me/passkeys/{id}", s.passkeyRemove)
}

// MFAStatus is a user's second factors as GET /api/me/mfa shows them.
type MFAStatus struct {
	// Available: second factors apply to this account (it has a password).
	// Everything else is empty otherwise.
	Available    bool          `json:"available"`
	Required     bool          `json:"required"` // LOOKOUT_REQUIRE_MFA covers the user
	TOTP         bool          `json:"totp"`
	TOTPReadable bool          `json:"totpReadable"` // the secret opens with LOOKOUT_SECRET_KEY
	TOTPAddedAt  *time.Time    `json:"totpAddedAt"`
	Passkeys     []PasskeyInfo `json:"passkeys"`
	PasskeysOK   bool          `json:"passkeysAvailable"` // LOOKOUT_BASE_URL names a domain
	RecoveryLeft int           `json:"recoveryLeft"`
	Enabled      bool          `json:"enabled"` // a passkey or an authenticator app
}

// MFAStatus returns uid's second factors.
func (s *Service) MFAStatus(ctx context.Context, uid string) (MFAStatus, error) {
	u, err := s.store.UserByID(ctx, uid)
	if err != nil {
		return MFAStatus{}, err
	}
	st := MFAStatus{Passkeys: []PasskeyInfo{}}
	if !u.HasPassword() {
		return st, nil
	}
	st.Available, st.Required, st.PasskeysOK = true, s.policyCovers(u.Role), s.passkeys
	f, err := s.store.Factors(ctx, uid)
	if err != nil {
		return st, err
	}
	st.TOTP, st.RecoveryLeft, st.Enabled = f.TOTP, f.RecoveryLeft, f.Any()
	if f.TOTP {
		st.TOTPReadable = s.totpReadable(ctx, uid)
		var at int64
		if err := s.d.DB.R.QueryRowContext(ctx, `SELECT created_at FROM user_totp WHERE user_id = ?`, uid).Scan(&at); err == nil {
			t := db.Time(at)
			st.TOTPAddedAt = &t
		}
	}
	if st.Passkeys, err = s.passkeyInfos(ctx, uid); err != nil {
		return st, err
	}
	return st, nil
}

func (s *Service) mfaStatusJSON(w http.ResponseWriter, r *http.Request, u User) {
	st, err := s.MFAStatus(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	web.JSON(w, http.StatusOK, st)
}

// mfaStatus handles GET /api/me/mfa.
func (s *Service) mfaStatus(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.UserByID(r.Context(), auth.FromContext(r.Context()).UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.mfaStatusJSON(w, r, u)
}

// mfaUser loads the signed-in user for a two-factor request, and refuses
// accounts second factors don't apply to.
func (s *Service) mfaUser(w http.ResponseWriter, r *http.Request) (User, bool) {
	p := auth.FromContext(r.Context())
	if p == nil || p.SessionID == "" {
		s.apiError(w, r, http.StatusForbidden, "This needs a browser session.")
		return User{}, false
	}
	u, err := s.store.UserByID(r.Context(), p.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return User{}, false
	}
	if !u.HasPassword() {
		s.apiError(w, r, http.StatusConflict, "This account signs in with single sign-on: turn on two-factor authentication there.")
		return User{}, false
	}
	return u, true
}

// mfaUserProof is mfaUser plus the request's Proof (JSON).
func (s *Service) mfaUserProof(w http.ResponseWriter, r *http.Request) (User, Proof, bool) {
	u, ok := s.mfaUser(w, r)
	if !ok {
		return User{}, Proof{}, false
	}
	var pr Proof
	if !web.DecodeJSON(w, r, &pr) {
		return User{}, Proof{}, false
	}
	return u, pr, true
}

// reauthFail answers a failed confirmOwner.
func (s *Service) reauthFail(w http.ResponseWriter, r *http.Request, err error) {
	var re *ReauthError
	if errors.As(err, &re) {
		if re.Status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		s.apiError(w, r, re.Status, re.Msg)
		return
	}
	s.serverError(w, r, err)
}

// totpBegin handles POST /api/me/mfa/totp with a Proof. It makes a secret,
// keeps it sealed in this browser's register challenge and answers
// {"secret","uri","account"}. Nothing is stored for the user until
// totpConfirm checks a code from it, so an app already set up keeps
// working meanwhile.
func (s *Service) totpBegin(w http.ResponseWriter, r *http.Request) {
	u, pr, ok := s.mfaUserProof(w, r)
	if !ok {
		return
	}
	if err := s.confirmOwner(w, r, u, pr); err != nil {
		s.reauthFail(w, r, err)
		return
	}
	secret := make([]byte, totpSecretLen)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails
	sealed, err := s.totpSeal.Seal(u.ID, secret)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.newChallenge(r.Context(), w, r, ChallengeRegister, u.ID, challengeData{TOTPSecret: sealed}, ""); err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	web.JSON(w, http.StatusOK, map[string]string{
		"secret":  totpEncoding.EncodeToString(secret),
		"uri":     totpURI(u.Username, secret),
		"account": SiteName + ":" + u.Username,
	})
}

// totpConfirm handles POST /api/me/mfa/totp/confirm {"code"}: a code from
// the pending secret turns the app on. A wrong code keeps the setup, up to
// the challenge's attempt limit. The challenge is taken before anything is
// stored, so parallel confirms store it once. The first factor ends the
// other sessions and answers recovery codes, once: {"recoveryCodes"}.
func (s *Service) totpConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	u, ok := s.mfaUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	expired := func(msg string) { s.apiError(w, r, http.StatusConflict, msg) }
	c, err := s.peekChallenge(ctx, r, ChallengeRegister)
	if err == nil && (c.UserID != u.ID || len(c.Data.TOTPSecret) == 0) {
		err = ErrNoChallenge // another user's, or a passkey registration
	}
	if errors.Is(err, ErrNoChallenge) {
		expired("The setup expired. Start again.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	secret, err := s.totpSeal.Open(u.ID, c.Data.TOTPSecret)
	if err != nil {
		expired("The setup expired. Start again.")
		return
	}
	// Charge the attempt before the code is checked, so a correct code can't
	// follow the fifth wrong one.
	if err := s.chargeAttempt(ctx, w, r, ChallengeRegister); errors.Is(err, ErrNoChallenge) {
		expired("Too many wrong codes. Start again.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	step, good := totpMatch(secret, in.Code, s.totpNow())
	if !good {
		s.apiError(w, r, http.StatusUnprocessableEntity, "That code didn't work. Check that the time on your device is right, then try the next code.")
		return
	}
	if _, err := s.takeChallenge(ctx, w, r, ChallengeRegister); errors.Is(err, ErrNoChallenge) {
		expired("The setup expired. Start again.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	sealed, err := s.totpSeal.Seal(u.ID, secret)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var codes []string
	actor := RequestActor(r)
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.store.now()
		var (
			err      error
			replaced bool
		)
		if codes, err = s.firstFactorTx(ctx, tx, u.ID, p.SessionID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ?)`, u.ID).Scan(&replaced); err != nil {
			return err
		}
		// The setup code's step counts as used.
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_totp (user_id, secret, last_step, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, last_step = excluded.last_step, created_at = excluded.created_at`,
			u.ID, sealed, step, db.Millis(now)); err != nil {
			return err
		}
		var details map[string]any
		if replaced {
			details = map[string]any{"replaced": true}
		}
		return auditTx(ctx, tx, actor, "mfa.totp_enabled", userTarget(u.ID), details, now)
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.notifyMFA(ctx, u.ID)
	web.JSON(w, http.StatusOK, map[string]any{"recoveryCodes": nonNil(codes)})
}

// totpRemove handles POST /api/me/mfa/totp/remove with a Proof. It is
// refused when the app is the last factor of a user LOOKOUT_REQUIRE_MFA
// covers. Without any factor left, the recovery codes go too.
func (s *Service) totpRemove(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, pr, ok := s.mfaUserProof(w, r)
	if !ok {
		return
	}
	if err := s.confirmOwner(w, r, u, pr); err != nil {
		s.reauthFail(w, r, err)
		return
	}
	actor := RequestActor(r)
	removed := false
	err := s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id = ?`, u.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		// The row is already gone inside this transaction, so the factors
		// read now are the ones left; a refusal rolls the delete back.
		if err := s.mayRemoveFactorTx(ctx, tx, u); err != nil {
			return err
		}
		if err := dropOrphanRecoveryTx(ctx, tx, u.ID); err != nil {
			return err
		}
		removed = true
		return auditTx(ctx, tx, actor, "mfa.totp_removed", userTarget(u.ID), nil, s.store.now())
	})
	if err != nil {
		s.reauthFail(w, r, err)
		return
	}
	if removed {
		s.notifyMFA(ctx, u.ID)
	}
	s.mfaStatusJSON(w, r, u)
}

// recoveryNew handles POST /api/me/mfa/recovery with a Proof: a new set of
// recovery codes, answered once ({"recoveryCodes"}); the old ones stop
// working.
func (s *Service) recoveryNew(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, pr, ok := s.mfaUserProof(w, r)
	if !ok {
		return
	}
	if err := s.confirmOwner(w, r, u, pr); err != nil {
		s.reauthFail(w, r, err)
		return
	}
	codes, err := s.store.ReplaceRecoveryCodes(ctx, u.ID, RequestActor(r))
	if errors.Is(err, ErrNoFactor) {
		s.apiError(w, r, http.StatusConflict, "Recovery codes need a passkey or an authenticator app first.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.notifyMFA(ctx, u.ID)
	web.JSON(w, http.StatusOK, map[string]any{"recoveryCodes": codes})
}
