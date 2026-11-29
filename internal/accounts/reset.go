package accounts

// Password reset by mail. POST /password/forgot always answers with the same
// page and status, whether or not an account has the address, so it can't be
// used to find out who has one. Mail goes only to an active account that
// has both a password and that address. The link carries a random 256-bit
// token; auth_challenges holds its SHA-256 as a password_reset challenge,
// valid 30 minutes and taken (deleted) by the reset that uses it. A reset
// ends every session and does not sign anyone in: the second factor stays.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/web"
)

// ChallengePasswordReset is the challenge kind of a reset link.
const ChallengePasswordReset = "password_reset"

const resetTTL = 30 * time.Minute

const (
	msgResetSent   = "If an account with a password uses that address, a reset link is on its way."
	msgResetGone   = "This reset link is no longer valid. Ask for a new one."
	msgResetNoMail = "Password reset by email is unavailable here. Ask an admin to reset your password."
)

func (s *Service) forgotForm(w http.ResponseWriter, r *http.Request, status int, sent bool) {
	s.d.Render.Page(w, r, status, "auth/forgot", web.View{Title: "Forgot password", Path: r.URL.Path, Data: map[string]any{
		"Enabled": s.d.Mail.Enabled(), "Sent": sent,
		"MsgSent": msgResetSent, "MsgNoMail": msgResetNoMail,
	}})
}

// forgotPage handles GET /password/forgot.
func (s *Service) forgotPage(w http.ResponseWriter, r *http.Request) {
	s.forgotForm(w, r, http.StatusOK, false)
}

// forgotSubmit handles POST /password/forgot (form email).
func (s *Service) forgotSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !s.d.Mail.Enabled() {
		s.forgotForm(w, r, http.StatusServiceUnavailable, false)
		return
	}
	if ok, wait := s.allow(s.lim.resetIP, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	typed := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if len(typed) > 254 {
		typed = typed[:254]
	}
	// The budget per address typed is spent whether or not an account has
	// it. Past it the answer is the same page, and no mail.
	allowed, _ := s.lim.resetEmail.Allow("reset:" + typed)
	// No target and no hint of the outcome: one row per request.
	s.auditReq(ctx, r, "auth.reset_requested", "", nil)
	if email, err := NormalizeEmail(typed); err == nil && allowed {
		s.startReset(ctx, RequestActor(r), email)
	}
	s.forgotForm(w, r, http.StatusOK, true)
}

// startReset does the lookup, the challenge and the mail in the background,
// so the answer takes as long whether or not an account has the address. The
// work gets a context of its own (the request ends first), runs at most four
// at a time, and is dropped with a log line when they are busy. Run's
// shutdown waits for it.
func (s *Service) startReset(ctx context.Context, actor Actor, email string) {
	s.resetMu.Lock()
	if s.resetClosing {
		s.resetMu.Unlock()
		s.d.Log.WarnContext(ctx, "password reset work dropped: shutting down")
		return
	}
	select {
	case s.resetSem <- struct{}{}:
	default:
		s.resetMu.Unlock()
		s.d.Log.WarnContext(ctx, "password reset work dropped: too many in flight")
		return
	}
	s.resetWG.Add(1)
	s.resetMu.Unlock()
	bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second) // keeps the client address
	go func() {
		defer func() { cancel(); <-s.resetSem; s.resetWG.Done() }()
		if err := s.sendReset(bg, actor, email); err != nil {
			s.d.Log.WarnContext(bg, "password reset not sent", "err", err)
		}
	}()
}

// sendReset mails a reset link when an active account with a password has
// the address, and does nothing otherwise.
func (s *Service) sendReset(ctx context.Context, actor Actor, email string) error {
	u, err := s.store.UserByEmail(ctx, email)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !u.Active() || !u.HasPassword() {
		return nil
	}
	raw, hash := newSecret()
	now := s.store.now()
	if err := s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_challenges (hash, kind, user_id, data, next, created_at, expires_at)
			VALUES (?, ?, ?, '{}', '', ?, ?)`, hash, ChallengePasswordReset, u.ID, db.Millis(now), db.Millis(now.Add(resetTTL)))
		return err
	}); err != nil {
		return err
	}
	if !s.sendMail(ctx, u, "password_reset", mail.Data{
		Link: mail.URL(s.d.Cfg.BaseURL, "/password/reset/"+raw), IP: clientip.From(ctx).String(), Expires: "30 minutes",
	}) {
		return errors.New("mail was not handed to the sender")
	}
	if err := s.store.Audit(ctx, actor, "auth.reset_sent", userTarget(u.ID), nil); err != nil {
		s.d.Log.WarnContext(ctx, "audit write failed", "action", "auth.reset_sent", "err", err)
	}
	return nil
}

func (s *Service) resetForm(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.d.Render.Page(w, r, status, "auth/reset", web.View{Title: "Reset password", Path: r.URL.Path, Data: map[string]any{
		"Token": r.PathValue("token"), "Error": msg,
	}})
}

func (s *Service) resetGone(w http.ResponseWriter, r *http.Request) {
	s.d.Errors.Error(w, r, http.StatusGone, "gone", msgResetGone)
}

// resetLive reports whether the token has a live reset challenge.
func (s *Service) resetLive(ctx context.Context, raw string) (bool, error) {
	if !validSecretShape(raw) {
		return false, nil
	}
	var ok bool
	err := s.d.DB.R.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM auth_challenges WHERE hash = ? AND kind = ? AND expires_at > ?)`,
		hashSecret(raw), ChallengePasswordReset, db.Millis(s.store.now())).Scan(&ok)
	return ok, err
}

// resetPage handles GET /password/reset/{token}.
func (s *Service) resetPage(w http.ResponseWriter, r *http.Request) {
	ok, err := s.resetLive(r.Context(), r.PathValue("token"))
	switch {
	case err != nil:
		s.serverError(w, r, err)
	case !ok:
		s.resetGone(w, r)
	default:
		s.resetForm(w, r, http.StatusOK, "")
	}
}

var errResetGone = errors.New("reset link is not valid")

// resetSubmit handles POST /password/reset/{token} (form new, confirm). The
// token is taken in the same transaction that stores the password, so it
// works once and a refused form leaves it usable.
func (s *Service) resetSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := r.PathValue("token")
	ok, err := s.resetLive(ctx, raw)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.resetGone(w, r)
		return
	}
	fresh, confirm := r.PostFormValue("new"), r.PostFormValue("confirm")
	if fresh != confirm {
		s.resetForm(w, r, http.StatusUnprocessableEntity, "The two passwords don't match.")
		return
	}
	if err := auth.CheckPassword(fresh); err != nil {
		s.resetForm(w, r, http.StatusUnprocessableEntity, "Use a password of at least 10 characters.")
		return
	}
	hash, err := auth.HashPassword(ctx, fresh)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var uid string
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		c, err := takeChallengeTx(ctx, tx, raw, ChallengePasswordReset, s.store.now())
		if errors.Is(err, ErrNoChallenge) {
			return errResetGone
		}
		if err != nil {
			return err
		}
		uid = c.UserID
		var status, has string
		if err := tx.QueryRowContext(ctx, `SELECT status, coalesce(password_hash, '') FROM users WHERE id = ?`, uid).Scan(&status, &has); err != nil {
			return err
		}
		if status != StatusActive || has == "" {
			return errResetGone
		}
		actor := RequestActor(r)
		actor.UserID = uid
		return resetPasswordTx(ctx, tx, uid, hash, false, actor, map[string]any{"via": "reset_link"}, s.store.now())
	})
	switch {
	case errors.Is(err, errResetGone):
		s.resetGone(w, r)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	if u, err := s.store.UserByID(ctx, uid); err == nil {
		s.notify(ctx, u, "password_changed", mail.Data{Link: mail.URL(s.d.Cfg.BaseURL, "/login"), IP: clientip.From(ctx).String()})
	}
	redirect(w, r, "/login?reset=1")
}
