package accounts

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/web"
)

func (s *Service) passwordForm(w http.ResponseWriter, r *http.Request, status int, p *auth.Principal, next, msg string) {
	s.d.Render.Page(w, r, status, "auth/password", web.View{Title: "Change password", Path: r.URL.Path, Data: map[string]any{
		"Next": next, "Username": p.Username, "Error": msg, "Temporary": p.MustChangePassword,
	}})
}

// passwordPage handles GET /password.
func (s *Service) passwordPage(w http.ResponseWriter, r *http.Request) {
	s.passwordForm(w, r, http.StatusOK, auth.FromContext(r.Context()), web.SafeNext(r.URL.Query().Get("next")), "")
}

// pwFail is a refused password change: the status and sentence to show.
type pwFail struct {
	status int
	msg    string
	wait   time.Duration // set with 429
}

// changePassword is the password change both the form (POST /password) and
// the API (POST /api/me/password) make: it checks the current password,
// stores the new one, clears the temporary-password flag, ends every session
// and returns the cookie value of a fresh one for this browser. A refusal is
// a *pwFail; any other error is a server failure.
func (s *Service) changePassword(r *http.Request, p *auth.Principal, current, fresh string) (string, *pwFail, error) {
	ctx := r.Context()
	if ok, wait := s.lim.password.Allow("pw:" + p.UserID); !ok {
		return "", &pwFail{status: http.StatusTooManyRequests, wait: wait}, nil
	}
	u, err := s.store.UserByID(ctx, p.UserID)
	if err != nil {
		return "", nil, err
	}
	if !u.HasPassword() {
		return "", &pwFail{status: http.StatusConflict, msg: "This account signs in with single sign-on and has no password."}, nil
	}
	ok, _, err := auth.VerifyPassword(ctx, u.PasswordHash, current)
	if err != nil && !errors.Is(err, auth.ErrMalformedHash) {
		return "", nil, err
	}
	if !ok {
		return "", &pwFail{status: http.StatusUnprocessableEntity, msg: "Your current password is wrong."}, nil
	}
	if err := auth.CheckPassword(fresh); err != nil {
		return "", &pwFail{status: http.StatusUnprocessableEntity, msg: fmt.Sprintf("Use a password of at least %d characters.", auth.MinPasswordLen)}, nil //nolint:nilerr // a refusal is reported as *pwFail, not as an error
	}
	if fresh == current {
		return "", &pwFail{status: http.StatusUnprocessableEntity, msg: "Choose a new password, not the current one."}, nil
	}
	hash, err := auth.HashPassword(ctx, fresh)
	if err != nil {
		return "", nil, err
	}
	// Every session ends, this one too: the browser that made the change gets
	// a fresh one, so a copy of its old cookie is worth nothing.
	actor := RequestActor(r)
	var raw string
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.d.Clock()
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?`, hash, db.Millis(now), p.UserID); err != nil {
			return err
		}
		if err := revokeAllTx(ctx, tx, p.UserID); err != nil {
			return err
		}
		var err error
		if raw, err = s.sessions.Create(ctx, tx, p.UserID, actor.IP, r.UserAgent(), p.Method); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.password_change", userTarget(p.UserID), nil, now)
	})
	if err != nil {
		return "", nil, err
	}
	s.lim.password.Reset("pw:" + p.UserID)
	s.notify(ctx, u, "password_changed", mail.Data{Link: mail.URL(s.d.Cfg.BaseURL, "/login"), IP: clientip.From(ctx).String()})
	return raw, nil, nil
}

// passwordSubmit handles POST /password.
func (s *Service) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	next := web.SafeNext(r.PostFormValue("next"))
	raw, fail, err := s.changePassword(r, p, r.PostFormValue("current"), r.PostFormValue("new"))
	switch {
	case err != nil:
		s.serverError(w, r, err)
	case fail != nil && fail.status == http.StatusTooManyRequests:
		s.tooMany(w, r, fail.wait)
	case fail != nil:
		s.passwordForm(w, r, fail.status, p, next, fail.msg)
	default:
		s.setSessionCookie(w, raw)
		redirect(w, r, next)
	}
}

// passwordAPI handles POST /api/me/password {"current","new"}: the same
// change as the form. Every session ends and this browser gets a fresh one,
// so its CSRF token changes too: the page reloads to pick it up. 204.
func (s *Service) passwordAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !web.DecodeJSON(w, r, &in) {
		return
	}
	raw, fail, err := s.changePassword(r, auth.FromContext(r.Context()), in.Current, in.New)
	switch {
	case err != nil:
		s.serverError(w, r, err)
	case fail != nil && fail.status == http.StatusTooManyRequests:
		s.tooMany(w, r, fail.wait)
	case fail != nil:
		s.apiError(w, r, fail.status, fail.msg)
	default:
		s.setSessionCookie(w, raw)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}
