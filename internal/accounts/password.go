package accounts

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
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

// passwordSubmit handles POST /password: it checks the current password,
// stores the new one, clears the temporary-password flag, ends every session
// and gives this browser a fresh one.
func (s *Service) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := auth.FromContext(ctx)
	next := web.SafeNext(r.PostFormValue("next"))
	if ok, wait := s.lim.password.Allow("pw:" + p.UserID); !ok {
		s.tooMany(w, r, wait)
		return
	}
	current, fresh := r.PostFormValue("current"), r.PostFormValue("new")
	u, err := s.store.UserByID(ctx, p.UserID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !u.HasPassword() {
		s.passwordForm(w, r, http.StatusConflict, p, next, "This account signs in with single sign-on and has no password.")
		return
	}
	ok, _, err := auth.VerifyPassword(ctx, u.PasswordHash, current)
	if err != nil && !errors.Is(err, auth.ErrMalformedHash) {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.passwordForm(w, r, http.StatusUnprocessableEntity, p, next, "Your current password is wrong.")
		return
	}
	if err := auth.CheckPassword(fresh); err != nil {
		s.passwordForm(w, r, http.StatusUnprocessableEntity, p, next, fmt.Sprintf("Use a password of at least %d characters.", auth.MinPasswordLen))
		return
	}
	if fresh == current {
		s.passwordForm(w, r, http.StatusUnprocessableEntity, p, next, "Choose a new password, not the current one.")
		return
	}
	hash, err := auth.HashPassword(ctx, fresh)
	if err != nil {
		s.serverError(w, r, err)
		return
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
		s.serverError(w, r, err)
		return
	}
	s.lim.password.Reset("pw:" + p.UserID)
	s.setSessionCookie(w, raw)
	redirect(w, r, next)
}
