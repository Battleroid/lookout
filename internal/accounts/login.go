package accounts

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
	"github.com/Battleroid/lookout/internal/web"
)

const msgWrongLogin = "Wrong username or password."

// loginKey is the failure budget's key: one account from one client address,
// so failures from one place never lock the account out for its owner
// somewhere else. A username and an email resolve to the same user, so they
// share the budget. A name no account has is keyed by the name itself
// (trimmed, lowercased) on the same limiter, so it runs out on exactly the
// same schedule and the lockout can't tell the two apart.
func loginKey(u *User, login, addr string) string {
	if u != nil {
		return "login:u:" + u.ID + "|" + addr
	}
	return "login:n:" + strings.ToLower(strings.TrimSpace(login)) + "|" + addr
}

func (s *Service) loginForm(w http.ResponseWriter, r *http.Request, status int, login, next, msg string) {
	n, _ := s.store.CountUsers(r.Context())
	s.d.Render.Page(w, r, status, "auth/login", web.View{Title: "Sign in", Path: r.URL.Path, Data: map[string]any{
		"Next": next, "Username": login, "Error": msg,
		// Wrong marks both fields invalid, never just one: the page
		// doesn't say which part was wrong.
		"Wrong":   msg == msgWrongLogin,
		"NoUsers": n == 0,
	}})
}

// loginPage handles GET /login. A signed-in visitor goes on to next.
func (s *Service) loginPage(w http.ResponseWriter, r *http.Request) {
	next := web.SafeNext(r.URL.Query().Get("next"))
	if auth.FromContext(r.Context()) != nil {
		redirect(w, r, next)
		return
	}
	s.loginForm(w, r, http.StatusOK, "", next, "")
}

// login handles POST /login. Rate limits run before any password hashing.
func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	login := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	next := web.SafeNext(r.PostFormValue("next"))
	if len(login) > 254 {
		login = login[:254]
	}
	if ok, wait := s.allow(s.lim.loginIP, r); !ok {
		s.loginForm(w, r, http.StatusTooManyRequests, login, next, "Too many attempts. Try again in "+humanWait(wait)+".")
		return
	}
	if login == "" || password == "" {
		s.loginForm(w, r, http.StatusBadRequest, login, next, msgWrongLogin)
		return
	}
	var u *User
	found, err := s.store.UserByLogin(ctx, login)
	switch {
	case err == nil:
		u = &found
	case !errors.Is(err, ErrNotFound):
		s.serverError(w, r, err)
		return
	}
	// Failed attempts per (account, client address). Each attempt takes a
	// token before hashing, so a locked address can't keep guessing, even
	// with the right password; a success gives the budget back.
	acctKey := loginKey(u, login, clientip.LimitKey(clientip.From(ctx)))
	if ok, wait := s.lim.loginAccount.Allow(acctKey); !ok {
		s.loginForm(w, r, http.StatusTooManyRequests, login, next, "Too many attempts. Try again in "+humanWait(wait)+".")
		return
	}
	ok := false
	if u == nil || !u.HasPassword() {
		err = auth.VerifyDummy(ctx, password)
	} else {
		var rehash bool
		ok, rehash, err = auth.VerifyPassword(ctx, u.PasswordHash, password)
		if ok && rehash {
			if h, herr := auth.HashPassword(ctx, password); herr == nil {
				_ = s.store.Rehash(ctx, u.ID, h)
			}
		}
	}
	if err != nil && !errors.Is(err, auth.ErrMalformedHash) {
		s.lim.loginAccount.Refund(acctKey)
		s.serverError(w, r, err)
		return
	}
	if !ok {
		target := ""
		if u != nil {
			target = userTarget(u.ID)
		}
		_ = s.store.Audit(ctx, RequestActor(r), "auth.login_failed", target, nil)
		s.loginForm(w, r, http.StatusUnauthorized, login, next, msgWrongLogin)
		return
	}
	s.lim.loginAccount.Reset(acctKey)
	// A correct password gives the address its token back: the per-address
	// limit only slows guessing, never a household of people signing in.
	s.lim.loginIP.Refund(clientip.LimitKey(clientip.From(ctx)))
	if !u.Active() {
		s.loginForm(w, r, http.StatusForbidden, login, next, "This account is disabled.")
		return
	}
	// A second factor, when the user has one, is checked before the session
	// starts; that step is added with two-factor sign-in.
	if err := s.SignIn(w, r, u.ID, auth.MethodPassword); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, next)
}

// logout handles POST /logout. It acts only on the principal the router put
// in the context, so the CSRF check, which needs a principal, always covers
// it: it ends that principal's session and clears the cookie, and never reads
// the cookie itself.
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	p := auth.FromContext(r.Context())
	if p == nil { // unreachable behind AccessReader; fail closed
		s.d.Errors.Unauthenticated(w, r)
		return
	}
	if err := s.sessions.DeleteByID(r.Context(), p.SessionID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.clearSessionCookie(w)
	redirect(w, r, "/login")
}
