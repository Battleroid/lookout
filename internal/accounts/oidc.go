package accounts

// Gitea single sign-on (OpenID Connect, authorization code with PKCE S256,
// state and nonce). Who may sign in:
//
//   - an identity that is already linked, while it is still allowed by
//     LOOKOUT_OIDC_ALLOWED_USERS, or for good if it came from an invite;
//   - one the list allows: an entry "sub:<subject>" matches the provider's
//     immutable subject, a plain entry matches preferred_username as sent
//     (case-sensitive; nickname is never used). That provisions a reader;
//   - a valid site invite (invites.go).
//
// A provider name is mutable and chosen by the user, so a plain entry is
// bound to the first subject that used it: while an identity holds that
// name, another subject presenting it is refused.
//
// A linked identity that the list no longer allows is refused and its
// user's sessions are revoked. Invited users keep SSO access until an admin
// disables or removes them; listed users keep it while listed. An identity
// made by redeeming an invite is marked (via_invite), and delisting does not
// apply to it.
//
// SSO never creates the first account: setup does. A sub in
// LOOKOUT_OIDC_ADMIN_SUBS is made an admin at each sign-in; SSO never
// demotes. SSO sessions are never held for a second factor.

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/web"
)

const (
	// OIDCCookie is the signed state cookie between the start and the callback.
	OIDCCookie     = "__Host-lookout_oidc"
	oidcStateLabel = "lookout oidc state v1"
	oidcStateTTL   = 10 * time.Minute
	discoveryRetry = 5 * time.Second
)

// oidcFlow is the SSO client: lazy provider discovery and the signed state cookie.
type oidcFlow struct {
	cfg      config.OIDC
	issuer   string // as configured (no trailing slash); identities are stored under it
	redirect string
	client   *http.Client
	key      []byte // state MAC key
	now      func() time.Time

	mu       sync.Mutex
	provider *oidc.Provider
	lastTry  time.Time
	lastErr  error
}

func newOIDCFlow(cfg config.Config, client *http.Client, now func() time.Time) (*oidcFlow, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	k, err := hkdf.Key(sha256.New, cfg.SecretKey, nil, oidcStateLabel, 32)
	if err != nil {
		return nil, err
	}
	return &oidcFlow{
		cfg:      cfg.OIDC,
		issuer:   strings.TrimRight(cfg.OIDC.Issuer, "/"),
		redirect: cfg.Origin() + "/login/sso/callback",
		client:   client,
		key:      k,
		now:      now,
	}, nil
}

func (f *oidcFlow) ctx(ctx context.Context) context.Context { return oidc.ClientContext(ctx, f.client) }

// discover returns the provider, fetching its metadata on first use. Failures
// are retried on a later request, so the server starts while the issuer is down.
func (f *oidcFlow) discover(ctx context.Context) (*oidc.Provider, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.provider != nil {
		return f.provider, nil
	}
	if f.lastErr != nil && time.Since(f.lastTry) < discoveryRetry {
		return nil, f.lastErr
	}
	f.lastTry = time.Now()
	dctx, cancel := context.WithTimeout(f.ctx(ctx), 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(dctx, f.issuer)
	var mismatch *oidc.IssuerMismatchError
	if errors.As(err, &mismatch) && strings.TrimRight(mismatch.Discovered, "/") == f.issuer {
		// Gitea advertises its issuer with a trailing slash; accept that spelling.
		p, err = oidc.NewProvider(dctx, mismatch.Discovered)
	}
	if err != nil {
		f.lastErr = err
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	f.provider, f.lastErr = p, nil
	return p, nil
}

func (f *oidcFlow) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     f.cfg.ClientID,
		ClientSecret: f.cfg.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  f.redirect,
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}
}

// oidcState travels in the HMAC-signed __Host-lookout_oidc cookie between start and callback.
type oidcState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"r,omitempty"`
	Expires  int64  `json:"e"` // unix seconds
	// Linking from the account page (ssolink.go): Intent is "link", and the
	// identity goes to User, if the callback comes back on Session.
	Intent  string `json:"i,omitempty"`
	User    string `json:"u,omitempty"`
	Session string `json:"sid,omitempty"`
	// Invite is a site invite token (StartInviteSSO, invites.go).
	Invite string `json:"inv,omitempty"`
}

func (f *oidcFlow) mac(payload string) []byte {
	m := hmac.New(sha256.New, f.key)
	m.Write([]byte("oidc-state|" + payload))
	return m.Sum(nil)
}

func (f *oidcFlow) seal(st oidcState) string {
	b, _ := json.Marshal(st)
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + base64.RawURLEncoding.EncodeToString(f.mac(payload))
}

var errBadState = errors.New("invalid oidc state")

func (f *oidcFlow) open(v string) (*oidcState, error) {
	payload, sig, ok := strings.Cut(v, ".")
	if !ok {
		return nil, errBadState
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, f.mac(payload)) {
		return nil, errBadState
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, errBadState
	}
	var st oidcState
	if err := json.Unmarshal(b, &st); err != nil || st.State == "" || st.Nonce == "" || st.Verifier == "" {
		return nil, errBadState
	}
	if f.now().Unix() >= st.Expires {
		return nil, errBadState
	}
	return &st, nil
}

func randomString() string {
	raw, _ := newSecret()
	return raw
}

// flexBool accepts true, false, "true" and "false" (providers differ).
type flexBool bool

func (b *flexBool) UnmarshalJSON(v []byte) error {
	*b = strings.Trim(string(v), `"`) == "true"
	return nil
}

type ssoClaims struct {
	PreferredUsername string   `json:"preferred_username"`
	Email             string   `json:"email"`
	EmailVerified     flexBool `json:"email_verified"`
}

// ssoError is a refusal the visitor sees: status and message. reason is for
// the log (Info), and never holds a code or a token.
type ssoError struct {
	status int
	msg    string
	reason string
}

func (e *ssoError) Error() string { return e.msg }

func ssoFail(status int, msg string) error { return &ssoError{status: status, msg: msg, reason: msg} }

// msgSSOFailed is every callback failure the visitor could cause or has to
// retry: a stale or foreign state, a replayed code, a bad token.
func msgSSOFailed(name string) string { return "Sign-in with " + name + " didn't complete. Try again." }

// errSetupPending refuses to provision while /setup is still open.
var errSetupPending = ssoFail(http.StatusForbidden, "Finish setup first: the first admin is created with the setup token in the server's data directory, or with the admin CLI. Then sign in here.")

func (s *Service) setOIDCCookie(w http.ResponseWriter, v string) {
	http.SetCookie(w, &http.Cookie{
		Name: OIDCCookie, Value: v, Path: "/", MaxAge: int(oidcStateTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, // the callback is a cross-site top-level GET
	})
}

func (s *Service) clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: OIDCCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// allowedBy reports whether LOOKOUT_OIDC_ALLOWED_USERS allows prof, and
// whether only through a plain name entry (a mutable claim) rather than a
// "sub:<subject>" entry.
func (s *Service) allowedBy(prof ssoProfile) (ok, byName bool) {
	for _, e := range s.d.Cfg.OIDC.AllowedUsers {
		if sub, isSub := strings.CutPrefix(e, "sub:"); isSub {
			if sub != "" && sub == prof.Subject {
				return true, false
			}
			continue
		}
		if prof.Username != "" && e == prof.Username {
			ok, byName = true, true
		}
	}
	return ok, byName
}

// oidcStart handles GET /login/sso (the "Sign in with ..." link): it
// redirects to the provider with PKCE (S256), state and nonce, and keeps them
// in a signed, short-lived cookie.
func (s *Service) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		s.d.Errors.NotFound(w, r)
		return
	}
	if ok, wait := s.allow(s.lim.oidc, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	u, err := s.beginOIDC(w, r, oidcState{Next: web.SafeNext(r.URL.Query().Get("next"))})
	if err != nil {
		s.oidcUnavailable(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u, http.StatusFound) // #nosec G710 -- the authorize URL comes from the configured issuer's discovery document
}

// beginOIDC fills st's state, nonce, PKCE verifier and expiry, sets the
// state cookie and returns the provider's authorize URL.
func (s *Service) beginOIDC(w http.ResponseWriter, r *http.Request, st oidcState) (string, error) {
	st.State, st.Nonce, st.Verifier = randomString(), randomString(), oauth2.GenerateVerifier()
	st.Expires = s.oidc.now().Add(oidcStateTTL).Unix()
	p, err := s.oidc.discover(r.Context())
	if err != nil {
		return "", err
	}
	s.setOIDCCookie(w, s.oidc.seal(st))
	return s.oidc.oauth(p).AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), nil
}

func (s *Service) oidcUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	s.d.Log.WarnContext(r.Context(), "oidc unavailable", "err", err)
	s.d.Errors.Error(w, r, http.StatusServiceUnavailable, "unavailable", s.d.Cfg.OIDC.Name+" is not reachable. Try again in a minute.")
}

// oidcCallback handles GET /login/sso/callback.
func (s *Service) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		s.d.Errors.NotFound(w, r)
		return
	}
	// The state is single use: drop the cookie whatever the outcome.
	s.clearOIDCCookie(w)
	if ok, wait := s.allow(s.lim.oidc, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	prof, st, err := s.oidcExchange(r)
	if err == nil {
		if st.Intent == intentLink {
			err = s.completeLink(w, r, st, prof)
		} else {
			err = s.completeSSO(w, r, st, prof)
		}
	}
	if err != nil {
		s.oidcFail(w, r, st, err)
	}
}

// oidcFail answers a failed callback. A refusal is a page with its message
// and status (never a 5xx); only an unexpected error is a server error.
func (s *Service) oidcFail(w http.ResponseWriter, r *http.Request, st *oidcState, err error) {
	var se *ssoError
	if !errors.As(err, &se) {
		s.serverError(w, r, err)
		return
	}
	s.d.Log.InfoContext(r.Context(), "oidc sign-in refused", "reason", se.reason, "status", se.status)
	if st != nil && st.Intent == intentLink {
		s.d.Errors.Error(w, r, se.status, apiErrorCode(se.status), se.msg)
		return
	}
	next := ""
	if st != nil {
		next = st.Next
	}
	s.loginForm(w, r, se.status, "", next, se.msg)
}

// completeSSO applies the sign-in rules (see the file comment).
func (s *Service) completeSSO(w http.ResponseWriter, r *http.Request, st *oidcState, prof ssoProfile) error {
	ctx := r.Context()
	ident, err := s.store.IdentityBySubject(ctx, prof.Provider, prof.Subject)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	allowed, byName := s.allowedBy(prof)
	if ident != nil {
		return s.signInLinked(w, r, st, prof, ident, allowed, byName)
	}
	if st.Invite != "" { // a site invite provisions this identity (invites.go)
		return s.completeInviteSSO(w, r, st, prof)
	}
	if !allowed {
		return &ssoError{http.StatusForbidden, "Your " + s.d.Cfg.OIDC.Name + " account isn't allowed to sign in here. Ask an admin for an invite.", "username not allowed"}
	}
	var uid string
	refused := false
	err = s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		// While /setup is pending, the first account (and so the first
		// admin) is the operator's to make: SSO never takes it. Checked
		// here, inside the write, so it can't race a setup submission.
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errSetupPending
		}
		if byName {
			var err error
			if refused, err = s.bindOrRefuseTx(ctx, tx, r, prof, "", false); err != nil || refused {
				return err
			}
		}
		var err error
		uid, err = s.provisionTx(ctx, tx, r, prof, s.ssoRole(prof.Subject, auth.RoleReader), "", false, "sso", nil)
		return err
	})
	switch {
	case errors.Is(err, ErrIdentityTaken):
		return ssoFail(http.StatusConflict, "This "+s.d.Cfg.OIDC.Name+" account is already linked to an account here. Sign in with it instead.")
	case err != nil:
		return err
	case refused:
		return s.errNameBound()
	}
	return s.ssoSignIn(w, r, uid, st.Next)
}

// signInLinked signs in an identity that is already linked, or refuses it:
// a username that has left the allowlist ends the user's sessions.
func (s *Service) signInLinked(w http.ResponseWriter, r *http.Request, st *oidcState, prof ssoProfile, ident *Identity, allowed, byName bool) error {
	ctx := r.Context()
	name := s.d.Cfg.OIDC.Name
	// An identity an invite provisioned stays allowed until its account is
	// disabled or removed; any other needs the allowlist.
	if !allowed && !ident.ViaInvite {
		err := s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
			if err := revokeAllTx(ctx, tx, ident.UserID); err != nil {
				return err
			}
			return auditTx(ctx, tx, s.ssoActor(r, ""), "sso.revoked", userTarget(ident.UserID),
				map[string]any{"provider": prof.Provider, "reason": "username not allowed"}, s.store.now())
		})
		if err != nil {
			return err
		}
		return &ssoError{http.StatusForbidden, "Your " + name + " account isn't allowed to sign in here.", "linked identity not allowed; sessions revoked"}
	}
	u, err := s.store.UserByID(ctx, ident.UserID)
	if err != nil {
		return err
	}
	if !u.Active() {
		return ssoFail(http.StatusForbidden, "This account is disabled.")
	}
	refused := false
	if err := s.d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if byName {
			var err error
			// A rename to a name another subject holds ends this user's access too.
			if refused, err = s.bindOrRefuseTx(ctx, tx, r, prof, u.ID, true); err != nil || refused {
				return err
			}
		}
		return updateIdentityTx(ctx, tx, ident.ID, prof, s.store.now())
	}); err != nil {
		return err
	}
	if refused {
		return s.errNameBound()
	}
	if err := s.promoteAdminSub(ctx, r, u, prof.Subject); err != nil {
		return err
	}
	return s.ssoSignIn(w, r, u.ID, st.Next)
}

// bindOrRefuseTx binds the name a plain allowlist entry let in (bindNameTx).
// When another subject holds it, the refusal is audited (and, with revoke,
// the user's sessions end) and refused is true; the caller returns
// errNameBound's page after the transaction commits that.
func (s *Service) bindOrRefuseTx(ctx context.Context, tx *sql.Tx, r *http.Request, prof ssoProfile, uid string, revoke bool) (refused bool, err error) {
	err = bindNameTx(ctx, tx, prof.Provider, prof.Username, prof.Subject, s.store.now())
	if !errors.Is(err, errNameBound) {
		return false, err
	}
	if revoke {
		if err := revokeAllTx(ctx, tx, uid); err != nil {
			return false, err
		}
	}
	target := ""
	if uid != "" {
		target = userTarget(uid)
	}
	return true, auditTx(ctx, tx, s.ssoActor(r, ""), "sso.refused", target, map[string]any{
		"provider": prof.Provider, "subject": prof.Subject, "username": prof.Username, "reason": "name_bound"}, s.store.now())
}

func (s *Service) errNameBound() error {
	return &ssoError{http.StatusBadRequest, msgSSOFailed(s.d.Cfg.OIDC.Name), "allowlisted name already bound to another subject"}
}

func (s *Service) ssoActor(r *http.Request, uid string) Actor {
	a := RequestActor(r)
	a.UserID, a.Via = uid, "sso"
	return a
}

// ssoRole is the role for a new SSO account: admin for a listed sub, else def.
func (s *Service) ssoRole(sub, def string) string {
	if slices.Contains(s.d.Cfg.OIDC.AdminSubs, sub) {
		return auth.RoleAdmin
	}
	return def
}

// promoteAdminSub makes u an admin when sub is in LOOKOUT_OIDC_ADMIN_SUBS.
// It is audited and mailed like any role change, and never demotes.
func (s *Service) promoteAdminSub(ctx context.Context, r *http.Request, u User, sub string) error {
	if u.Role == auth.RoleAdmin || s.ssoRole(sub, "") != auth.RoleAdmin {
		return nil
	}
	if err := s.store.SetRole(ctx, u.ID, auth.RoleAdmin, s.ssoActor(r, "")); err != nil {
		return err
	}
	s.notify(ctx, u, "role_changed", mail.Data{Role: auth.RoleAdmin})
	return nil
}

// provisionTx creates the account for an SSO identity and links it. email
// and verified are the address to try first ("": the provider's verified
// one); it is dropped when another account has it. via and extra describe the
// registration in the audit log.
func (s *Service) provisionTx(ctx context.Context, tx *sql.Tx, r *http.Request, prof ssoProfile, role, email string, verified bool, via string, extra map[string]any) (string, error) {
	now := s.store.now()
	nu := NewUser{Role: role}
	var err error
	if nu.Username, err = freeUsername(ctx, tx, prof.Username); err != nil {
		return "", err
	}
	if email == "" && prof.EmailVerified {
		email, verified = prof.Email, true
	}
	if email != "" {
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE email = ?)`, email).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			nu.Email, nu.EmailVerified = email, verified
		}
	}
	uid, err := createUserTx(ctx, tx, prepared{NewUser: nu}, now)
	if err != nil {
		return "", err
	}
	if err := linkIdentityTx(ctx, tx, uid, prof, via == "invite", now); err != nil {
		return "", err
	}
	details := map[string]any{"role": role, "provider": prof.Provider, "subject": prof.Subject, "by": via}
	for k, v := range extra {
		details[k] = v
	}
	return uid, auditTx(ctx, tx, s.ssoActor(r, uid), "user.register", userTarget(uid), details, now)
}

func (s *Service) ssoSignIn(w http.ResponseWriter, r *http.Request, uid, next string) error {
	if err := s.SignIn(w, r, uid, auth.MethodSSO); err != nil {
		return err
	}
	redirect(w, r, next)
	return nil
}

// oidcExchange checks the state cookie, redeems the code (with the PKCE
// verifier), verifies the ID token and nonce, and collects the claims. Every
// failure is the same generic 400, so the page tells a stale or foreign
// callback nothing; the reason goes to the log.
func (s *Service) oidcExchange(r *http.Request) (ssoProfile, *oidcState, error) {
	name := s.d.Cfg.OIDC.Name
	fail := func(reason string) (ssoProfile, *oidcState, error) {
		return ssoProfile{}, nil, &ssoError{http.StatusBadRequest, msgSSOFailed(name), reason}
	}
	c, err := r.Cookie(OIDCCookie)
	if err != nil {
		return fail("no state cookie")
	}
	st, err := s.oidc.open(c.Value)
	if err != nil {
		return fail("state cookie invalid or expired")
	}
	failSt := func(reason string) (ssoProfile, *oidcState, error) {
		return ssoProfile{}, st, &ssoError{http.StatusBadRequest, msgSSOFailed(name), reason}
	}
	q := r.URL.Query()
	if q.Get("error") != "" {
		return failSt("provider returned an error")
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 || q.Get("code") == "" {
		return failSt("state mismatch or no code")
	}
	p, err := s.oidc.discover(r.Context())
	if err != nil {
		s.d.Log.WarnContext(r.Context(), "oidc unavailable", "err", err)
		return failSt("provider unreachable")
	}
	ctx, cancel := context.WithTimeout(s.oidc.ctx(r.Context()), 20*time.Second)
	defer cancel()
	tok, err := s.oidc.oauth(p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return failSt("code exchange refused")
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return failSt("no id_token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: s.d.Cfg.OIDC.ClientID}).Verify(ctx, rawID)
	if err != nil {
		return failSt("id token rejected")
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
		return failSt("nonce mismatch")
	}
	if idt.Subject == "" || len(idt.Subject) > 255 {
		return failSt("no usable subject")
	}
	var claims ssoClaims
	if err := idt.Claims(&claims); err != nil {
		return failSt("claims unreadable")
	}
	if claims.PreferredUsername == "" {
		return failSt("no preferred_username")
	}
	prof := ssoProfile{Provider: s.oidc.issuer, Subject: idt.Subject, Username: claims.PreferredUsername, EmailVerified: bool(claims.EmailVerified)}
	if e, err := NormalizeEmail(claims.Email); err == nil {
		prof.Email = e
	} else {
		prof.EmailVerified = false
	}
	return prof, st, nil
}

// freeUsername turns a provider username into a valid, unused local name.
// It never reuses an existing account's name: "ann" becomes "ann-2".
func freeUsername(ctx context.Context, tx *sql.Tx, want string) (string, error) {
	base := sanitizeUsername(want)
	taken := func(name string) (bool, error) {
		var t bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, name).Scan(&t)
		return t, err
	}
	for i := 1; i <= 50; i++ {
		cand := base
		if i > 1 {
			suffix := fmt.Sprintf("-%d", i)
			cand = strings.TrimRight(trimTo(base, 32-len(suffix)), "-._") + suffix
		}
		t, err := taken(cand)
		if err != nil {
			return "", err
		}
		if !t {
			return cand, nil
		}
	}
	raw, _ := newSecret()
	return trimTo(base, 23) + "-" + strings.ToLower(hex.EncodeToString([]byte(raw))[:8]), nil
}

func sanitizeUsername(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			b.WriteRune(r)
		case b.Len() > 0:
			b.WriteRune('-')
		}
	}
	out := strings.TrimLeft(b.String(), "-._")
	out = strings.TrimRight(trimTo(out, 32), "-._")
	if out == "" {
		return "user"
	}
	return out
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
