package accounts

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/web"
)

// First-run setup: while there is no account, a one-time token in
// <DATA_DIR>/setup-token (mode 0600, valid 30 minutes, never logged, never in
// a URL) opens /setup, which creates the first admin. Once any account
// exists, /setup is a 404 whichever way the account was made.
const (
	setupTokenFile = "setup-token"
	setupTokenTTL  = 30 * time.Minute
)

// EnsureSetupToken keeps the setup token file in step with the users table:
// with users it removes the file; without, it keeps a fresh file and writes a
// new one when the file is missing, malformed or older than 30 minutes.
func (s *Service) EnsureSetupToken(ctx context.Context) error {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		return err
	}
	path := s.setupTokenPath()
	if n > 0 {
		return removeTokenFile(path)
	}
	if _, fresh := s.readSetupToken(); fresh {
		return nil
	}
	return s.writeSetupToken()
}

func removeTokenFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveSetupTokenIfUsers deletes a pending setup token in dataDir once any
// account exists. The CLI calls it after create-user, which makes accounts
// without going through /setup.
func RemoveSetupTokenIfUsers(ctx context.Context, st *Store, dataDir string) error {
	n, err := st.CountUsers(ctx)
	if err != nil || n == 0 {
		return err
	}
	return removeTokenFile(filepath.Join(dataDir, setupTokenFile))
}

// readSetupToken returns the token in the file, and whether it is still
// valid (well formed and under 30 minutes old).
func (s *Service) readSetupToken() (token string, fresh bool) {
	path := s.setupTokenPath()
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	b, err := os.ReadFile(path) // #nosec G304 -- a fixed name under the data dir
	if err != nil {
		return "", false
	}
	token = strings.TrimSpace(string(b))
	if !validSecretShape(token) {
		return "", false
	}
	age := s.d.Clock().Sub(fi.ModTime())
	return token, age >= 0 && age < setupTokenTTL
}

// writeSetupToken replaces the file with a new token. The file is made
// 0600 under a temporary name and renamed over the old one, so it never
// exists with wider permissions, and a replaced file's mode is the new one.
func (s *Service) writeSetupToken() error {
	raw, _ := newSecret()
	path := s.setupTokenPath()
	f, err := os.CreateTemp(s.d.Cfg.DataDir, "setup-token-*") // mode 0600
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.WriteString(raw + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	if err := os.Chtimes(tmp, s.d.Clock(), s.d.Clock()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	s.d.Log.Info("setup token written to " + filepath.Clean(path))
	return nil
}

func (s *Service) removeSetupToken() {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if err := os.Remove(s.setupTokenPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.d.Log.Warn("remove setup token", "err", err)
	}
}

func (s *Service) setupForm(w http.ResponseWriter, r *http.Request, status int, token, username, email, msg string) {
	s.d.Render.Page(w, r, status, "auth/setup", web.View{Title: "Set up", Path: r.URL.Path, Data: map[string]any{
		"Token": token, "Username": username, "Email": email, "Error": msg,
	}})
}

// setupPage handles GET /setup: the form, or a 404 once an account exists.
// The token is never read from the URL.
func (s *Service) setupPage(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.CountUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		s.d.Errors.NotFound(w, r)
		return
	}
	s.setupForm(w, r, http.StatusOK, "", "", "", "")
}

// setupSubmit handles POST /setup: checks the token, creates the first admin
// and signs them in.
func (s *Service) setupSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	n, err := s.store.CountUsers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		s.d.Errors.NotFound(w, r)
		return
	}
	if ok, wait := s.allow(s.lim.setup, r); !ok {
		s.tooMany(w, r, wait)
		return
	}
	// PostFormValue, never FormValue: the token is not accepted from the URL.
	token := strings.TrimSpace(r.PostFormValue("token"))
	want, fresh := s.readSetupToken()
	if !fresh {
		// Missing, malformed or expired: replace it (this re-counts users, so a
		// token is never made once setup has closed), and refuse this one.
		if err := s.EnsureSetupToken(ctx); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.setupForm(w, r, http.StatusForbidden, "", "", "", "The setup token has expired. A new one was written to the server's data directory.")
		return
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(want)) != 1 {
		s.setupForm(w, r, http.StatusForbidden, "", strings.TrimSpace(r.PostFormValue("username")), strings.TrimSpace(r.PostFormValue("email")), "That setup token is not right.")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	fail := func(msg string) { s.setupForm(w, r, http.StatusUnprocessableEntity, token, username, email, msg) }
	if err := ValidUsername(username); err != nil {
		fail("Usernames are 1–32 letters, digits, dots, dashes or underscores, starting with a letter or digit.")
		return
	}
	if email != "" {
		if email, err = NormalizeEmail(email); err != nil {
			fail("That email address doesn't look right.")
			return
		}
	}
	if err := auth.CheckPassword(password); err != nil {
		fail("Use a password of at least 10 characters.")
		return
	}
	// The admin's email counts as verified: they typed it at setup.
	u, err := s.store.CreateFirstAdmin(ctx, NewUser{Username: username, Email: email, EmailVerified: email != "", Password: password})
	if errors.Is(err, ErrHasUsers) {
		s.d.Errors.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.removeSetupToken()
	s.d.Log.InfoContext(ctx, "first admin created; setup is closed", "user", u.ID)
	if err := s.SignIn(w, r, u.ID, auth.MethodPassword); err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/")
}
