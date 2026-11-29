package accounts_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

const pw = "correct horse battery"

// createUser makes an account with the password pw.
func createUser(t *testing.T, s *testutil.Server, name, email, role string) accounts.User {
	t.Helper()
	u, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: name, Email: email, EmailVerified: email != "", Password: pw, Role: role}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// login posts the sign-in form from c.
func login(t *testing.T, s *testutil.Server, c *http.Client, who, password string, extra ...string) (*testutil.Response, string) {
	t.Helper()
	form := url.Values{"username": {who}, "password": {password}}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}
	return s.Post(t, c, "/login", form)
}

// signedIn reports whether c is signed in: GET /password is a reader page.
func signedIn(t *testing.T, s *testutil.Server, c *http.Client) bool {
	t.Helper()
	res, _ := s.Get(t, c, "/password")
	switch res.StatusCode {
	case http.StatusOK:
		return true
	case http.StatusSeeOther:
		if !strings.HasPrefix(res.Header.Get("Location"), "/login") {
			t.Fatalf("unexpected redirect %q", res.Header.Get("Location"))
		}
		return false
	}
	t.Fatalf("GET /password: %d", res.StatusCode)
	return false
}

func countAudit(t *testing.T, s *testutil.Server, action string) int {
	t.Helper()
	var n int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// authenticate resolves raw as a session cookie through the Authenticator.
func authenticate(t *testing.T, s *testutil.Server, raw string) *auth.Principal {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", s.URL+"/", nil)
	req.AddCookie(&http.Cookie{Name: accounts.SessionCookie, Value: raw})
	p, err := s.App.Accounts().Authenticate(req)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func accountsActor() accounts.Actor { return accounts.Actor{} }

func accountsNewUser(name, password string, must bool) accounts.NewUser {
	return accounts.NewUser{Username: name, Password: password, MustChangePassword: must}
}
