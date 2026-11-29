package accounts_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

func loginFrom(t *testing.T, s *testutil.Server, c *http.Client, addr, who, password string) int {
	t.Helper()
	res, _ := s.Post(t, c, "/login", url.Values{"username": {who}, "password": {password}}, func(r *http.Request) {
		r.Header.Set("X-Forwarded-For", addr)
	})
	return res.StatusCode
}

// Failures from one address can't lock the account out for another. The budget
// is per (login string, address), the same for a name an account has and one
// it doesn't: a correct password from the locked address is still refused, a
// name no account has runs out on exactly the same schedule, and the lockout
// never shows that a username and an email belong to one account.
func TestLoginLockoutPerAddress(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("TRUSTED_PROXIES", "127.0.0.1/32,::1/128"))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	const attacker, victim = "203.0.113.7", "198.51.100.9"

	a := s.Client()
	known := []int{}
	for range 6 {
		known = append(known, loginFrom(t, s, a, attacker, "ann", "not the password"))
	}
	if known[4] != http.StatusUnauthorized || known[5] != http.StatusTooManyRequests {
		t.Fatalf("attacker codes %v", known)
	}
	if st := loginFrom(t, s, a, attacker, "ann", pw); st != http.StatusTooManyRequests {
		t.Errorf("correct password from the locked address: %d", st)
	}
	if st := loginFrom(t, s, a, attacker, "ANN@example.com", pw); st != http.StatusSeeOther {
		t.Errorf("the email is a different login string with its own budget: %d", st)
	}
	if st := loginFrom(t, s, s.Client(), victim, "ann", pw); st != http.StatusSeeOther {
		t.Fatalf("owner from another address: %d (locked out by a stranger)", st)
	}
	unknown := []int{}
	for range 6 {
		unknown = append(unknown, loginFrom(t, s, a, "203.0.113.50", "nobody", "not the password"))
	}
	for i := range known {
		if known[i] != unknown[i] {
			t.Fatalf("known %v, unknown %v: the lockout tells them apart", known, unknown)
		}
	}
}
