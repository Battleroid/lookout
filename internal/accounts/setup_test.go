package accounts_test

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/testutil"
)

func readToken(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func setupForm(token string) url.Values {
	return url.Values{"token": {token}, "username": {"root"}, "email": {"root@example.com"}, "password": {"a long enough password"}}
}

func TestSetupTokenLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "setup-token")

	// First start: the file is made 0600 and its path (not the token) is logged.
	var logs testutil.LogBuffer
	s := testutil.NewServer(t, testutil.Env("DATA_DIR", dir), testutil.LogTo(&logs))
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	tok := readToken(t, path)
	if len(tok) != 43 {
		t.Fatalf("token %q", tok)
	}
	if !strings.Contains(logs.String(), "setup token written to "+path) || strings.Contains(logs.String(), tok) {
		t.Errorf("log: %s", logs.String())
	}

	// A restart within 30 minutes keeps the same bytes, and logs nothing new.
	s.Close()
	var logs2 testutil.LogBuffer
	s = testutil.NewServer(t, testutil.Env("DATA_DIR", dir), testutil.LogTo(&logs2))
	if got := readToken(t, path); got != tok {
		t.Error("token changed on a restart within 30 minutes")
	}
	if strings.Contains(logs2.String(), "setup token written") {
		t.Error("a kept token was announced again")
	}

	// A file 31 minutes old is replaced on the next start.
	s.Close()
	old := time.Now().Add(-31 * time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	var logs3 testutil.LogBuffer
	s = testutil.NewServer(t, testutil.Env("DATA_DIR", dir), testutil.LogTo(&logs3))
	tok2 := readToken(t, path)
	if tok2 == tok || !strings.Contains(logs3.String(), "setup token written to "+path) {
		t.Error("an expired token was kept")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("rewritten mode %v", fi.Mode().Perm())
	}

	// The form never takes the token from the URL.
	c := s.Client()
	res, body := s.Get(t, c, "/setup?token="+tok2)
	if res.StatusCode != 200 || strings.Contains(body, tok2) {
		t.Errorf("GET /setup?token=: %d, token echoed: %v", res.StatusCode, strings.Contains(body, tok2))
	}
	res, _ = s.Post(t, c, "/setup?token="+tok2, url.Values{"username": {"root"}, "password": {"a long enough password"}})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("POST /setup with the token only in the URL: %d", res.StatusCode)
	}
	if n, _ := s.App.Accounts().Store().CountUsers(t.Context()); n != 0 {
		t.Fatal("an account was made from a URL token")
	}
	if res, _ := s.Post(t, c, "/setup", setupForm(strings.Repeat("A", 43))); res.StatusCode != http.StatusForbidden {
		t.Errorf("wrong token: %d", res.StatusCode)
	}
	if res, _ := s.Post(t, c, "/setup", setupForm(tok2[:10])); res.StatusCode != http.StatusForbidden {
		t.Errorf("short token: %d", res.StatusCode)
	}

	// A token that ages out while the server runs is refused, deleted and replaced.
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if res, _ := s.Post(t, c, "/setup", setupForm(tok2)); res.StatusCode != http.StatusForbidden {
		t.Errorf("expired token: %d", res.StatusCode)
	}
	tok3 := readToken(t, path)
	if tok3 == tok2 {
		t.Fatal("expired token not replaced")
	}

	// Success: the admin exists and is signed in, the file is gone, setup is closed.
	if res, _ := s.Post(t, c, "/setup", url.Values{"token": {tok3}, "username": {"root"}, "password": {"short"}}); res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("short password: %d", res.StatusCode)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a rejected form consumed the token")
	}
	res, _ = s.Post(t, c, "/setup", setupForm(tok3))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("setup: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("token file still there: %v", err)
	}
	if !signedIn(t, s, c) {
		t.Error("not signed in after setup")
	}
	u, _ := s.App.Accounts().Store().UserByUsername(t.Context(), "root")
	if u.Role != "admin" || u.MustChangePassword {
		t.Errorf("admin %+v", u)
	}
	var method string
	_ = s.App.DB().R.QueryRow(`SELECT method FROM sessions`).Scan(&method)
	if method != "password" {
		t.Errorf("session method %q", method)
	}
	for _, m := range []string{"GET", "POST"} {
		var res *testutil.Response
		if m == "GET" {
			res, _ = s.Get(t, s.Client(), "/setup")
		} else {
			res, _ = s.Post(t, s.Client(), "/setup", setupForm(tok3))
		}
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s /setup after setup: %d", m, res.StatusCode)
		}
	}
	// A later start doesn't make another token, and removes a stray one.
	s.Close()
	if err := os.WriteFile(path, []byte(tok3+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testutil.NewServer(t, testutil.Env("DATA_DIR", dir))
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("a token file exists although accounts do")
	}
}

func TestSetupConcurrent(t *testing.T) {
	s := testutil.NewServer(t)
	tok := readToken(t, filepath.Join(s.DataDir, "setup-token"))
	var wg sync.WaitGroup
	codes := make([]int, 2)
	reqs := make([]*http.Request, 2)
	for i, name := range []string{"root", "rival"} {
		form := url.Values{"token": {tok}, "username": {name}, "password": {"a long enough password"}}
		reqs[i] = s.Request(t, "POST", "/setup", strings.NewReader(form.Encode()))
		reqs[i].Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	errs := make([]error, 2)
	for i := range reqs {
		wg.Add(1)
		go func() { // no t.Fatal off the test goroutine: collect and assert below
			defer wg.Done()
			res, err := s.Client().Do(reqs[i])
			if err != nil {
				errs[i] = err
				return
			}
			_ = res.Body.Close()
			codes[i] = res.StatusCode
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if codes[0]+codes[1] != http.StatusSeeOther+http.StatusNotFound || codes[0] == codes[1] {
		t.Fatalf("concurrent setup codes %v", codes)
	}
	if n, _ := s.App.Accounts().Store().CountUsers(t.Context()); n != 1 {
		t.Fatalf("%d users", n)
	}
}

func TestSetupClosedByOtherAccount(t *testing.T) {
	s := testutil.NewServer(t)
	path := filepath.Join(s.DataDir, "setup-token")
	tok := readToken(t, path)
	s.CreateUser(t, "cli-admin", "admin")
	if res, _ := s.Get(t, s.Client(), "/setup"); res.StatusCode != http.StatusNotFound {
		t.Errorf("GET /setup after a CLI user: %d", res.StatusCode)
	}
	if res, _ := s.Post(t, s.Client(), "/setup", setupForm(tok)); res.StatusCode != http.StatusNotFound {
		t.Errorf("POST /setup after a CLI user: %d", res.StatusCode)
	}
}
