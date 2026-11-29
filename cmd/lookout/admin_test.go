package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adminEnv(dir string) func(string) string {
	m := map[string]string{
		"LOOKOUT_DATA_DIR": dir, "LOOKOUT_BASE_URL": "https://lookout.example.com",
		"LOOKOUT_SECRET_KEY": "0123456789abcdef0123456789abcdef",
	}
	return func(k string) string { return m[k] }
}

func adminRun(env func(string) string, stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(context.Background(), append([]string{"admin"}, args...), strings.NewReader(stdin), &out, &errb, env)
	return code, out.String(), errb.String()
}

func TestCreateUserRemovesSetupToken(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "setup-token")
	if err := os.WriteFile(tok, []byte("pending\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := adminRun(adminEnv(dir), "a temporary password\n", "create-user", "--username", "root", "--email", "root@example.com", "--admin", "--password-stdin")
	if code != 0 {
		t.Fatalf("create-user: %d %q", code, errs)
	}
	if _, err := os.Stat(tok); !os.IsNotExist(err) {
		t.Errorf("the setup token survived create-user: %v", err)
	}
}

func TestAdminCLI(t *testing.T) {
	env := adminEnv(t.TempDir())
	const secret = "a temporary password"

	code, out, errs := adminRun(env, secret+"\n", "create-user", "--username", "root", "--email", "root@example.com", "--admin", "--keep-password", "--password-stdin")
	if code != 0 || !strings.Contains(out, "created admin root") {
		t.Fatalf("create admin: %d %q %q", code, out, errs)
	}
	code, out, errs = adminRun(env, secret+"\n", "create-user", "--username", "ann", "--email", "ann@example.com", "--password-stdin")
	if code != 0 || !strings.Contains(out, "created reader ann") {
		t.Fatalf("create reader: %d %q %q", code, out, errs)
	}
	code, out, errs = adminRun(env, "", "list-users")
	if code != 0 {
		t.Fatalf("list-users: %d %q", code, errs)
	}
	for _, want := range []string{"root", "admin", "ann", "reader", "active", "ann@example.com", "never"} {
		if !strings.Contains(out, want) {
			t.Errorf("list-users lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, secret) || strings.Contains(out, "$argon2") {
		t.Errorf("list-users shows a password or hash:\n%s", out)
	}

	// The password is read only from stdin: there is no flag for it.
	if code, _, _ := adminRun(env, "", "create-user", "--username", "x", "--email", "x@example.com", "--password", secret); code != 2 {
		t.Errorf("--password accepted: exit %d", code)
	}
	if code, _, errs := adminRun(env, "", "create-user", "--username", "x", "--email", "x@example.com"); code != 2 {
		t.Errorf("create-user without --password-stdin: exit %d %q", code, errs)
	}
	if code, _, errs := adminRun(env, "short\n", "create-user", "--username", "x", "--email", "x@example.com", "--password-stdin"); code != 1 || !strings.Contains(errs, "password") {
		t.Errorf("short password: exit %d %q", code, errs)
	}

	// The last admin can't be demoted; with a second admin it can.
	code, _, errs = adminRun(env, "", "set-role", "--username", "root", "--role", "reader")
	if code != 1 || !strings.Contains(errs, "last admin") {
		t.Errorf("set-role on the last admin: exit %d %q", code, errs)
	}
	if code, _, errs = adminRun(env, "", "set-role", "--username", "ann", "--role", "admin"); code != 0 {
		t.Fatalf("promote: %d %q", code, errs)
	}
	if code, _, errs = adminRun(env, "", "set-role", "--username", "root", "--role", "reader"); code != 0 {
		t.Errorf("demote with a second admin: %d %q", code, errs)
	}
	if code, _, errs = adminRun(env, "", "set-role", "--username", "nobody", "--role", "reader"); code != 1 || !strings.Contains(errs, "no user") {
		t.Errorf("unknown user: %d %q", code, errs)
	}

	code, out, errs = adminRun(env, "another long password\n", "reset-password", "--username", "ann", "--password-stdin")
	if code != 0 || !strings.Contains(out, "reset the password of ann") {
		t.Errorf("reset-password: %d %q %q", code, out, errs)
	}
	code, out, errs = adminRun(env, "", "reset-mfa", "--username", "ann")
	if code != 0 || !strings.Contains(out, "reset two-factor") {
		t.Errorf("reset-mfa: %d %q %q", code, out, errs)
	}
	if code, _, _ := adminRun(env, ""); code != 2 {
		t.Errorf("bare admin: exit %d", code)
	}
}
