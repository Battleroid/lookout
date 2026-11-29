package config

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

const goodKey = "0123456789abcdef0123456789abcdef" // 32 bytes

// validEnv returns a minimal valid environment; tests add or override keys.
func validEnv(kv ...string) map[string]string {
	m := map[string]string{"LOOKOUT_BASE_URL": "https://lookout.example.com", "LOOKOUT_SECRET_KEY": goodKey}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(validEnv("LOOKOUT_BASE_URL", "https://lookout.internal.example.com")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.InternalListen != "127.0.0.1:8081" || c.DataDir != "/data" || c.LogLevel != slog.LevelInfo {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.Origin() != "https://lookout.internal.example.com" {
		t.Fatalf("origin = %q", c.Origin())
	}
}

func TestLoadOverrides(t *testing.T) {
	c, err := Load(env(validEnv(
		"LOOKOUT_BASE_URL", "https://a.example",
		"LOOKOUT_LISTEN", ":9000",
		"LOOKOUT_INTERNAL_LISTEN", "127.0.0.1:9001",
		"LOOKOUT_DATA_DIR", "/var/lib/lookout",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9000" || c.InternalListen != "127.0.0.1:9001" || c.DataDir != "/var/lib/lookout" {
		t.Fatalf("unexpected: %+v", c)
	}
}

func TestLoadBaseURL(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr string
	}{
		{"https://lookout.internal.example.com/", "https://lookout.internal.example.com", ""},
		{"http://127.0.0.1:18080", "http://127.0.0.1:18080", ""},
		{"http://localhost:8080", "http://localhost:8080", ""},
		{"http://[::1]:8080", "http://[::1]:8080", ""},
		{"", "", "LOOKOUT_BASE_URL is required"},
		{"http://lookout.example.com", "", "must use https"},
		{"https://lookout.example.com/app", "", "must not have a path"},
		{"https://lookout.example.com/?x=1", "", "must not have a path"},
		{"lookout.example.com", "", "must be an absolute URL"},
		{"https://user:pass@lookout.example.com", "", "must not contain credentials"},
		{"user:pass@lookout.example", "", "must be an absolute URL"},
		{"https://h.example/#x", "", "must not have a path"},
		{"ftp://h.example", "", "must use https"},
		{"HTTPS://A.Example", "https://a.example", ""},
		{"http://localhost/", "http://localhost", ""},
		{"https://*", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a;b", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a\"b", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a'b", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a:", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a:0", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a:99999", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a b", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://-a.example", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a-.example", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://a..example", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://[zz]", "", "LOOKOUT_BASE_URL host is not a valid hostname"},
		{"https://192.0.2.10:8443", "https://192.0.2.10:8443", ""},
		{"https://[2001:db8::1]:443", "https://[2001:db8::1]:443", ""},
		{"https://a.example:65535", "https://a.example:65535", ""},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			c, err := Load(env(validEnv("LOOKOUT_BASE_URL", tc.in)))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "user") || (strings.Contains(tc.wantErr, "valid hostname") && strings.Contains(err.Error(), tc.in)) {
					t.Fatalf("error leaks credentials: %v", err)
				}
				if !reflect.DeepEqual(c, Config{}) {
					t.Fatalf("config on error = %+v, want zero", c)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.BaseURL != tc.want || c.Origin() != tc.want {
				t.Fatalf("BaseURL = %q, want %q", c.BaseURL, tc.want)
			}
		})
	}
}

func TestLoadLogLevel(t *testing.T) {
	base := "https://a.example"
	c, err := Load(env(validEnv("LOOKOUT_BASE_URL", base, "LOOKOUT_LOG_LEVEL", "debug")))
	if err != nil || c.LogLevel != slog.LevelDebug {
		t.Fatalf("debug: %v %v", c.LogLevel, err)
	}
	c, err = Load(env(validEnv("LOOKOUT_BASE_URL", base, "LOOKOUT_LOG_LEVEL", "WARN")))
	if err != nil || c.LogLevel != slog.LevelWarn {
		t.Fatalf("WARN: %v %v", c.LogLevel, err)
	}
	for _, bad := range []string{"loud", "info+2"} {
		_, err = Load(env(validEnv("LOOKOUT_BASE_URL", base, "LOOKOUT_LOG_LEVEL", bad)))
		if err == nil || !strings.Contains(err.Error(), "LOOKOUT_LOG_LEVEL") {
			t.Fatalf("%q: err = %v", bad, err)
		}
	}
}

func TestLoadCollectsAllErrors(t *testing.T) {
	_, err := Load(env(map[string]string{"LOOKOUT_LOG_LEVEL": "loud", "LOOKOUT_REQUIRE_MFA": "x"}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, s := range []string{"LOOKOUT_BASE_URL", "LOOKOUT_LOG_LEVEL", "LOOKOUT_SECRET_KEY", "LOOKOUT_REQUIRE_MFA"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("error %q missing %q", err, s)
		}
	}
}

func loadErr(t *testing.T, m map[string]string, want string) error {
	t.Helper()
	_, err := Load(env(m))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want containing %q", err, want)
	}
	return err
}

func TestSecretKey(t *testing.T) {
	m := validEnv()
	delete(m, "LOOKOUT_SECRET_KEY")
	loadErr(t, m, "LOOKOUT_SECRET_KEY is required")

	short := strings.Repeat("s", 31)
	err := loadErr(t, validEnv("LOOKOUT_SECRET_KEY", short), "at least 32 bytes")
	if strings.Contains(err.Error(), short) {
		t.Fatalf("error echoes the secret: %v", err)
	}

	f := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(f, []byte(goodKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadErr(t, validEnv("LOOKOUT_SECRET_KEY_FILE", f), "set LOOKOUT_SECRET_KEY or LOOKOUT_SECRET_KEY_FILE, not both")

	m = validEnv("LOOKOUT_SECRET_KEY_FILE", f)
	delete(m, "LOOKOUT_SECRET_KEY")
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if string(c.SecretKey) != goodKey {
		t.Fatalf("key from file = %q", c.SecretKey)
	}

	// A too-short key in a file must not leak its contents either.
	if err := os.WriteFile(f, []byte("tiny-secret-contents\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = loadErr(t, m, "at least 32 bytes")
	if strings.Contains(err.Error(), "tiny-secret-contents") {
		t.Fatalf("error echoes file contents: %v", err)
	}

	m["LOOKOUT_SECRET_KEY_FILE"] = filepath.Join(t.TempDir(), "missing")
	err = loadErr(t, m, "LOOKOUT_SECRET_KEY_FILE")
	if strings.Contains(err.Error(), "missing") || strings.Contains(err.Error(), filepath.Dir(m["LOOKOUT_SECRET_KEY_FILE"])) {
		t.Fatalf("error echoes the path: %v", err)
	}
}

func TestSecretFileEdgeCases(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	smtp := []string{"LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_FROM", "a@example.com", "LOOKOUT_SMTP_USERNAME", "u"}
	loadErr(t, validEnv(append(smtp, "LOOKOUT_SMTP_PASSWORD_FILE", empty)...), "LOOKOUT_SMTP_PASSWORD_FILE is empty")
	oidc := []string{"LOOKOUT_OIDC_ISSUER", "https://git.example.com", "LOOKOUT_OIDC_CLIENT_ID", "id"}
	loadErr(t, validEnv(append(oidc, "LOOKOUT_OIDC_CLIENT_SECRET_FILE", empty)...), "LOOKOUT_OIDC_CLIENT_SECRET_FILE is empty")
	m := validEnv("LOOKOUT_SECRET_KEY_FILE", empty)
	delete(m, "LOOKOUT_SECRET_KEY")
	loadErr(t, m, "LOOKOUT_SECRET_KEY_FILE is empty")

	full := filepath.Join(t.TempDir(), "full")
	if err := os.WriteFile(full, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loadErr(t, validEnv(append(smtp, "LOOKOUT_SMTP_PASSWORD", "p", "LOOKOUT_SMTP_PASSWORD_FILE", full)...), "set LOOKOUT_SMTP_PASSWORD or LOOKOUT_SMTP_PASSWORD_FILE, not both")
	loadErr(t, validEnv(append(oidc, "LOOKOUT_OIDC_CLIENT_SECRET", "s", "LOOKOUT_OIDC_CLIENT_SECRET_FILE", full)...), "set LOOKOUT_OIDC_CLIENT_SECRET or LOOKOUT_OIDC_CLIENT_SECRET_FILE, not both")

	c, err := Load(env(validEnv("LOOKOUT_SECRET_KEY", "  "+goodKey+"\n")))
	if err != nil || string(c.SecretKey) != goodKey {
		t.Fatalf("inline secret not trimmed: %q %v", c.SecretKey, err)
	}
}

func TestSMTPCleartextCredentials(t *testing.T) {
	base := []string{"LOOKOUT_SMTP_FROM", "a@example.com", "LOOKOUT_SMTP_TLS", "none"}
	loadErr(t, validEnv(append(base, "LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_USERNAME", "u")...), "LOOKOUT_SMTP_TLS=none would send credentials in cleartext")
	loadErr(t, validEnv(append(base, "LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_USERNAME", "u", "LOOKOUT_SMTP_PASSWORD", "p")...), "cleartext")
	for _, h := range []string{"localhost", "127.0.0.1"} {
		if _, err := Load(env(validEnv(append(base, "LOOKOUT_SMTP_HOST", h, "LOOKOUT_SMTP_USERNAME", "u", "LOOKOUT_SMTP_PASSWORD", "p")...))); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
	}
	if _, err := Load(env(validEnv(append(base, "LOOKOUT_SMTP_HOST", "relay.example.com")...))); err != nil {
		t.Fatalf("no credentials: %v", err)
	}
}

func TestTrustedProxies(t *testing.T) {
	c, err := Load(env(validEnv("LOOKOUT_TRUSTED_PROXIES", "10.0.0.0/8, 172.16.0.1")))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.1/32")}
	if !reflect.DeepEqual(c.TrustedProxies, want) {
		t.Fatalf("proxies = %v, want %v", c.TrustedProxies, want)
	}
	err = loadErr(t, validEnv("LOOKOUT_TRUSTED_PROXIES", "nope"), "LOOKOUT_TRUSTED_PROXIES")
	if strings.Contains(err.Error(), "nope") {
		t.Fatalf("error echoes the value: %v", err)
	}
}

func TestRequireMFA(t *testing.T) {
	c, err := Load(env(validEnv()))
	if err != nil || c.RequireMFA != "all" {
		t.Fatalf("default = %q, %v", c.RequireMFA, err)
	}
	for _, v := range []string{"off", "admins", "all"} {
		c, err := Load(env(validEnv("LOOKOUT_REQUIRE_MFA", v)))
		if err != nil || c.RequireMFA != v {
			t.Fatalf("%s: %q, %v", v, c.RequireMFA, err)
		}
	}
	loadErr(t, validEnv("LOOKOUT_REQUIRE_MFA", "sometimes"), "LOOKOUT_REQUIRE_MFA")
}

func TestOIDC(t *testing.T) {
	c, err := Load(env(validEnv()))
	if err != nil || c.OIDCEnabled() {
		t.Fatalf("disabled by default: %v %v", c.OIDCEnabled(), err)
	}
	loadErr(t, validEnv("LOOKOUT_OIDC_ISSUER", "http://git.example.com"), "LOOKOUT_OIDC_ISSUER must be an https URL")
	loadErr(t, validEnv("LOOKOUT_OIDC_ISSUER", "https://git.example.com"), "LOOKOUT_OIDC_CLIENT_ID is required")
	loadErr(t, validEnv("LOOKOUT_OIDC_ISSUER", "https://git.example.com", "LOOKOUT_OIDC_CLIENT_ID", "id"), "LOOKOUT_OIDC_CLIENT_SECRET is required")

	c, err = Load(env(validEnv(
		"LOOKOUT_OIDC_ISSUER", "https://git.example.com",
		"LOOKOUT_OIDC_CLIENT_ID", "id",
		"LOOKOUT_OIDC_CLIENT_SECRET", "s3cret-value",
		"LOOKOUT_OIDC_ALLOWED_USERS", "Alice, bob",
		"LOOKOUT_OIDC_ADMIN_SUBS", "sub1, sub2",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if !c.OIDCEnabled() || c.OIDC.Name != "Gitea" || c.OIDC.ClientSecret != "s3cret-value" {
		t.Fatalf("oidc = %+v", c.OIDC)
	}
	if !reflect.DeepEqual(c.OIDC.AllowedUsers, []string{"Alice", "bob"}) || !reflect.DeepEqual(c.OIDC.AdminSubs, []string{"sub1", "sub2"}) {
		t.Fatalf("lists = %+v", c.OIDC)
	}

	// The secret may come from a file, and is never echoed in errors.
	f := filepath.Join(t.TempDir(), "oidc")
	if err := os.WriteFile(f, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(env(validEnv("LOOKOUT_OIDC_ISSUER", "https://git.example.com", "LOOKOUT_OIDC_CLIENT_ID", "id", "LOOKOUT_OIDC_CLIENT_SECRET_FILE", f)))
	if err != nil || c.OIDC.ClientSecret != "file-secret" {
		t.Fatalf("file secret = %q, %v", c.OIDC.ClientSecret, err)
	}
	err = loadErr(t, validEnv("LOOKOUT_OIDC_ISSUER", "http://x.example", "LOOKOUT_OIDC_CLIENT_SECRET", "leak-me"), "LOOKOUT_OIDC_ISSUER")
	if strings.Contains(err.Error(), "leak-me") {
		t.Fatalf("error echoes the secret: %v", err)
	}
}

func TestSMTP(t *testing.T) {
	c, err := Load(env(validEnv()))
	if err != nil || c.MailEnabled() {
		t.Fatalf("disabled by default: %v %v", c.MailEnabled(), err)
	}
	loadErr(t, validEnv("LOOKOUT_SMTP_HOST", "smtp.example.com"), "LOOKOUT_SMTP_FROM is required")
	loadErr(t, validEnv("LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_FROM", "not an address"), "LOOKOUT_SMTP_FROM")
	loadErr(t, validEnv("LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_FROM", "a@example.com", "LOOKOUT_SMTP_TLS", "ftp"), "LOOKOUT_SMTP_TLS")
	loadErr(t, validEnv("LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_FROM", "a@example.com", "LOOKOUT_SMTP_PORT", "70000"), "LOOKOUT_SMTP_PORT")

	for tls, port := range map[string]int{"": 465, "tls": 465, "starttls": 587, "none": 25} {
		c, err := Load(env(validEnv("LOOKOUT_SMTP_HOST", "smtp.example.com", "LOOKOUT_SMTP_FROM", "Lookout <a@example.com>", "LOOKOUT_SMTP_TLS", tls)))
		if err != nil {
			t.Fatalf("%q: %v", tls, err)
		}
		if !c.MailEnabled() || c.SMTP.Port != port {
			t.Fatalf("tls %q: smtp = %+v", tls, c.SMTP)
		}
		if tls == "" && c.SMTP.TLS != "tls" {
			t.Fatalf("default tls = %q", c.SMTP.TLS)
		}
	}
	c, err = Load(env(validEnv("LOOKOUT_SMTP_HOST", "h.example.com", "LOOKOUT_SMTP_FROM", "a@example.com", "LOOKOUT_SMTP_PORT", "2525")))
	if err != nil || c.SMTP.Port != 2525 {
		t.Fatalf("port override: %+v %v", c.SMTP, err)
	}
	err = loadErr(t, validEnv("LOOKOUT_SMTP_HOST", "h.example.com", "LOOKOUT_SMTP_PASSWORD", "hunter2-pass", "LOOKOUT_SMTP_TLS", "ftp"), "LOOKOUT_SMTP_")
	if strings.Contains(err.Error(), "hunter2-pass") {
		t.Fatalf("error echoes the password: %v", err)
	}
}

func TestHostAndSecure(t *testing.T) {
	c, err := Load(env(validEnv("LOOKOUT_BASE_URL", "https://lookout.example.com:8443")))
	if err != nil {
		t.Fatal(err)
	}
	if c.Host() != "lookout.example.com" || !c.Secure() {
		t.Fatalf("host = %q secure = %v", c.Host(), c.Secure())
	}
	c, err = Load(env(validEnv("LOOKOUT_BASE_URL", "http://127.0.0.1:8080")))
	if err != nil || c.Host() != "127.0.0.1" || c.Secure() {
		t.Fatalf("loopback: %q %v %v", c.Host(), c.Secure(), err)
	}
}
