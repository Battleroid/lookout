package config

import (
	"log/slog"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(map[string]string{"LOOKOUT_BASE_URL": "https://lookout.internal.example.com"}))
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
	c, err := Load(env(map[string]string{
		"LOOKOUT_BASE_URL":        "https://a.example",
		"LOOKOUT_LISTEN":          ":9000",
		"LOOKOUT_INTERNAL_LISTEN": "127.0.0.1:9001",
		"LOOKOUT_DATA_DIR":        "/var/lib/lookout",
	}))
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
			c, err := Load(env(map[string]string{"LOOKOUT_BASE_URL": tc.in}))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "user") || (strings.Contains(tc.wantErr, "valid hostname") && strings.Contains(err.Error(), tc.in)) {
					t.Fatalf("error leaks credentials: %v", err)
				}
				if c != (Config{}) {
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
	c, err := Load(env(map[string]string{"LOOKOUT_BASE_URL": base, "LOOKOUT_LOG_LEVEL": "debug"}))
	if err != nil || c.LogLevel != slog.LevelDebug {
		t.Fatalf("debug: %v %v", c.LogLevel, err)
	}
	c, err = Load(env(map[string]string{"LOOKOUT_BASE_URL": base, "LOOKOUT_LOG_LEVEL": "WARN"}))
	if err != nil || c.LogLevel != slog.LevelWarn {
		t.Fatalf("WARN: %v %v", c.LogLevel, err)
	}
	for _, bad := range []string{"loud", "info+2"} {
		_, err = Load(env(map[string]string{"LOOKOUT_BASE_URL": base, "LOOKOUT_LOG_LEVEL": bad}))
		if err == nil || !strings.Contains(err.Error(), "LOOKOUT_LOG_LEVEL") {
			t.Fatalf("%q: err = %v", bad, err)
		}
	}
}

func TestLoadCollectsAllErrors(t *testing.T) {
	_, err := Load(env(map[string]string{"LOOKOUT_LOG_LEVEL": "loud"}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, s := range []string{"LOOKOUT_BASE_URL", "LOOKOUT_LOG_LEVEL"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("error %q missing %q", err, s)
		}
	}
}
