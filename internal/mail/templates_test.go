package mail

import (
	"strings"
	"testing"
)

var allKinds = []string{"invite", "password_reset", "password_changed", "new_signin", "mfa_changed", "role_changed", "account_removed", "email_changed", "test"}

func sample() Data {
	return Data{
		SiteName: "Lookout", BaseURL: "https://lookout.example.com", Username: "ann",
		Link: "https://lookout.example.com/invite/abc", IP: "203.0.113.7", When: "2026-11-28 10:00 UTC",
		Method: "password", Role: "reader", Expires: "7 days",
	}
}

func TestTemplatesRender(t *testing.T) {
	for _, k := range allKinds {
		m, err := Render(k, sample())
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		if m.Subject == "" || strings.ContainsAny(m.Subject, "\r\n") {
			t.Errorf("%s: subject %q", k, m.Subject)
		}
		if m.Text == "" || strings.HasPrefix(m.Text, m.Subject) {
			t.Errorf("%s: text %q", k, m.Text)
		}
		if strings.Contains(strings.ToLower(m.HTML), "<script") || !strings.Contains(m.HTML, "<html") {
			t.Errorf("%s: html", k)
		}
		if strings.Contains(m.Text, "<no value>") || strings.Contains(m.HTML, "&lt;no value&gt;") {
			t.Errorf("%s: missing field", k)
		}
	}
	if _, err := Render("nope", sample()); err == nil {
		t.Error("unknown template rendered")
	}
	if _, err := Render("test", "not data"); err == nil {
		t.Error("wrong data type rendered")
	}
}

func TestRenderContent(t *testing.T) {
	m, _ := Render("new_signin", sample())
	for _, want := range []string{"203.0.113.7", "password", "2026-11-28 10:00 UTC"} {
		if !strings.Contains(m.Text, want) || !strings.Contains(m.HTML, want) {
			t.Errorf("new_signin lacks %q", want)
		}
	}
	m, _ = Render("invite", sample())
	if !strings.Contains(m.Text, "https://lookout.example.com/invite/abc") || !strings.Contains(m.HTML, `href="https://lookout.example.com/invite/abc"`) {
		t.Error("invite link missing")
	}
}

func TestRenderSanitises(t *testing.T) {
	d := sample()
	d.Username = "Mallory\r\nBcc: victim@example.com <script>alert(1)</script>"
	d.IP = "1.2.3.4\nX: y"
	for _, k := range allKinds {
		m, err := Render(k, d)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(m.Subject, "\r\n") {
			t.Errorf("%s: subject %q", k, m.Subject)
		}
		if strings.Contains(m.HTML, "<script>") {
			t.Errorf("%s: unescaped markup", k)
		}
	}
	long := sample()
	long.Username = strings.Repeat("é", 2000)
	if m, _ := Render("role_changed", long); len([]rune(m.Subject)) > 200 {
		t.Errorf("subject has %d runes", len([]rune(m.Subject)))
	}
}

// A link must sit under BaseURL; anything else is refused.
func TestRenderRefusesForeignLink(t *testing.T) {
	for _, l := range []string{"https://evil.com/x", "javascript:alert(1)", "https://lookout.example.com.evil.com/x", "//evil.com"} {
		d := sample()
		d.Link = l
		if _, err := Render("invite", d); err == nil {
			t.Errorf("link %q accepted", l)
		}
	}
	d := sample()
	d.Link = ""
	if _, err := Render("mfa_changed", d); err != nil {
		t.Errorf("a message without a link: %v", err)
	}
}

func TestLinkHelper(t *testing.T) {
	if got := URL("https://lookout.example.com/", "/invite/x"); got != "https://lookout.example.com/invite/x" {
		t.Errorf("got %q", got)
	}
}
