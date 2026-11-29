package mail

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"strings"
	texttemplate "text/template" //nolint:depguard // plain-text parts and subjects; the HTML part uses html/template
	"unicode"
)

//go:embed templates
var templateFS embed.FS

// The message kinds. templates/<kind>.txt is the plain-text part with the
// subject on its first line; templates/<kind>.html defines "band", "body" and
// "footer" for layout.html.
var kinds = []string{"invite", "password_reset", "password_changed", "new_signin", "mfa_changed", "role_changed", "account_removed", "email_changed", "test"}

const (
	maxField   = 200 // runes of any value placed into a message
	maxSubject = 200
)

var (
	texts = map[string]*texttemplate.Template{}
	pages = map[string]*htmltemplate.Template{}
)

func init() {
	for _, k := range kinds {
		texts[k] = texttemplate.Must(texttemplate.ParseFS(templateFS, "templates/"+k+".txt"))
		pages[k] = htmltemplate.Must(htmltemplate.ParseFS(templateFS, "templates/layout.html", "templates/"+k+".html"))
	}
}

// Data is what the templates see; each template uses the fields it needs.
// Every value is cut to one line by Render.
type Data struct {
	SiteName string
	BaseURL  string // the configured public URL, the only origin a link may have
	Username string
	Link     string // BaseURL plus a path; see URL
	IP       string
	When     string
	Method   string
	Role     string
	Expires  string
	Address  string // an email address, already masked when it names a new one
}

// URL joins the configured base URL and a path ("/invite/x"). Links are
// always built this way, never from a request's Host header.
func URL(baseURL, path string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
}

// oneLine collapses all whitespace (newlines included) to single spaces,
// drops control characters and cuts to max runes: values end up in subjects,
// where a newline would be a header injection.
func oneLine(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && !unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

// view is Data after cleaning, plus the subject for the HTML title.
type view struct {
	Data
	Subject string
}

// Render builds the message for a template kind. data must be a Data. The
// result has no recipient: the caller sets To. A Link outside BaseURL is an
// error.
func Render(name string, data any) (Message, error) {
	d, ok := data.(Data)
	if !ok {
		return Message{}, fmt.Errorf("mail: template data must be mail.Data, got %T", data)
	}
	tt, ok := texts[name]
	if !ok {
		return Message{}, fmt.Errorf("mail: unknown template %q", name)
	}
	v := view{Data: Data{
		SiteName: oneLine(d.SiteName, maxField), BaseURL: oneLine(d.BaseURL, 2048), Username: oneLine(d.Username, maxField),
		Link: oneLine(d.Link, 2048), IP: oneLine(d.IP, maxField), When: oneLine(d.When, maxField),
		Method: oneLine(d.Method, maxField), Role: oneLine(d.Role, maxField), Expires: oneLine(d.Expires, maxField), Address: oneLine(d.Address, maxField),
	}}
	if v.Link != "" {
		base := strings.TrimRight(v.BaseURL, "/") + "/"
		if v.BaseURL == "" || !strings.HasPrefix(v.Link, base) {
			return Message{}, errors.New("mail: link is not under the base URL")
		}
	}
	var txt bytes.Buffer
	if err := tt.Execute(&txt, v); err != nil {
		return Message{}, err
	}
	subject, text, _ := strings.Cut(strings.TrimLeft(txt.String(), "\n"), "\n")
	v.Subject = oneLine(subject, maxSubject)
	var page bytes.Buffer
	if err := pages[name].ExecuteTemplate(&page, "layout", v); err != nil {
		return Message{}, err
	}
	return Message{Subject: v.Subject, Text: strings.TrimLeft(text, "\n"), HTML: page.String()}, nil
}
