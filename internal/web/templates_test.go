package web

import (
	"io/fs"
	"regexp"
	"testing"
)

// Templates carry no inline code: the CSP would block it, and it must not be
// a way around the policy.
func TestTemplatesHaveNoInlineCode(t *testing.T) {
	bad := map[string]*regexp.Regexp{
		"inline style attribute": regexp.MustCompile(`(?i)\sstyle\s*=`),
		"inline event handler":   regexp.MustCompile(`(?i)\son[a-z]+\s*=`),
		"script with a body":     regexp.MustCompile(`(?is)<script\b[^>]*>\s*[^<\s]`),
		"style element":          regexp.MustCompile(`(?i)<style`),
	}
	n := 0
	err := fs.WalkDir(templateFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := fs.ReadFile(templateFS, p)
		if err != nil {
			return err
		}
		for what, re := range bad {
			if re.Match(b) {
				t.Errorf("%s: %s", p, what)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no templates found")
	}
}
