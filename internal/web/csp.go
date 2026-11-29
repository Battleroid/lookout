package web

import "strings"

// NewCSP builds the one policy every page gets. Scripts and styles come only
// from the app's own /static/ path, so nothing else on the origin can ever run
// as script or style.
func NewCSP(origin string) string {
	return strings.Join([]string{
		"default-src 'none'",
		"script-src " + origin + "/static/",
		"style-src " + origin + "/static/",
		"img-src 'self' data: blob:",
		"font-src 'self'",
		"connect-src 'self'",
		"form-action 'self'",
		"base-uri 'none'",
		"frame-ancestors 'none'",
	}, "; ")
}
