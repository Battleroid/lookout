package web

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"mime"
	"net/http"
)

// CSRF issues and checks per-session request tokens. A token is the
// base64url HMAC-SHA256 of the session id under a key derived from the
// site secret, so it needs no storage and dies with the session.
type CSRF struct{ key []byte }

// NewCSRF derives the token key from secret (at least 32 bytes, which the
// config layer guarantees).
func NewCSRF(secret []byte) *CSRF {
	if len(secret) < 32 {
		panic("web: NewCSRF: secret shorter than 32 bytes")
	}
	k, err := hkdf.Key(sha256.New, secret, nil, "lookout csrf v1", 32)
	if err != nil {
		panic(err) // unreachable: SHA-256 and a 32-byte key length are valid
	}
	return &CSRF{key: k}
}

// Token is the token for a session.
func (c *CSRF) Token(sessionID string) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(sessionID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Valid reports, in constant time, whether token belongs to the session.
func (c *CSRF) Valid(sessionID, token string) bool {
	if sessionID == "" || token == "" {
		return false
	}
	return hmac.Equal([]byte(c.Token(sessionID)), []byte(token))
}

// unsafeMethod reports whether a method changes state.
func unsafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// requestToken is the token a request presents: the X-CSRF-Token header, else
// the csrf form field, read only from a urlencoded body so that a multipart or
// large-body route can never trigger a form parse here. Callers must have
// applied the body limits first.
func requestToken(r *http.Request) string {
	if t := r.Header.Get("X-CSRF-Token"); t != "" {
		return t
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		return ""
	}
	return r.PostFormValue("csrf")
}

type csrfKey struct{}

// withCSRFToken carries the signed-in session's token to the renderer.
func withCSRFToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, csrfKey{}, token)
}

func csrfTokenFrom(ctx context.Context) string {
	s, _ := ctx.Value(csrfKey{}).(string)
	return s
}
