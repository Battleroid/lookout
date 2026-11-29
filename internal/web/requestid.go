package web

import (
	"context"
	"net/http"

	"github.com/Battleroid/lookout/internal/ids"
)

type requestIDKey struct{}

// requestID gives every request a fresh id, sent back as X-Request-ID and
// logged. An inbound X-Request-ID is never trusted or echoed.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ids.New()
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

// RequestID returns the request's id ("" outside the router).
func RequestID(ctx context.Context) string {
	s, _ := ctx.Value(requestIDKey{}).(string)
	return s
}
