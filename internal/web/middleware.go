package web

import (
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

// statusWriter records the response status for the request log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// recoverPanic turns a panic into a plain 500 and logs it with the stack.
func recoverPanic(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				log.ErrorContext(r.Context(), "panic", "request_id", RequestID(r.Context()), "pattern", r.Pattern, "err", v, "stack", string(debug.Stack()))
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requestLog logs one line per request: method, matched route pattern, status
// and duration. The path and query are never logged, since a URL may carry a
// token. observe, if not nil, also gets the route pattern, method, status and
// duration; the catch-all "/" (the not-found page) counts as route "other".
func requestLog(log *slog.Logger, observe func(route, method string, status int, d time.Duration), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		pattern := r.Pattern // set by the mux on this request
		if pattern == "" {
			pattern = "unmatched"
		}
		if observe != nil {
			route := pattern
			if route == "unmatched" || route == "/" {
				route = "other"
			}
			observe(route, r.Method, sw.status, time.Since(start))
		}
		log.LogAttrs(r.Context(), levelFor(sw.status), "request",
			slog.String("request_id", RequestID(r.Context())),
			slog.String("method", r.Method),
			slog.String("pattern", pattern),
			slog.Int("status", sw.status),
			slog.Int64("dur_ms", time.Since(start).Milliseconds()),
		)
	})
}

func levelFor(status int) slog.Level {
	if status >= 500 {
		return slog.LevelError
	}
	return slog.LevelInfo
}

// securityHeaders sets the headers every response carries.
func securityHeaders(csp string, hsts bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// staticGuard answers a plain 404 to any /static/ request whose path is not
// already canonical (an empty, "." or ".." segment). ServeMux would otherwise
// clean such a path and answer with a 301/307 redirect. It runs before the mux
// and looks at the decoded path, so %2e%2e is covered as well.
func staticGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p == "/static" || strings.HasPrefix(p, "/static/") {
			segs := strings.Split(strings.TrimPrefix(p, "/static/"), "/")
			for i, seg := range segs {
				last := i == len(segs)-1
				if p == "/static" || seg == "." || seg == ".." || (seg == "" && !last) {
					http.NotFound(w, r)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
