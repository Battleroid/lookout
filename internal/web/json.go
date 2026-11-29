package web

import (
	"encoding/json"
	"net/http"
	"strings"
)

// IsAPI reports whether r is addressed to the JSON API.
func IsAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

// JSON writes v as a JSON response with the given status.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// APIError writes {"error":{"code":code,"message":msg}}.
func APIError(w http.ResponseWriter, status int, code, msg string) {
	JSON(w, status, map[string]map[string]string{"error": {"code": code, "message": msg}})
}
