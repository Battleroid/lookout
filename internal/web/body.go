package web

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
)

// Default body limits. Unless a route declares LargeBody, its request body is
// limited to MaxFormBody bytes that must arrive within BodyReadTimeout, and
// multipart/form-data is refused, so no handler parses an anonymous upload.
const (
	MaxFormBody     = 1 << 20
	MaxJSONBody     = 64 << 10
	BodyReadTimeout = 30 * time.Second
)

// limitBody applies the default body rules. It returns false once it has
// answered the request.
func (r *Router) limitBody(route Route, w http.ResponseWriter, req *http.Request) bool {
	if route.LargeBody || req.Body == nil || req.Body == http.NoBody {
		return true
	}
	if mt, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type")); mt == "multipart/form-data" {
		r.fail(w, req, http.StatusUnsupportedMediaType, "unsupported_media_type", "This doesn't take file uploads.")
		return false
	}
	if req.ContentLength > MaxFormBody {
		r.fail(w, req, http.StatusRequestEntityTooLarge, "too_large", "Request body is too large.")
		return false
	}
	rc := http.NewResponseController(w)
	// Errors mean the connection can't take deadlines (tests); the size limit
	// still applies.
	if rc.SetReadDeadline(time.Now().Add(BodyReadTimeout)) == nil {
		req.Body = &deadlineBody{ReadCloser: http.MaxBytesReader(w, req.Body, MaxFormBody), rc: rc}
	} else {
		req.Body = http.MaxBytesReader(w, req.Body, MaxFormBody)
	}
	return true
}

// deadlineBody clears the read deadline once the body is fully read (or has
// failed), so the deadline can't cancel the request context of a handler that
// runs long afterwards.
type deadlineBody struct {
	io.ReadCloser
	rc *http.ResponseController
}

func (d *deadlineBody) Read(p []byte) (int, error) {
	n, err := d.ReadCloser.Read(p)
	if err != nil {
		_ = d.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

// DecodeJSON reads one JSON value of at most 64 KiB into v, rejecting unknown
// fields and trailing data. On failure it writes the API error (400 or 413)
// and returns false.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err == nil {
		return true
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		APIError(w, http.StatusRequestEntityTooLarge, "too_large", "Request body is too large.")
		return false
	}
	APIError(w, http.StatusBadRequest, "bad_request", "Invalid JSON.")
	return false
}
