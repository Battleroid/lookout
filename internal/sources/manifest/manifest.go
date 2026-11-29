// Package manifest loads and validates stack manifests (contract v1): small
// JSON files, one per stack, that describe routes, volumes and metrics targets.
// Manifests carry no secrets. Invalid files are skipped and reported as
// Problems; a Problem's reason never echoes file content.
package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// Version is the only contract version understood.
	Version      = 1
	maxFileBytes = 256 << 10
)

// Manifest is one stack's contract v1 document.
type Manifest struct {
	Version     int               `json:"version"`
	Stack       string            `json:"stack"`
	Description string            `json:"description,omitempty"`
	ReadmeURL   string            `json:"readme_url,omitempty"`
	Routes      []Route           `json:"routes,omitempty"`
	Volumes     []Volume          `json:"volumes,omitempty"`
	DataMounts  []DataMount       `json:"data_mounts,omitempty"`
	Metrics     []Metric          `json:"metrics,omitempty"`
	Pools       map[string]string `json:"pools,omitempty"`
}

// Route is a proxied (or statically served) hostname.
type Route struct {
	FQDN     string `json:"fqdn"`
	Path     string `json:"path,omitempty"`
	Upstream string `json:"upstream,omitempty"`
	Exposure string `json:"exposure"`
	Static   bool   `json:"static,omitempty"`
}

// Volume is a stack-owned storage location.
type Volume struct {
	Name       string `json:"name"`
	Class      string `json:"class,omitempty"`
	Dataset    string `json:"dataset,omitempty"`
	Path       string `json:"path,omitempty"`
	QuotaBytes int64  `json:"quota_bytes,omitempty"`
	Snapshot   bool   `json:"snapshot,omitempty"`
}

// DataMount is a host path the stack mounts but does not own.
type DataMount struct {
	Path     string `json:"path"`
	ReadOnly bool   `json:"read_only,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Metric maps a Prometheus job to a scrape target.
type Metric struct {
	Job    string `json:"job"`
	Target string `json:"target,omitempty"`
}

// Problem describes a skipped file. Reason names fields, never content.
type Problem struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

var (
	exposures = []string{"public", "lan_only", "basic_auth", "basic_auth_external"}

	stackRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	labelRe     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	secretKeyRe = regexp.MustCompile(`(?i)(passw(or)?d|secret|token|api_?key|private_?key|credential)`)
)

// Load reads every *.json file in dir. Valid manifests are keyed by stack name;
// invalid files are skipped and reported. The error is non-nil only when dir
// itself cannot be read.
func Load(dir string) (map[string]Manifest, []Problem, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("manifest dir: %w", errors.Unwrap(err))
	}
	out := map[string]Manifest{}
	var probs []Problem
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		m, reason := loadFile(dir, name)
		if reason != "" {
			probs = append(probs, Problem{File: name, Reason: reason})
			continue
		}
		out[m.Stack] = m
	}
	return out, probs, nil
}

func loadFile(dir, name string) (Manifest, string) {
	var zero Manifest
	if name != filepath.Base(name) {
		return zero, "path escapes manifest dir"
	}
	path := filepath.Join(dir, name)
	fi, err := os.Lstat(path)
	if err != nil {
		return zero, "cannot stat file"
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return zero, "symlinks are not allowed"
	}
	if !fi.Mode().IsRegular() {
		return zero, "not a regular file"
	}
	if fi.Size() > maxFileBytes {
		return zero, "file exceeds 256 KiB"
	}
	f, err := openNoFollow(path)
	if err != nil {
		return zero, "cannot open file"
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return zero, "cannot read file"
	}
	if len(data) > maxFileBytes {
		return zero, "file exceeds 256 KiB"
	}

	// Secret scan first, on a generic decode, so the check covers every key
	// at any depth regardless of the struct shape.
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return zero, "invalid JSON"
	}
	if p := secretPath(generic, ""); p != "" {
		return zero, "secret-like field " + p + " is not allowed"
	}

	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return zero, "wrong type for field " + te.Field
		}
		if strings.HasPrefix(err.Error(), "json: unknown field") {
			return zero, "unknown field"
		}
		return zero, "invalid JSON"
	}
	if _, err := dec.Token(); err != io.EOF {
		return zero, "trailing data after JSON document"
	}
	if r := validate(&m, strings.TrimSuffix(name, ".json")); r != "" {
		return zero, r
	}
	return m, ""
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscallNoFollow, 0) //nolint:gosec // path is dir joined with a ReadDir base name, Lstat-checked
}

// secretPath returns the path of the first key matching the secret pattern.
func secretPath(v any, prefix string) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if secretKeyRe.MatchString(k) {
				return p
			}
			if r := secretPath(t[k], p); r != "" {
				return r
			}
		}
	case []any:
		for i, e := range t {
			if r := secretPath(e, fmt.Sprintf("%s[%d]", prefix, i)); r != "" {
				return r
			}
		}
	}
	return ""
}

func validate(m *Manifest, base string) string {
	if m.Version != Version {
		return "version must be 1"
	}
	if !stackRe.MatchString(m.Stack) {
		return "stack is not a valid name"
	}
	if m.Stack != base {
		return "stack does not match file name"
	}
	if m.ReadmeURL != "" {
		u, err := url.Parse(m.ReadmeURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return "readme_url must be an https URL"
		}
	}
	for i, r := range m.Routes {
		f := fmt.Sprintf("routes[%d]", i)
		if !validFQDN(r.FQDN) {
			return f + ".fqdn is not a valid DNS name"
		}
		if r.Path != "" && !strings.HasPrefix(r.Path, "/") {
			return f + ".path must start with /"
		}
		if r.Upstream == "" && !r.Static {
			return f + ".upstream is required unless static"
		}
		if r.Upstream != "" && !validHostPort(r.Upstream) {
			return f + ".upstream must be host:port"
		}
		if !contains(exposures, r.Exposure) {
			return f + ".exposure is not an allowed value"
		}
	}
	for i, v := range m.Volumes {
		f := fmt.Sprintf("volumes[%d]", i)
		if v.Name == "" {
			return f + ".name is required"
		}
		if strings.Contains(v.Path, "..") {
			return f + ".path must not contain .."
		}
		if strings.Contains(v.Dataset, "..") {
			return f + ".dataset must not contain .."
		}
		if v.QuotaBytes < 0 {
			return f + ".quota_bytes must be 0 or more"
		}
	}
	for i, d := range m.DataMounts {
		f := fmt.Sprintf("data_mounts[%d]", i)
		if d.Path == "" || strings.Contains(d.Path, "..") {
			return f + ".path is required and must not contain .."
		}
	}
	for i, mt := range m.Metrics {
		f := fmt.Sprintf("metrics[%d]", i)
		if mt.Job == "" {
			return f + ".job is required"
		}
		if mt.Target != "" && !validHostPort(mt.Target) {
			return f + ".target must be host:port"
		}
	}
	return ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func validFQDN(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func validHostPort(s string) bool {
	h, p, err := net.SplitHostPort(s)
	if err != nil || h == "" || strings.ContainsAny(h, " \t/") {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func (m Manifest) clone() Manifest {
	c := m
	c.Routes = append([]Route(nil), m.Routes...)
	c.Volumes = append([]Volume(nil), m.Volumes...)
	c.DataMounts = append([]DataMount(nil), m.DataMounts...)
	c.Metrics = append([]Metric(nil), m.Metrics...)
	if m.Pools != nil {
		c.Pools = make(map[string]string, len(m.Pools))
		for k, v := range m.Pools {
			c.Pools[k] = v
		}
	}
	return c
}
