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
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	// Version is the only contract version understood.
	Version      = 1
	maxFileBytes = 256 << 10
	maxFiles     = 1000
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

// Load reads every *.json file in dir (at most 1000, in name order). Valid
// manifests are keyed by stack name; invalid files are skipped and reported.
// A route (fqdn+path) claimed by two manifests is reported as a Problem on the
// later file, but both manifests still load; the first by file name wins for
// consumers. The error is non-nil only when dir itself cannot be read.
func Load(dir string) (map[string]Manifest, []Problem, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			return nil, nil, fmt.Errorf("manifest dir: %w", pe.Err)
		}
		return nil, nil, errors.New("manifest dir: cannot read")
	}
	out := map[string]Manifest{}
	owner := map[string]string{} // route key -> file that first claimed it
	var probs []Problem
	n := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if n++; n > maxFiles {
			probs = append(probs, Problem{Reason: "more than 1000 manifest files; the rest are ignored"})
			break
		}
		m, reason := loadFile(dir, name)
		if reason != "" {
			probs = append(probs, Problem{File: printable(name), Reason: reason})
			continue
		}
		out[m.Stack] = m
		for i, r := range m.Routes {
			k := routeKey(r)
			if o, ok := owner[k]; ok {
				probs = append(probs, Problem{File: printable(name), Reason: fmt.Sprintf("routes[%d] duplicates a route in %s", i, printable(o))})
				continue
			}
			owner[k] = name
		}
	}
	return out, probs, nil
}

func routeKey(r Route) string {
	p := r.Path
	if p == "" {
		p = "/"
	}
	return strings.ToLower(r.FQDN) + "\x00" + p
}

func loadFile(dir, name string) (Manifest, string) {
	var zero Manifest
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
	// O_NONBLOCK so a file swapped for a FIFO after the Lstat cannot hang us;
	// the fd is re-checked below.
	f, err := os.OpenFile(path, os.O_RDONLY|syscallNoFollow|syscall.O_NONBLOCK, 0) //nolint:gosec // dir joined with a ReadDir base name
	if err != nil {
		return zero, "cannot open file"
	}
	defer func() { _ = f.Close() }()
	fi, err = f.Stat()
	if err != nil {
		return zero, "cannot stat file"
	}
	if !fi.Mode().IsRegular() {
		return zero, "not a regular file"
	}
	if fi.Size() > maxFileBytes {
		return zero, "file exceeds 256 KiB"
	}
	if hardLinked(fi) {
		return zero, "hard-linked files are not allowed"
	}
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
	if p := secretPath(generic, rootNode, ""); p != "" {
		return zero, "secret-like key at " + p
	}
	// encoding/json matches field names case-insensitively; the contract is
	// exact, so check key names ourselves.
	if !exactKeys(generic, rootNode) {
		return zero, "unknown field"
	}

	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return zero, "wrong type for field " + fieldPath(te.Field)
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

// node describes the allowed keys of a JSON object level. free marks an
// object whose keys are caller-chosen (pools); items is the element node of an
// array.
type node struct {
	fields map[string]*node
	items  *node
	free   bool
}

var (
	leaf     = &node{}
	rootNode = &node{fields: map[string]*node{
		"version": leaf, "stack": leaf, "description": leaf, "readme_url": leaf,
		"routes": {items: &node{fields: map[string]*node{
			"fqdn": leaf, "path": leaf, "upstream": leaf, "exposure": leaf, "static": leaf}}},
		"volumes": {items: &node{fields: map[string]*node{
			"name": leaf, "class": leaf, "dataset": leaf, "path": leaf, "quota_bytes": leaf, "snapshot": leaf}}},
		"data_mounts": {items: &node{fields: map[string]*node{"path": leaf, "read_only": leaf, "note": leaf}}},
		"metrics":     {items: &node{fields: map[string]*node{"job": leaf, "target": leaf}}},
		"pools":       {free: true},
	}}
)

const keyPlaceholder = "<key>"

// secretPath returns the path of the first key matching the secret pattern.
// Only struct field names appear in the path; any other key is "<key>".
func secretPath(v any, n *node, prefix string) string {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			var child *node
			if n != nil && !n.free {
				child = n.fields[k]
			}
			seg := keyPlaceholder
			if child != nil {
				seg = k
			}
			p := seg
			if prefix != "" {
				p = prefix + "." + seg
			}
			if secretKeyRe.MatchString(k) {
				return p
			}
			if r := secretPath(t[k], child, p); r != "" {
				return r
			}
		}
	case []any:
		var item *node
		if n != nil {
			item = n.items
		}
		for i, e := range t {
			if r := secretPath(e, item, fmt.Sprintf("%s[%d]", prefix, i)); r != "" {
				return r
			}
		}
	}
	return ""
}

// fieldPath rewrites a decoder field path ("routes.0.static") so that only
// contract field names and indices remain; a caller-chosen key (a pools
// entry) and anything under it becomes "<key>".
func fieldPath(f string) string {
	segs := strings.Split(f, ".")
	n := rootNode
	for i, s := range segs {
		switch {
		case n == nil || n.free:
			segs[i], n = keyPlaceholder, nil
		case n.fields[s] != nil:
			n = n.fields[s]
		case n.items != nil && s != "" && strings.Trim(s, "0123456789") == "":
			n = n.items
		default:
			segs[i], n = keyPlaceholder, nil
		}
	}
	return strings.Join(segs, ".")
}

// printable replaces every byte outside printable ASCII in a file name with
// "?", so a name never carries control sequences into output.
func printable(name string) string {
	b := []byte(name)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// exactKeys reports whether every object key is one the contract defines,
// matched case-sensitively.
func exactKeys(v any, n *node) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if n == nil || n.free {
				continue
			}
			child, ok := n.fields[k]
			if !ok || !exactKeys(val, child) {
				return false
			}
		}
	case []any:
		for _, e := range t {
			if n != nil && !exactKeys(e, n.items) {
				return false
			}
		}
	}
	return true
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
	seen := map[string]int{}
	for i, r := range m.Routes {
		f := fmt.Sprintf("routes[%d]", i)
		if j, ok := seen[routeKey(r)]; ok {
			return fmt.Sprintf("%s duplicates routes[%d]", f, j)
		}
		seen[routeKey(r)] = i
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
	if err != nil || h == "" {
		return false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; c < 0x21 || c > 0x7e || c == '/' || c == '[' || c == ']' || c == '\\' {
			return false
		}
	}
	if len(p) < 1 || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(p)
	return n >= 1 && n <= 65535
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
