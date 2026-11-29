// Package caddyfile extracts the route table from a Caddyfile that was
// generated with a fixed comment contract. It is deliberately not a Caddyfile
// parser: it reads route comments, cross-checks each against the handle block
// that follows, and tracks just enough structure (braces, quotes, heredocs) to
// find where that block ends. Nothing else in the file is kept.
package caddyfile

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strings"
)

// Exposure says who can reach a route.
type Exposure string

// Exposure values, most to least restrictive tag: basic auth wins over LAN
// only, which wins over public.
const (
	Public            Exposure = "public"
	LANOnly           Exposure = "lan_only"
	BasicAuth         Exposure = "basic_auth"
	BasicAuthExternal Exposure = "basic_auth_external"
	// ExposureUnknown marks a route under a zone header that could not be
	// read, so its zone's exposure is not known. Such routes are never
	// Verified.
	ExposureUnknown Exposure = "unknown"
)

const (
	maxLineBytes = 8 << 10
	maxDepth     = 64
	sourceName   = "caddyfile"
)

// Route is one publicly routed hostname and path. Exactly one of Upstream and
// Static is set. Verified is false when the generated comment and the handle
// block that follows it disagree.
type Route struct {
	Stack    string   `json:"stack"`
	FQDN     string   `json:"fqdn"`
	Path     string   `json:"path,omitempty"`
	Upstream string   `json:"upstream,omitempty"`
	Static   string   `json:"static,omitempty"` // the served directory name
	Exposure Exposure `json:"exposure"`
	Verified bool     `json:"verified"`
	Source   string   `json:"source"`
}

// Stats counts what a parse saw. Skipped covers lines that looked like route
// comments or zone headers but broke the contract, route comments swallowed by
// an open heredoc or handle block, over-long lines, and nesting beyond the
// cap. Truncated is set when a heredoc or handle block was still open at the
// end of the input, so the tail of the file was not read as routes.
type Stats struct {
	Routes     int  `json:"routes"`
	Zones      int  `json:"zones"`
	Skipped    int  `json:"skipped"`
	Unverified int  `json:"unverified"`
	Truncated  bool `json:"truncated"`
}

var (
	zoneRe      = regexp.MustCompile(`^# ---- (\S+) \((.*)\)$`)
	routeRe     = regexp.MustCompile(`^\s*# ([a-z0-9][a-z0-9_-]*): ([^\s/]+)(/\S*)? -> (static \S+|\S+)( \[lan only\])?( \[basic auth: (true|external)\])?$`)
	candidateRe = regexp.MustCompile(`^\s*# [^\s:]+:\s.*->\s`)
	handleRe    = regexp.MustCompile(`^\s*handle\s+@\S+\s*\{\s*$`)
	heredocRe   = regexp.MustCompile(`<<([A-Za-z0-9_]+)`)
	// upstreamRe is deliberately strict: the template only emits host:port,
	// so anything else in a route comment is treated as a broken contract.
	upstreamRe = regexp.MustCompile(`^[A-Za-z0-9._-]+:[0-9]{1,5}$`)
)

type zone struct {
	known    bool // false after a zone header that could not be read
	redirect bool
	lan      bool
}

type parser struct {
	suffixes []string
	routes   []Route
	stats    Stats

	zone      zone
	depth     int
	heredoc   string // closing marker while inside a heredoc
	swallowed int    // route-comment-shaped lines seen inside the open heredoc

	pending   int // index of the route awaiting its handle block, or -1
	cur       int // route whose handle block is open, or -1
	curDepth  int // depth before the open handle's brace
	proxies   []string
	fileSrv   bool
	overDeep  bool
	curActive bool

	forced []bool   // per route: never Verified (unreadable zone)
	mHosts []string // host args seen in the matcher block since the last route comment
	mPaths []string // path args likewise
}

// Parse reads a generated Caddyfile and returns its routes in document order.
// Hosts ending in one of lanSuffixes are LAN only. It never fails: lines that
// break the contract are counted in Stats.Skipped and dropped.
func Parse(r io.Reader, lanSuffixes []string) ([]Route, Stats) {
	p := &parser{pending: -1, cur: -1, zone: zone{known: true}}
	for _, s := range lanSuffixes {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			p.suffixes = append(p.suffixes, s)
		}
	}
	br := bufio.NewReaderSize(r, 2*maxLineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			p.stats.Skipped++
		} else if len(line) > 0 {
			l := strings.TrimRight(string(line), "\r\n")
			if len(l) > maxLineBytes {
				p.stats.Skipped++
			} else {
				p.line(l)
			}
		}
		if err != nil {
			break
		}
	}
	if p.curActive {
		p.finishHandle(false)
		p.stats.Truncated = true
	}
	if p.heredoc != "" {
		p.stats.Truncated = true
		p.stats.Skipped += p.swallowed
	}
	for _, rt := range p.routes {
		if !rt.Verified {
			p.stats.Unverified++
		}
	}
	p.stats.Routes = len(p.routes)
	return p.routes, p.stats
}

func (p *parser) line(l string) {
	if p.heredoc != "" {
		t := strings.TrimSpace(l)
		if t == p.heredoc || strings.HasPrefix(t, p.heredoc+" ") || strings.HasPrefix(t, p.heredoc+"\t") {
			p.heredoc, p.swallowed = "", 0
		} else if routeRe.MatchString(l) || candidateRe.MatchString(l) {
			p.swallowed++ // counted as skipped only if the heredoc never closes
		}
		return
	}
	if m := zoneRe.FindStringSubmatch(l); m != nil {
		p.stats.Zones++
		desc := strings.ToLower(m[2])
		p.newZone(zone{known: true, redirect: strings.HasPrefix(desc, "redirect"), lan: strings.Contains(desc, "lan only")})
		return
	}
	if strings.HasPrefix(l, "# ----") {
		p.stats.Skipped++
		p.newZone(zone{}) // unreadable: its routes' exposure is unknown
		return
	}
	if p.curActive && (routeRe.MatchString(l) || candidateRe.MatchString(l)) {
		p.stats.Skipped++ // a route comment inside a handle block that never closed
		return
	}
	if m := routeRe.FindStringSubmatch(l); m != nil {
		p.route(m)
		return
	}
	if candidateRe.MatchString(l) {
		p.stats.Skipped++
		p.pending = -1 // its handle block must not attach to an earlier route
		return
	}

	code := sanitize(l)
	f := strings.Fields(code)
	switch {
	case p.curActive:
		p.scanHandle(f)
	case len(f) > 0 && f[0] == "handle":
		// Any handle line ends the search: a pending route never pairs with
		// a handle further down the file.
		if p.pending >= 0 && handleRe.MatchString(code) {
			p.cur = p.pending
			p.curDepth = p.depth
			p.curActive = true
			p.proxies, p.fileSrv = nil, false
		}
		p.pending = -1
	case p.pending >= 0 && len(f) > 1:
		switch f[0] {
		case "host":
			p.mHosts = append(p.mHosts, f[1:]...)
		case "path":
			p.mPaths = append(p.mPaths, f[1:]...)
		}
	}
	if m := heredocRe.FindStringSubmatch(code); m != nil {
		p.heredoc = m[1]
	}
	p.depth += strings.Count(code, "{") - strings.Count(code, "}")
	if p.depth < 0 {
		p.depth = 0
	}
	if p.depth > maxDepth {
		p.depth = maxDepth
		if !p.overDeep {
			p.overDeep = true
			p.stats.Skipped++
		}
	}
	if p.curActive && p.depth <= p.curDepth {
		p.finishHandle(true)
	}
}

// newZone starts a zone. Whatever was pending or open belongs to the old one.
func (p *parser) newZone(z zone) {
	if p.curActive {
		p.finishHandle(false)
	}
	p.pending = -1
	p.depth = 0
	p.overDeep = false
	p.zone = z
}

func (p *parser) route(m []string) {
	stack, fqdn, path, target := m[1], m[2], m[3], m[4]
	rt := Route{Stack: stack, FQDN: fqdn, Path: path, Source: sourceName}
	if static, ok := strings.CutPrefix(target, "static "); ok {
		rt.Static = static
	} else if upstreamRe.MatchString(target) {
		rt.Upstream = target
	} else {
		p.stats.Skipped++
		p.pending = -1
		return
	}
	switch {
	case m[7] == "true":
		rt.Exposure = BasicAuth
	case m[7] == "external":
		rt.Exposure = BasicAuthExternal
	case m[5] != "" || p.zone.lan || p.suffixLAN(fqdn):
		rt.Exposure = LANOnly
	case !p.zone.known:
		rt.Exposure = ExposureUnknown
	default:
		rt.Exposure = Public
	}
	if p.zone.redirect {
		p.pending = -1 // a redirect zone has no routes
		return
	}
	p.routes = append(p.routes, rt)
	p.forced = append(p.forced, !p.zone.known)
	p.pending = len(p.routes) - 1
	p.mHosts, p.mPaths = nil, nil
}

func (p *parser) suffixLAN(host string) bool {
	host = strings.ToLower(host)
	for _, s := range p.suffixes {
		bare := strings.TrimPrefix(s, ".")
		if host == bare || strings.HasSuffix(host, "."+bare) {
			return true
		}
	}
	return false
}

func (p *parser) scanHandle(f []string) {
	for i, w := range f {
		switch w {
		case "reverse_proxy":
			// All arguments up to the end of the statement, so a second
			// upstream (or a matcher) makes the comparison fail.
			var args []string
			for _, a := range f[i+1:] {
				if a == "{" || a == "}" {
					break
				}
				args = append(args, a)
			}
			p.proxies = append(p.proxies, strings.Join(args, " "))
		case "file_server":
			p.fileSrv = true
		}
	}
}

// finishHandle settles the open route. closed is false when the block was cut
// short (end of input or a new zone), which can never verify.
func (p *parser) finishHandle(closed bool) {
	rt := &p.routes[p.cur]
	ok := closed && !p.forced[p.cur] && p.matcherOK(rt)
	if rt.Static != "" {
		ok = ok && p.fileSrv && len(p.proxies) == 0
	} else {
		ok = ok && len(p.proxies) == 1 && p.proxies[0] == rt.Upstream && !p.fileSrv
	}
	rt.Verified = ok
	p.cur, p.curActive = -1, false
}

func (p *parser) matcherOK(rt *Route) bool {
	if len(p.mHosts) != 1 || !strings.EqualFold(p.mHosts[0], rt.FQDN) {
		return false
	}
	if rt.Path == "" {
		return true
	}
	for _, mp := range p.mPaths {
		if mp == rt.Path {
			return true
		}
	}
	return false
}

// sanitize drops quoted strings and trailing comments, so what is left holds
// only structural tokens. Quotes do not span lines.
func sanitize(l string) string {
	var b strings.Builder
	var q byte
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case q != 0:
			if c == '\\' && q == '"' {
				i++
			} else if c == q {
				q = 0
				b.WriteString(`""`)
			}
		case c == '"' || c == '`':
			q = c
		case c == '#' && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t'):
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
