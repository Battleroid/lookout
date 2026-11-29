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
// comments or zone headers but broke the contract, over-long lines, and
// nesting beyond the cap.
type Stats struct {
	Routes     int `json:"routes"`
	Zones      int `json:"zones"`
	Skipped    int `json:"skipped"`
	Unverified int `json:"unverified"`
}

var (
	zoneRe      = regexp.MustCompile(`^# ---- (\S+) \((.*)\)$`)
	routeRe     = regexp.MustCompile(`^\s*# ([a-z0-9][a-z0-9_-]*): ([^\s/]+)(/\S*)? -> (static \S+|\S+)( \[lan only\])?( \[basic auth: (true|external)\])?$`)
	candidateRe = regexp.MustCompile(`^\s*# [^\s:]+:\s.*->\s`)
	handleRe    = regexp.MustCompile(`^\s*handle\s+@\S+\s*\{$`)
	heredocRe   = regexp.MustCompile(`<<([A-Za-z0-9_]+)`)
	upstreamRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+:[0-9]{1,5}$`)
)

type zone struct {
	redirect bool
	lan      bool
}

type parser struct {
	suffixes []string
	routes   []Route
	stats    Stats

	zone    zone
	depth   int
	heredoc string // closing marker while inside a heredoc

	pending   int // index of the route awaiting its handle block, or -1
	cur       int // route whose handle block is open, or -1
	curDepth  int // depth before the open handle's brace
	proxies   []string
	fileSrv   bool
	overDeep  bool
	curActive bool
}

// Parse reads a generated Caddyfile and returns its routes in document order.
// Hosts ending in one of lanSuffixes are LAN only. It never fails: lines that
// break the contract are counted in Stats.Skipped and dropped.
func Parse(r io.Reader, lanSuffixes []string) ([]Route, Stats) {
	p := &parser{pending: -1, cur: -1}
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
		p.finishHandle()
	}
	if p.heredoc != "" {
		p.stats.Skipped++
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
			p.heredoc = ""
		}
		return
	}
	if m := zoneRe.FindStringSubmatch(l); m != nil {
		p.stats.Zones++
		p.zone = zone{redirect: strings.HasPrefix(m[2], "redirect"), lan: strings.Contains(m[2], "LAN only")}
		return
	}
	if strings.HasPrefix(l, "# ----") {
		p.stats.Skipped++
		return
	}
	if m := routeRe.FindStringSubmatch(l); m != nil && !p.curActive {
		p.route(m)
		return
	}
	if candidateRe.MatchString(l) && !p.curActive {
		p.stats.Skipped++
		p.pending = -1 // its handle block must not attach to an earlier route
		return
	}

	code := sanitize(l)
	if p.curActive {
		p.scanHandle(code)
	} else if p.pending >= 0 && handleRe.MatchString(code) {
		p.cur, p.pending = p.pending, -1
		p.curDepth = p.depth
		p.curActive = true
		p.proxies, p.fileSrv = nil, false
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
		p.finishHandle()
	}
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
	default:
		rt.Exposure = Public
	}
	if p.zone.redirect {
		p.pending = -1 // a redirect zone has no routes
		return
	}
	p.routes = append(p.routes, rt)
	p.pending = len(p.routes) - 1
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

func (p *parser) scanHandle(code string) {
	f := strings.Fields(code)
	for i, w := range f {
		switch w {
		case "reverse_proxy":
			up := ""
			if i+1 < len(f) {
				up = f[i+1]
			}
			p.proxies = append(p.proxies, up)
		case "file_server":
			p.fileSrv = true
		}
	}
}

func (p *parser) finishHandle() {
	rt := &p.routes[p.cur]
	if rt.Static != "" {
		rt.Verified = p.fileSrv && len(p.proxies) == 0
	} else {
		rt.Verified = len(p.proxies) == 1 && p.proxies[0] == rt.Upstream && !p.fileSrv
	}
	p.cur, p.curActive = -1, false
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
