package pages

import (
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

// StackTile is one headline number on the stack's overview. Text, when set,
// is shown as is; otherwise the last point of Series is.
type StackTile struct {
	Label  string
	Text   string
	Series readings.Series
}

// RouteRow is one route with its probe and request rate. ProbeUp is nil when
// the host is not probed; ReqRate is nil without a reading.
type RouteRow struct {
	inventory.Route
	ProbeUp *bool
	ReqRate *float64
}

// Probe is the word the probe badge takes: up, down or unknown.
func (r RouteRow) Probe() string {
	switch {
	case r.ProbeUp == nil:
		return "unknown"
	case *r.ProbeUp:
		return "up"
	}
	return "down"
}

// Target is where the route goes: its upstream, its static directory, or "".
func (r RouteRow) Target() string {
	if r.Upstream != "" {
		return r.Upstream
	}
	if r.Static {
		return r.StaticDir
	}
	return ""
}

// ContainerRow is one container with its readings. MemPct is 0 to 100, and
// nil when the container has no memory limit or no memory reading.
type ContainerRow struct {
	inventory.Container
	CPU, Mem    readings.Series
	Restarts24h *float64
	MemPct      *float64
}

// RecentRestarts is the whole number of restarts in the last 24 hours, or 0.
func (c ContainerRow) RecentRestarts() int {
	if c.Restarts24h == nil || !finite(*c.Restarts24h) || *c.Restarts24h < 1 {
		return 0
	}
	return int(math.Round(*c.Restarts24h))
}

// StackPage is everything the stack page shows.
type StackPage struct {
	Stack      inventory.Stack
	Tiles      []StackTile
	Routes     []RouteRow
	Containers []ContainerRow
	Firing     []AlertRow
	Problem    *inventory.ManifestProblem // the manifest file for this stack, when invalid
	Notices    []Notice
	ReadmeURL  string // only http(s), else ""
}

// StackView builds a stack's page from a snapshot and the readings. It
// reports false when the snapshot has no such stack. Missing readings leave
// the numbers empty; they never fail the page.
func StackView(s inventory.Snapshot, r readings.Readings, name string) (StackPage, bool) {
	st, ok := s.Stack(name)
	if !ok {
		return StackPage{}, false
	}
	sp := StackPage{Stack: st, ReadmeURL: safeLink(st.ReadmeURL)}
	for i := range s.ManifestProblems {
		if s.ManifestProblems[i].File == name+".json" {
			p := s.ManifestProblems[i]
			sp.Problem = &p
			break
		}
	}

	running, restarts, anyRestarts := 0, 0.0, false
	for _, c := range st.Containers {
		row := ContainerRow{Container: c}
		if cr, ok := r.Containers[c.Name]; ok {
			row.CPU, row.Mem, row.Restarts24h = cr.CPU, cr.Mem, cr.Restarts24h
		}
		if row.Restarts24h != nil && finite(*row.Restarts24h) {
			restarts, anyRestarts = restarts+*row.Restarts24h, true
		}
		if last, ok := row.Mem.Last(); ok && c.MemLimit > 0 {
			pct := math.Min(100, math.Max(0, last/float64(c.MemLimit)*100))
			row.MemPct = &pct
		}
		if c.State == "running" {
			running++
		}
		sp.Containers = append(sp.Containers, row)
	}

	var reqs []readings.Series
	seen := map[string]bool{}
	for _, rt := range st.Routes {
		row := RouteRow{Route: rt}
		fqdn := strings.ToLower(rt.FQDN)
		if hr, ok := r.Hosts[fqdn]; ok {
			row.ProbeUp = hr.ProbeUp
			if v, ok := hr.Requests.Last(); ok {
				row.ReqRate = &v
			}
			if !seen[fqdn] {
				reqs = append(reqs, hr.Requests)
			}
		}
		seen[fqdn] = true
		sp.Routes = append(sp.Routes, row)
	}

	restartText := "—"
	if anyRestarts {
		restartText = strconv.FormatFloat(math.Round(restarts), 'f', 0, 64)
	}
	sp.Tiles = []StackTile{
		{Label: "Containers", Text: fmt.Sprintf("%d/%d", running, len(st.Containers))},
		{Label: "Restarts (24h)", Text: restartText},
		{Label: "Requests/s", Series: sumSeries(reqs)},
	}

	sp.Firing = firingOf(st.Name, st.Alerts)
	sortAlerts(sp.Firing)

	if sp.Problem != nil {
		sp.Notices = append(sp.Notices, Notice{Title: "Manifest " + sp.Problem.File + " is invalid", Body: sp.Problem.Reason})
	}
	for _, d := range downSources(s) {
		if d.Name == inventory.NameDocker {
			sp.Notices = append(sp.Notices, Notice{Title: "Docker is unreachable", Body: "Container data may be stale."})
		}
	}
	sp.Notices = append(sp.Notices, metricsNotices(r)...)
	if n := len(sp.Firing); n > 0 {
		names := make([]string, n)
		for i, a := range sp.Firing {
			names[i] = a.Name
		}
		title := fmt.Sprintf("%d alerts firing:", n)
		if n == 1 {
			title = "1 alert firing:"
		}
		sp.Notices = append(sp.Notices, Notice{Title: title, Body: strings.Join(names, ", ")})
	}
	return sp, true
}

// safeLink returns raw when it is an absolute http or https URL with a host,
// else "".
func safeLink(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return raw
}
