package pages

import (
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

// Tile is one headline number with its history behind it.
type Tile struct {
	Label  string
	Series readings.Series
	Pct    bool     // show the last point as a percent, else as a plain number
	Of     *float64 // a total shown as "of <bytes>"
}

// PoolRow is one ZFS pool. Healthy alone sets the badge, unless HealthKnown is
// false (no healthy sample), and then the badge is unknown. Health is its
// text: the pool's health label, or healthy, unhealthy or unknown without one.
// UsedPct is 0 to 100 and sets the bar's width; HaveUsage is false when the
// pool's size or allocation is unknown, and the pool then has no bar.
type PoolRow struct {
	Name, Health    string
	Healthy         bool
	HealthKnown     bool
	UsedPct         float64
	HaveUsage       bool
	Allocated, Size *float64
	LastScrub       time.Time // zero when unknown
	ScrubErrors     int
}

// DiskSummary is the SMART verdicts: the failed devices by name and a count
// of the rest.
type DiskSummary struct {
	FailedDisks []string
	PassedCount int
}

// AlertRow is one firing alert. Stack is "" for a host alert.
type AlertRow struct {
	Name, Severity, Stack, Summary string
	StartsAt                       time.Time
	// Why is "silenced" or "inhibited" for a suppressed alert, else "".
	Why string
}

// StackRow is one line of the stack table. CPU (cores) and Mem (bytes) are
// summed over the stack's containers point by point.
type StackRow struct {
	Name, Health string
	Running      int
	Total        int
	Exposures    []string
	Routes       int
	CPU, Mem     readings.Series
	// LastChange is the time of the stack's newest recorded change; zero
	// shows a dash.
	LastChange time.Time
}

// Notice is a message above the page's content.
type Notice struct{ Title, Body string }

// HostPage is everything the host overview shows.
type HostPage struct {
	Tiles   []Tile
	Pools   []PoolRow
	Disks   DiskSummary
	Agents  []inventory.MetricTarget
	Firing  []AlertRow
	Stacks  []StackRow
	Notices []Notice // at most one: the metrics notice
	Down    []DownSource
	// DockerDown is true while Docker is down: with no stacks to list, the
	// page says so instead of "no stacks yet".
	DockerDown bool
	BuiltAt    time.Time
	// NodeURL and SmartURL are Grafana dashboard links, "" without Grafana.
	// The handler sets them; HostView does not.
	NodeURL, SmartURL string
}

// HostView builds the host overview from a snapshot and the readings. Missing
// readings leave the numbers empty; they never fail the page.
func HostView(s inventory.Snapshot, r readings.Readings) HostPage {
	hp := HostPage{
		Tiles: []Tile{
			{Label: "CPU", Series: r.Host.CPU, Pct: true},
			{Label: "Memory", Series: r.Host.Mem, Pct: true, Of: r.Host.MemTotal},
			{Label: "Load (1m)", Series: r.Host.Load1},
		},
		Agents:  s.HostTargets,
		Down:    downSources(s, r),
		BuiltAt: s.BuiltAt,
	}
	hp.DockerDown = slices.ContainsFunc(s.Sources, func(st inventory.SourceStatus) bool {
		return st.Name == inventory.NameDocker && st.State == inventory.StateDown
	})
	hp.Notices = metricsNotices(r)
	for _, p := range r.Host.Pools {
		hp.Pools = append(hp.Pools, poolRow(p))
	}
	for _, d := range r.Host.Disks {
		if d.Passed {
			hp.Disks.PassedCount++
		} else {
			hp.Disks.FailedDisks = append(hp.Disks.FailedDisks, d.Device)
		}
	}
	hp.Firing = firing(s)
	for _, st := range s.Stacks {
		hp.Stacks = append(hp.Stacks, stackRow(st, r))
	}
	if u, ok := s.Stack(inventory.UnmanagedStack); ok {
		hp.Stacks = append(hp.Stacks, stackRow(u, r))
	}
	return hp
}

// metricsNotices is the one notice for missing metrics: not configured, or
// every problem the readings hit, joined.
func metricsNotices(r readings.Readings) []Notice {
	switch {
	case r.Disabled:
		return []Notice{{Title: "Metrics are not configured", Body: "Set LOOKOUT_PROMETHEUS_URL to see usage and history."}}
	case len(r.Problems) > 0:
		return []Notice{{Title: "Metrics unavailable", Body: strings.Join(r.Problems, "; ")}}
	}
	return nil
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func poolRow(p readings.Pool) PoolRow {
	row := PoolRow{Name: p.Name, Health: strings.ToLower(p.Health), Healthy: p.Healthy, HealthKnown: p.HealthKnown, Allocated: p.Allocated, Size: p.Size}
	switch {
	case !p.HealthKnown:
		row.Health = "unknown"
	case row.Health != "":
	case p.Healthy:
		row.Health = "healthy"
	default:
		row.Health = "unhealthy"
	}
	if p.Size != nil && p.Allocated != nil && finite(*p.Size) && finite(*p.Allocated) && *p.Size > 0 {
		row.HaveUsage = true
		row.UsedPct = math.Min(100, math.Max(0, *p.Allocated / *p.Size * 100))
	}
	if p.LastScrubEnd != nil {
		row.LastScrub = *p.LastScrubEnd
	}
	if p.ScrubErrors != nil && finite(*p.ScrubErrors) && *p.ScrubErrors > 0 {
		row.ScrubErrors = int(*p.ScrubErrors)
	}
	return row
}

// severityRank orders alerts: critical, warning, then the rest.
func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	}
	return 2
}

// firing lists the alerts that are active and neither silenced nor inhibited,
// from the host and every stack: by severity, then oldest first.
func firing(s inventory.Snapshot) []AlertRow {
	out := firingOf("", s.HostAlerts)
	for _, st := range s.Stacks {
		out = append(out, firingOf(st.Name, st.Alerts)...)
	}
	sortAlerts(out)
	return out
}

// firingOf lists the firing alerts among as, unsorted, tagged with stack.
func firingOf(stack string, as []inventory.Alert) []AlertRow {
	var out []AlertRow
	for _, a := range as {
		if a.State != "active" || len(a.SilencedBy) > 0 || len(a.InhibitedBy) > 0 {
			continue
		}
		out = append(out, AlertRow{Name: a.Name, Severity: a.Severity, Stack: stack, Summary: a.Annotations["summary"], StartsAt: a.StartsAt})
	}
	return out
}

// sortAlerts orders by severity, then oldest first, then by name.
func sortAlerts(out []AlertRow) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
			return ra < rb
		}
		if !a.StartsAt.Equal(b.StartsAt) {
			return a.StartsAt.Before(b.StartsAt)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Stack < b.Stack
	})
}

func stackRow(st inventory.Stack, r readings.Readings) StackRow {
	row := StackRow{Name: st.Name, Health: st.Health, Total: len(st.Containers), Routes: len(st.Routes)}
	var cpu, mem []readings.Series
	for _, c := range st.Containers {
		if c.State == "running" {
			row.Running++
		}
		if cr, ok := r.Containers[c.Name]; ok {
			cpu, mem = append(cpu, cr.CPU), append(mem, cr.Mem)
		}
	}
	for _, rt := range st.Routes {
		if rt.Exposure != "" && !slices.Contains(row.Exposures, rt.Exposure) {
			row.Exposures = append(row.Exposures, rt.Exposure)
		}
	}
	slices.Sort(row.Exposures)
	row.CPU, row.Mem = sumSeries(cpu), sumSeries(mem)
	return row
}

// sumSeries adds series point by point. A point is NaN where every series is
// NaN (or missing); the result has no points when there are no series.
func sumSeries(in []readings.Series) readings.Series {
	n := 0
	for _, s := range in {
		n = max(n, len(s.Points))
	}
	if n == 0 {
		return readings.Series{}
	}
	pts := make([]float64, n)
	for i := range pts {
		sum, any := 0.0, false
		for _, s := range in {
			if i < len(s.Points) && finite(s.Points[i]) {
				sum, any = sum+s.Points[i], true
			}
		}
		if !any {
			sum = math.NaN()
		}
		pts[i] = sum
	}
	return readings.Series{Points: pts}
}
