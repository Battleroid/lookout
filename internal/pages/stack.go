package pages

import (
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
	Link    string // https URL of the route, or "" when it is not safe to link
	Host    string // the host Link points to; "" without a link
}

var plainHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// asciiLower lowercases A-Z only. It reports false when s has a byte >= 0x80:
// Unicode-aware lowercasing would turn the Kelvin sign into an ASCII "k" that
// the page text does not show.
func asciiLower(s string) (string, bool) {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 0x80:
			return "", false
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b), true
}

// routeLink is the host and https URL for a route, or "" and "" unless the
// host is a plain ASCII hostname and the path is empty or starts with "/" and
// holds no "@". Anything else could make the URL point at another host
// (https://shop.example.com@evil.example). The host is the lowercased fqdn,
// which is what the page must show as the link text.
func routeLink(fqdn, path string) (host, link string) {
	host, ok := asciiLower(fqdn)
	if !ok || !plainHostRE.MatchString(host) || strings.Contains(path, "@") || (path != "" && path[0] != '/') {
		return "", ""
	}
	return host, "https://" + host + path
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

// containerRow joins a container with its readings.
func containerRow(c inventory.Container, r readings.Readings) ContainerRow {
	row := ContainerRow{Container: c}
	if cr, ok := r.Containers[c.Name]; ok {
		row.CPU, row.Mem, row.Restarts24h = cr.CPU, cr.Mem, cr.Restarts24h
	}
	if last, ok := row.Mem.Last(); ok && c.MemLimit > 0 {
		pct := math.Min(100, math.Max(0, last/float64(c.MemLimit)*100))
		row.MemPct = &pct
	}
	return row
}

// StackPage is everything the stack page shows.
type StackPage struct {
	Stack      inventory.Stack
	Tiles      []StackTile
	Routes     []RouteRow
	Containers []ContainerRow
	Networks   []NetworkRow
	Storage    []StorageRow
	Volumes    []VolumeRow // manifest volumes no mount uses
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
		row := containerRow(c, r)
		if row.Restarts24h != nil && finite(*row.Restarts24h) {
			restarts, anyRestarts = restarts+*row.Restarts24h, true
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
		row.Host, row.Link = routeLink(rt.FQDN, rt.Path)
		fqdn, _ := asciiLower(rt.FQDN)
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
	sp.Networks = networkRows(st)
	sp.Storage, sp.Volumes = storageRows(st, r)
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

// NetworkRow is one network of the stack. External lists the members that
// belong to other stacks or to none.
type NetworkRow struct {
	inventory.NetworkRef
	External []inventory.NetMember
	stack    string
}

// Own reports whether m is one of this stack's containers.
func (n NetworkRow) Own(m inventory.NetMember) bool { return isOwnMember(n.stack, m) }

func isOwnMember(stack string, m inventory.NetMember) bool {
	if stack == inventory.UnmanagedStack {
		return m.Stack == ""
	}
	return m.Stack == stack
}

// networkRows lists the stack's networks, its own first and then the shared
// ones, each group by name.
func networkRows(st inventory.Stack) []NetworkRow {
	rows := make([]NetworkRow, 0, len(st.Networks))
	for _, n := range st.Networks {
		row := NetworkRow{NetworkRef: n, stack: st.Name}
		for _, m := range n.Members {
			if !isOwnMember(st.Name, m) {
				row.External = append(row.External, m)
			}
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Shared != rows[j].Shared {
			return !rows[i].Shared
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

// StorageRow is one mount with its quota, usage and newest snapshot. Kind is
// dataset, bind (no dataset), volume, tmpfs or data. UsedPct is nil unless
// both Used and Quota are known.
type StorageRow struct {
	inventory.MountRef
	Used           *float64
	Quota          *float64
	UsedPct        *float64
	NewestSnapshot *time.Time
	Kind           string
}

// Width is UsedPct as the number the bar's --w takes, or "" without one.
func (r StorageRow) Width() string {
	if r.UsedPct == nil {
		return ""
	}
	return strconv.FormatFloat(*r.UsedPct, 'f', 1, 64)
}

// VolumeRow is a manifest volume that no mount of the stack uses.
type VolumeRow struct{ inventory.Volume }

func positive(v *float64) bool { return v != nil && finite(*v) && *v > 0 }

func mountKind(m inventory.MountRef) string {
	switch {
	case m.DataMount:
		return "data"
	case m.Type == "tmpfs":
		return "tmpfs"
	case m.Type == "volume":
		return "volume"
	case m.Dataset != "":
		return "dataset"
	}
	return "bind"
}

// storageRows builds the storage table and the list of manifest volumes
// nothing mounts. A positive dataset quota wins over the manifest volume's.
func storageRows(st inventory.Stack, r readings.Readings) ([]StorageRow, []VolumeRow) {
	vols := map[string]inventory.Volume{}
	for _, v := range st.Volumes {
		vols[v.Name] = v
	}
	var rows []StorageRow
	sources := map[string]bool{}  // Source values some mount has
	datasets := map[string]bool{} // Dataset values some mount has
	named := map[string]bool{}    // manifest volume names some mount carries
	for _, m := range st.Mounts {
		row := StorageRow{MountRef: m, Kind: mountKind(m)}
		sources[m.Source] = true
		datasets[m.Dataset] = true
		named[m.Volume] = true
		if m.UsedBytes != nil {
			u := float64(*m.UsedBytes)
			row.Used = &u
		}
		if m.Dataset != "" {
			if d, ok := r.Datasets[m.Dataset]; ok {
				if d.Used != nil && finite(*d.Used) {
					row.Used = d.Used
				}
				if positive(d.Quota) {
					row.Quota = d.Quota
				}
				row.NewestSnapshot = d.NewestSnapshot
			}
		}
		if v, ok := vols[m.Volume]; ok && row.Quota == nil && v.QuotaBytes > 0 {
			q := float64(v.QuotaBytes)
			row.Quota = &q
		}
		if row.Quota != nil && row.Used != nil && finite(*row.Used) {
			pct := math.Min(100, math.Max(0, *row.Used / *row.Quota * 100))
			row.UsedPct = &pct
		}
		rows = append(rows, row)
	}
	var unmounted []VolumeRow
	for _, v := range st.Volumes {
		mounted := (v.Path != "" && sources[v.Path]) || (v.Dataset != "" && datasets[v.Dataset]) || (v.Name != "" && named[v.Name])
		if !mounted {
			unmounted = append(unmounted, VolumeRow{v})
		}
	}
	return rows, unmounted
}
