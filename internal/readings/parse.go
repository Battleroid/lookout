package readings

import (
	"math"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/sources/prom"
)

const (
	step      = time.Minute
	numPoints = 60
)

// Series is one hour of a metric at 60s steps, oldest first. Missing and
// non-finite points are NaN.
type Series struct{ Points []float64 }

// Last returns the last finite point.
func (s Series) Last() (float64, bool) {
	for i := len(s.Points) - 1; i >= 0; i-- {
		if finite(s.Points[i]) {
			return s.Points[i], true
		}
	}
	return 0, false
}

func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

// align places a range series on the 60-point grid that starts at start.
func align(s prom.Series, start time.Time) Series {
	pts := make([]float64, numPoints)
	for i := range pts {
		pts[i] = math.NaN()
	}
	for _, p := range s.Points {
		i := int(math.Round(p.Time.Sub(start).Seconds() / step.Seconds()))
		if i >= 0 && i < numPoints && finite(p.Value) {
			pts[i] = p.Value
		}
	}
	return Series{Points: pts}
}

// firstSeries aligns the first series of m, or an all-NaN series.
func firstSeries(m prom.Matrix, start time.Time) Series {
	if len(m.Series) == 0 {
		return align(prom.Series{}, start)
	}
	return align(m.Series[0], start)
}

// seriesByLabel maps a label value (lowercased if asked) to its aligned series.
func seriesByLabel(m prom.Matrix, label string, start time.Time, lower bool) map[string]Series {
	out := map[string]Series{}
	for _, s := range m.Series {
		k, ok := s.Metric[label]
		if !ok || k == "" {
			continue
		}
		if lower {
			k = strings.ToLower(k)
		}
		out[k] = align(s, start)
	}
	return out
}

// seriesOr returns m[k], or an all-NaN series when k has none.
func seriesOr(m map[string]Series, k string, start time.Time) Series {
	if s, ok := m[k]; ok {
		return s
	}
	return align(prom.Series{}, start)
}

// valuesByLabel maps a label value to the sample's finite value.
func valuesByLabel(v prom.Vector, label string) map[string]float64 {
	out := map[string]float64{}
	for _, s := range v.Samples {
		k := s.Metric[label]
		if k != "" && finite(s.Value) {
			out[k] = s.Value
		}
	}
	return out
}

func ptr(m map[string]float64, k string) *float64 {
	if v, ok := m[k]; ok {
		return &v
	}
	return nil
}

// unixPtr reads a unix-seconds value; zero or negative means "never".
func unixPtr(m map[string]float64, k string) *time.Time {
	v, ok := m[k]
	if !ok || v <= 0 {
		return nil
	}
	t := time.Unix(int64(v), 0).UTC()
	return &t
}

func scalar(v prom.Vector) *float64 {
	for _, s := range v.Samples {
		if finite(s.Value) {
			x := s.Value
			return &x
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func buildPools(q map[string]prom.Vector) []Pool {
	size := valuesByLabel(q["size"], "pool")
	alloc := valuesByLabel(q["alloc"], "pool")
	free := valuesByLabel(q["free"], "pool")
	frag := valuesByLabel(q["frag"], "pool")
	scrubEnd := valuesByLabel(q["scrubEnd"], "pool")
	scrubErr := valuesByLabel(q["scrubErr"], "pool")
	names := map[string]bool{}
	for _, m := range []map[string]float64{size, alloc, free} {
		for k := range m {
			names[k] = true
		}
	}
	healthy := map[string]bool{}
	health := map[string]string{}
	for _, s := range q["healthy"].Samples {
		n := s.Metric["pool"]
		if n == "" || !finite(s.Value) {
			continue
		}
		names[n] = true
		healthy[n] = s.Value == 1
		health[n] = s.Metric["health"]
	}
	pools := make([]Pool, 0, len(names))
	for _, n := range sortedKeys(names) {
		pools = append(pools, Pool{
			Name: n, Health: health[n], Healthy: healthy[n],
			Size: ptr(size, n), Allocated: ptr(alloc, n), Free: ptr(free, n),
			Fragmentation: ptr(frag, n), LastScrubEnd: unixPtr(scrubEnd, n), ScrubErrors: ptr(scrubErr, n),
		})
	}
	return pools
}

func buildDatasets(q map[string]prom.Vector) map[string]DatasetReading {
	used := valuesByLabel(q["used"], "dataset")
	avail := valuesByLabel(q["avail"], "dataset")
	quota := valuesByLabel(q["quota"], "dataset")
	snap := valuesByLabel(q["snap"], "dataset")
	out := map[string]DatasetReading{}
	for _, m := range []map[string]float64{used, avail, quota, snap} {
		for k := range m {
			out[k] = DatasetReading{
				Used: ptr(used, k), Available: ptr(avail, k), Quota: ptr(quota, k), NewestSnapshot: unixPtr(snap, k),
			}
		}
	}
	return out
}

func buildDisks(v prom.Vector) []Disk {
	var disks []Disk
	for _, s := range v.Samples {
		if d := s.Metric["device"]; d != "" && finite(s.Value) {
			disks = append(disks, Disk{Device: d, Passed: s.Value == 1})
		}
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].Device < disks[j].Device })
	return disks
}

// probeHosts maps each probed host to whether every one of its probes is up.
// Only an instance that parses as an http or https URL counts.
func probeHosts(v prom.Vector) map[string]bool {
	up := map[string]bool{}
	for _, s := range v.Samples {
		u, err := url.Parse(s.Metric["instance"])
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || !finite(s.Value) {
			continue
		}
		h := strings.ToLower(u.Hostname())
		cur, seen := up[h]
		up[h] = (!seen || cur) && s.Value == 1
	}
	return up
}
