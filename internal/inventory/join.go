package inventory

import (
	"math"
	"net"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

// hostAgent is the hostname containers use to reach the host itself.
const hostAgent = "host.docker.internal"

// hostIndex maps each lowercased container name and network alias to the
// distinct containers that answer to it.
type hostIndex map[string][]*docker.Container

func newHostIndex(cs []docker.Container) hostIndex {
	x := hostIndex{}
	add := func(name string, c *docker.Container) {
		name = strings.ToLower(name)
		if name == "" || slices.Contains(x[name], c) {
			return
		}
		x[name] = append(x[name], c)
	}
	for i := range cs {
		c := &cs[i]
		add(c.Name, c)
		for _, n := range c.Networks {
			for _, a := range n.Aliases {
				add(a, c)
			}
		}
	}
	return x
}

// resolve returns the one container host names, or a reason and, when
// ambiguous, the candidate names. It never picks among several.
func (x hostIndex) resolve(host string) (*docker.Container, string, []string) {
	if host == "" {
		return nil, ReasonNoHost, nil
	}
	cs := x[strings.ToLower(host)]
	switch len(cs) {
	case 0:
		return nil, ReasonNoContainer, nil
	case 1:
		return cs[0], "", nil
	}
	names := make([]string, len(cs))
	for i, c := range cs {
		names[i] = c.Name
	}
	slices.Sort(names)
	return nil, ReasonAmbiguous, names
}

// hostOf returns the lowercased host of a URL, host:port or bare host.
func hostOf(addr string) string {
	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return ""
		}
		return strings.ToLower(u.Hostname())
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return strings.ToLower(h)
	}
	if strings.ContainsAny(addr, ":/[] ") {
		return ""
	}
	return strings.ToLower(addr)
}

// routeKey is the (FQDN, path) identity of a route: FQDN compared without
// case, an empty path meaning "/".
func routeKey(fqdn, p string) string {
	if p == "" {
		p = "/"
	}
	return strings.ToLower(fqdn) + "\x00" + p
}

// datasetUsage is the current used bytes of each dataset label.
type datasetUsage map[string]int64

// newDatasetUsage keeps the samples with a dataset label and a finite,
// non-negative value that fits an int64; NaN and ±Inf never reach the model.
func newDatasetUsage(samples []prom.Sample) datasetUsage {
	u := datasetUsage{}
	for _, s := range samples {
		ds := s.Metric["dataset"]
		v := s.Value
		if ds == "" || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= math.MaxInt64 {
			continue
		}
		u[ds] = int64(v)
	}
	return u
}

func (u datasetUsage) used(dataset string) *int64 {
	if v, ok := u[dataset]; ok {
		return &v
	}
	return nil
}

// infer matches a mount source /…/appdata/<stack>/<vol> to the one dataset
// whose name ends in appdata/<stack>/<vol>. Several matches mean no match.
func (u datasetUsage) infer(source string) (string, bool) {
	suffix := appdataSuffix(source)
	if suffix == "" {
		return "", false
	}
	var found []string
	for ds := range u {
		if ds == suffix || strings.HasSuffix(ds, "/"+suffix) {
			found = append(found, ds)
		}
	}
	if len(found) != 1 {
		return "", false
	}
	return found[0], true
}

// appdataSuffix returns "appdata/<stack>/<vol>" for a path ending in exactly
// that shape, else "".
func appdataSuffix(source string) string {
	if !strings.HasPrefix(source, "/") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(path.Clean(source), "/"), "/")
	n := len(parts)
	if n < 3 || parts[n-3] != "appdata" || parts[n-2] == "" || parts[n-1] == "" {
		return ""
	}
	return strings.Join(parts[n-3:], "/")
}
