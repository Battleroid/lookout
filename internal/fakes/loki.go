package fakes

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	projectRE   = regexp.MustCompile(`compose_project="((?:\\.|[^"\\])*)"`)
	levelRE     = regexp.MustCompile(`[{,]level="((?:\\.|[^"\\])*)"`)
	containerRE = regexp.MustCompile(`container=~"((?:\\.|[^"\\])*)"`)
	lineFilter  = regexp.MustCompile(`\|= ("(?:\\.|[^"\\])*")$`)
)

const (
	lokiLookback = 2 * time.Hour // history the fake keeps
	lokiMaxSteps = 1000
)

// hostileLabel is a label value that would break out of an attribute or
// element if it were ever rendered as HTML.
const hostileLabel = `"><script>alert(1)</script>.example.com`

// hostileLines is the planted hostile content, one entry per slot in the
// rotation of the hostile stream. Invalid UTF-8 cannot survive the JSON
// encoding of this fake: json.Marshal replaces it with U+FFFD.
var hostileLines = []func() string{
	func() string { return `<img src=x onerror=alert(1)>` },
	func() string { return "\x1b[31mred\x1b[0m \x1b[2J\x1b]0;title\x07" },
	func() string { return "big " + strings.Repeat("x", 1<<20) }, // 1 MiB
	func() string { return "bad utf8 \xff\xfe\xc3\x28 end" },
	func() string { return "nul \x00 byte" },
	func() string { return "plain line after the hostile ones" },
}

// hostilePeriod spaces the hostile rotation: a 1 MiB line appears every
// len(hostileLines)*hostilePeriod = 30 minutes.
const hostilePeriod = 5 * time.Minute

// lokiStream is a synthetic stream: one entry every period, at offsets from
// the unix epoch, so the same instant always yields the same line. count,
// when above 0, ends it after that many entries (a burst).
type lokiStream struct {
	labels map[string]string
	period time.Duration
	offset time.Duration
	count  int64
	line   func(k int64) string
}

// burstPath is the fake's test-only switch for a burst of log lines: POST
// with n=1..5000 to add n shop-api lines, one per millisecond, ending now,
// and n=0 to remove every burst. The e2e suite uses it for a tail batch of
// 500 lines. No real Loki has this path and Lookout never calls it.
const burstPath = "/-/fake/burst"

// burstMax is the most lines one burst may add.
const burstMax = 5000

type lokiBurst struct{ start, n int64 } // the first entry's ns and the count

func (w *World) serveBurst(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	n, err := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
	if err != nil || n < 0 || n > burstMax {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	w.mu.Lock()
	if n == 0 {
		w.bursts = nil
	} else {
		w.bursts = append(w.bursts, lokiBurst{start: w.now().UnixNano() - (n-1)*int64(time.Millisecond), n: n})
	}
	w.mu.Unlock()
	rw.WriteHeader(http.StatusNoContent)
}

// lokiStreams returns, per compose container, an info, warn, warning and
// error stream, plus one hostile stream per project. w.mu must be held.
func (w *World) lokiStreams() []lokiStream {
	var out []lokiStream
	seen := map[string]bool{}
	for _, c := range w.containers {
		if c.project == "" {
			continue
		}
		name, off := c.name, time.Duration(c.n%7)*time.Second
		mk := func(level string, period time.Duration, line func(k int64) string) lokiStream {
			return lokiStream{
				labels: map[string]string{"compose_project": c.project, "container": name, "level": level},
				period: period, offset: off, line: line,
			}
		}
		out = append(out,
			mk("info", 10*time.Second, func(k int64) string {
				return []string{name + ": listening", name + ": request handled", name + ": request handled"}[k%3]
			}),
			mk("warn", 60*time.Second, func(int64) string {
				if name == "shop-api" {
					// A planted secret in a raw log line. Log lines are shown as
					// logged (readers are trusted), so the e2e secret scan leaves
					// line text out and proves that this one is there.
					return name + ": slow response from postgres://u:hunter2@db"
				}
				return name + ": slow response"
			}),
			mk("warning", 90*time.Second, func(int64) string { return name + ": deprecated api call" }),
			mk("error", 120*time.Second, func(int64) string { return name + ": upstream timeout" }),
		)
		if !seen[c.project] {
			seen[c.project] = true
			out = append(out, lokiStream{
				labels: map[string]string{"compose_project": c.project, "container": name, "level": "info", "unit": hostileLabel},
				period: hostilePeriod, offset: 3 * time.Second,
				line: func(k int64) string { return hostileLines[k%int64(len(hostileLines))]() },
			})
		}
	}
	for _, b := range w.bursts {
		out = append(out, lokiStream{
			labels: map[string]string{"compose_project": "shop", "container": "shop-api", "level": "info"},
			period: time.Millisecond, offset: time.Duration(b.start), count: b.n,
			line: func(k int64) string { return "shop-api: burst line " + strconv.FormatInt(k, 10) },
		})
	}
	return out
}

// ticks returns the entry indexes k with start <= k*period+offset < end.
func (s lokiStream) ticks(start, end int64) (first, last int64) {
	p, o := int64(s.period), int64(s.offset)
	first = (start - o + p - 1) / p
	if start-o < 0 {
		first = 0
	}
	last = (end - o - 1) / p
	if end-o-1 < 0 {
		last = -1
	}
	if s.count > 0 {
		last = min(last, s.count-1)
	}
	return first, last
}

type lokiEntry struct {
	s  int // stream index
	k  int64
	ns int64
}

func quotedValue(re *regexp.Regexp, q string) (string, bool) {
	m := re.FindStringSubmatch(q)
	if m == nil {
		return "", false
	}
	v, err := strconv.Unquote(`"` + m[1] + `"`)
	return v, err == nil
}

// matches applies the project, level and container matchers of q.
func lokiMatcher(q string) func(lokiStream) bool {
	project, hasP := quotedValue(projectRE, q)
	level, hasL := quotedValue(levelRE, q)
	var cre *regexp.Regexp
	if v, ok := quotedValue(containerRE, q); ok {
		cre, _ = regexp.Compile("^(?:" + v + ")$")
	}
	return func(s lokiStream) bool {
		return (!hasP || s.labels["compose_project"] == project) &&
			(!hasL || s.labels["level"] == level) &&
			(cre == nil || cre.MatchString(s.labels["container"]))
	}
}

func lokiOK(rw http.ResponseWriter, data any) {
	writeJSON(rw, map[string]any{"status": "success", "data": data})
}

func (w *World) lokiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(burstPath, w.serveBurst)
	mux.HandleFunc("GET /loki/api/v1/query_range", func(rw http.ResponseWriter, r *http.Request) {
		qv := r.URL.Query()
		q := qv.Get("query")
		if q == "" {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		now := w.now()
		end, start := now.UnixNano(), now.Add(-time.Hour).UnixNano()
		if v, err := strconv.ParseInt(qv.Get("end"), 10, 64); err == nil {
			end = min(v, end)
		}
		if v, err := strconv.ParseInt(qv.Get("start"), 10, 64); err == nil {
			start = v
		}
		start = max(start, now.Add(-lokiLookback).UnixNano())
		match := lokiMatcher(q)
		if strings.Contains(q, "sum by (container, level) (count_over_time(") {
			w.lokiRates(rw, match, end)
			return
		}
		if strings.Contains(q, "count_over_time(") {
			w.lokiMatrix(rw, qv.Get("step"), match, start, end)
			return
		}
		limit := 100
		if v, err := strconv.Atoi(qv.Get("limit")); err == nil && v > 0 {
			limit = v
		}
		filter, hasFilter := "", false
		if m := lineFilter.FindStringSubmatch(q); m != nil {
			if v, err := strconv.Unquote(m[1]); err == nil {
				filter, hasFilter = v, true
			}
		}
		w.mu.Lock()
		streams := w.lokiStreams()
		w.mu.Unlock()
		var es []lokiEntry
		for i, s := range streams {
			if !match(s) {
				continue
			}
			first, last := s.ticks(start, end)
			for k := first; k <= last; k++ {
				if hasFilter && !strings.Contains(s.line(k), filter) {
					continue
				}
				es = append(es, lokiEntry{i, k, k*int64(s.period) + int64(s.offset)})
			}
		}
		backward := qv.Get("direction") != "forward"
		sort.SliceStable(es, func(a, b int) bool {
			if backward {
				return es[a].ns > es[b].ns
			}
			return es[a].ns < es[b].ns
		})
		if len(es) > limit {
			es = es[:limit]
		}
		byStream := map[int][][2]string{}
		var order []int
		for _, e := range es {
			if _, ok := byStream[e.s]; !ok {
				order = append(order, e.s)
			}
			byStream[e.s] = append(byStream[e.s], [2]string{strconv.FormatInt(e.ns, 10), streams[e.s].line(e.k)})
		}
		sort.Ints(order)
		result := []map[string]any{}
		for _, i := range order {
			result = append(result, map[string]any{"stream": streams[i].labels, "values": byStream[i]})
		}
		lokiOK(rw, map[string]any{"resultType": "streams", "result": result})
	})
	mux.HandleFunc("GET /loki/api/v1/label/{name}/values", func(rw http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		set := map[string]bool{}
		w.mu.Lock()
		for _, s := range w.lokiStreams() {
			if v, ok := s.labels[name]; ok {
				set[v] = true
			}
		}
		w.mu.Unlock()
		out := make([]string, 0, len(set))
		for v := range set {
			out = append(out, v)
		}
		sort.Strings(out)
		lokiOK(rw, out)
	})
	return mux
}

// lokiMatrix answers sum(count_over_time(<selector>[1m])) with one series of
// the number of matching entries in the minute ending at each step. Steps with
// no entries are omitted, as in Loki.
func (w *World) lokiMatrix(rw http.ResponseWriter, stepStr string, match func(lokiStream) bool, start, end int64) {
	step, err := strconv.ParseFloat(stepStr, 64)
	if err != nil || step <= 0 {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	stepNS := int64(step * 1e9)
	if (end-start)/stepNS > lokiMaxSteps {
		stepNS = (end - start) / lokiMaxSteps
	}
	w.mu.Lock()
	streams := w.lokiStreams()
	w.mu.Unlock()
	values := [][]any{}
	for t := start; t <= end; t += stepNS {
		n := 0
		for _, s := range streams {
			if match(s) {
				first, last := s.ticks(t-int64(time.Minute)+1, t+1)
				n += int(max(last-first+1, 0))
			}
		}
		if n > 0 {
			values = append(values, []any{float64(t) / 1e9, strconv.Itoa(n)})
		}
	}
	result := []map[string]any{}
	if len(values) > 0 {
		result = append(result, map[string]any{"metric": map[string]string{}, "values": values})
	}
	lokiOK(rw, map[string]any{"resultType": "matrix", "result": result})
}

// lokiRates answers sum by (container, level) (count_over_time(<selector>[5m]))
// as an instant at end: one series per container and level with the number of
// matching entries in the 5 minutes ending at end, in one point. Series with
// no entries are omitted, as in Loki.
func (w *World) lokiRates(rw http.ResponseWriter, match func(lokiStream) bool, end int64) {
	w.mu.Lock()
	streams := w.lokiStreams()
	w.mu.Unlock()
	type key struct{ container, level string }
	counts := map[key]int64{}
	for _, s := range streams {
		if !match(s) {
			continue
		}
		first, last := s.ticks(end-int64(5*time.Minute)+1, end+1)
		if n := last - first + 1; n > 0 {
			counts[key{s.labels["container"], s.labels["level"]}] += n
		}
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].container != keys[j].container {
			return keys[i].container < keys[j].container
		}
		return keys[i].level < keys[j].level
	})
	result := []map[string]any{}
	for _, k := range keys {
		result = append(result, map[string]any{
			"metric": map[string]string{"container": k.container, "level": k.level},
			"values": [][]any{{float64(end) / 1e9, strconv.FormatInt(counts[k], 10)}},
		})
	}
	lokiOK(rw, map[string]any{"resultType": "matrix", "result": result})
}
