package web

import (
	"math"
	"strconv"
	"strings"

	"github.com/Battleroid/lookout/internal/readings"
)

// sparkRun is one unbroken stretch of finite points, already scaled.
type sparkRun struct{ xs, ys []float64 }

// sparkRuns scales points into a w by h box, y inverted (larger is higher),
// and splits them at non-finite points. A run of one point cannot be drawn
// and is dropped; it returns nil when no run has two points. A flat series
// sits at mid-height.
func sparkRuns(points []float64, w, h float64) []sparkRun {
	lo, hi, n := math.Inf(1), math.Inf(-1), 0
	for _, v := range points {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		lo, hi, n = math.Min(lo, v), math.Max(hi, v), n+1
	}
	if n < 2 || math.IsNaN(w) || math.IsInf(w, 0) || math.IsNaN(h) || math.IsInf(h, 0) {
		return nil
	}
	var runs []sparkRun
	var cur *sparkRun
	for i, v := range points {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			cur = nil
			continue
		}
		if cur == nil {
			runs = append(runs, sparkRun{})
			cur = &runs[len(runs)-1]
		}
		y := h / 2
		if hi > lo {
			y = h - (v-lo)/(hi-lo)*h
		}
		cur.xs = append(cur.xs, float64(i)/float64(len(points)-1)*w)
		cur.ys = append(cur.ys, y)
	}
	kept := runs[:0]
	for _, r := range runs {
		if len(r.xs) >= 2 {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

func coord(b *strings.Builder, op string, x, y float64) {
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	b.WriteString(op)
	b.WriteString(strconv.FormatFloat(x, 'f', 1, 64))
	b.WriteByte(' ')
	b.WriteString(strconv.FormatFloat(y, 'f', 1, 64))
}

// SparkPath returns an SVG path "M x y L x y …" for points in a w by h box.
// Non-finite points are skipped and the line restarts with a new M after
// each gap. A run of one point is left out, and it returns "" when no run has
// two or more points.
func SparkPath(points []float64, w, h float64) string {
	var b strings.Builder
	for _, r := range sparkRuns(points, w, h) {
		coord(&b, "M", r.xs[0], r.ys[0])
		for i := 1; i < len(r.xs); i++ {
			coord(&b, "L", r.xs[i], r.ys[i])
		}
	}
	return b.String()
}

// SparkArea is SparkPath closed down to the baseline, one shape per unbroken
// stretch, for the fill under the line. It returns "" when SparkPath would.
func SparkArea(points []float64, w, h float64) string {
	var b strings.Builder
	for _, r := range sparkRuns(points, w, h) {
		coord(&b, "M", r.xs[0], r.ys[0])
		for i := 1; i < len(r.xs); i++ {
			coord(&b, "L", r.xs[i], r.ys[i])
		}
		coord(&b, "L", r.xs[len(r.xs)-1], h)
		coord(&b, "L", r.xs[0], h)
		b.WriteString(" Z")
	}
	return b.String()
}

// seriesPoints reads the points of a Series or a []float64, as templates pass
// them. Anything else has none.
func seriesPoints(v any) []float64 {
	switch s := v.(type) {
	case readings.Series:
		return s.Points
	case *readings.Series:
		if s != nil {
			return s.Points
		}
	case []float64:
		return s
	}
	return nil
}
