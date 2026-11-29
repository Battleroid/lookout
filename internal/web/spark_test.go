package web

import (
	"math"
	"strings"
	"testing"
)

func TestSparkPath(t *testing.T) {
	nan, inf := math.NaN(), math.Inf(1)
	for _, tc := range []struct {
		name string
		in   []float64
		want string
	}{
		{"rise", []float64{0, 1}, "M0.0 20.0 L64.0 0.0"},
		{"flat", []float64{3, 3, 3}, "M0.0 10.0 L32.0 10.0 L64.0 10.0"},
		{"gap", []float64{nan, 1, nan, 2, 3}, "M48.0 10.0 L64.0 0.0"},
		{"inf skipped", []float64{0, inf, 1}, ""},
		{"one", []float64{1}, ""},
		{"none", nil, ""},
		{"all nan", []float64{nan, nan, nan}, ""},
		{"lone point between gaps", []float64{1, nan, 2}, ""},
		{"lone point dropped from longer path", []float64{1, nan, 2, 3}, "M42.7 10.0 L64.0 0.0"},
		{"one finite", []float64{nan, 1, inf}, ""},
	} {
		got := SparkPath(tc.in, 64, 20)
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if strings.Contains(got, "NaN") || strings.Contains(got, "Inf") {
			t.Errorf("%s: non-finite in %q", tc.name, got)
		}
	}
}

func TestSparkArea(t *testing.T) {
	if got, want := SparkArea([]float64{0, 1}, 64, 20), "M0.0 20.0 L64.0 0.0 L64.0 20.0 L0.0 20.0 Z"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := SparkArea([]float64{1}, 64, 20); got != "" {
		t.Errorf("%q", got)
	}
	// A lone point between gaps has no area of its own.
	if got, want := SparkArea([]float64{math.NaN(), 1, math.NaN(), 2, 3}, 64, 20), "M48.0 10.0 L64.0 0.0 L64.0 20.0 L48.0 20.0 Z"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
