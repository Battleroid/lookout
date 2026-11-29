package web

import (
	"math"
	"strconv"
	"strings"

	"github.com/Battleroid/lookout/internal/readings"
)

// dash stands for a number that is missing or not finite.
const dash = "—"

// number reads the value a formatter was given: a float64, a *float64, an
// integer, or a Series, which gives its last point. Anything else, a nil
// pointer, and anything not finite is not a number.
func number(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case *float64:
		if x == nil {
			return 0, false
		}
		f = *x
	case int:
		f = float64(x)
	case int64:
		f = float64(x)
	case readings.Series:
		last, ok := x.Last()
		if !ok {
			return 0, false
		}
		f = last
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// trimmed formats f with at most dec decimals and no trailing zeros.
func trimmed(f float64, dec int) string {
	s := strconv.FormatFloat(f, 'f', dec, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "-0" {
		s = "0"
	}
	return s
}

// formatBytes shows a byte count in IEC units with one decimal: "1.5 GiB".
// A value that rounds up to 1024 of a unit is shown in the next unit, and a
// value that rounds to zero never has a sign.
func formatBytes(v any) string {
	f, ok := number(v)
	if !ok {
		return dash
	}
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	a, i, dec := math.Abs(f), 0, 0
	for i < len(units)-1 {
		r := math.Round(a*math.Pow10(dec)) / math.Pow10(dec)
		if r < 1024 {
			break
		}
		a /= 1024
		i++
		dec = 1
	}
	s := strconv.FormatFloat(a, 'f', dec, 64)
	if f < 0 && strings.Trim(s, "0.") != "" {
		s = "-" + s
	}
	return s + " " + units[i]
}

// formatPct shows a 0..1 fraction as a whole percent: "42%".
func formatPct(v any) string {
	f, ok := number(v)
	if !ok {
		return dash
	}
	return strconv.FormatFloat(f*100, 'f', 0, 64) + "%"
}

// formatCores shows CPU cores: "0.25 cores".
func formatCores(v any) string {
	f, ok := number(v)
	if !ok {
		return dash
	}
	if s := trimmed(f, 2); s != "1" {
		return s + " cores"
	}
	return "1 core"
}

// formatNum shows a number with at most three significant digits.
func formatNum(v any) string {
	f, ok := number(v)
	if !ok {
		return dash
	}
	if f == 0 {
		return "0"
	}
	mag := int(math.Floor(math.Log10(math.Abs(f))))
	if mag >= 2 {
		p := math.Pow(10, float64(mag-2))
		return strconv.FormatFloat(math.Round(f/p)*p, 'f', 0, 64)
	}
	return trimmed(f, 2-mag)
}
