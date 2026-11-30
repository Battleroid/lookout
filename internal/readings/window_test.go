package readings

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func ms(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

func TestParseWindow(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(d time.Duration) string { return ms(now.Add(d)) }
	tests := []struct {
		name     string
		from, to string
		step     time.Duration // 0 means ErrBadWindow
	}{
		{"default is the last hour", "", "", 15 * time.Second},
		{"one hour", at(-time.Hour), at(0), 15 * time.Second},
		{"to defaults to now", at(-2 * time.Hour), "", 30 * time.Second},
		{"to only defaults from", "", at(-time.Minute), 15 * time.Second},
		{"exactly 5m", at(-5 * time.Minute), at(0), 15 * time.Second},
		{"to 60s ahead shifts the window", at(-time.Hour), at(60 * time.Second), 30 * time.Second},
		{"to 5m ahead shifts the window", at(-time.Hour), at(5 * time.Minute), 30 * time.Second},
		{"to 10m ahead shifts the window", at(-time.Hour), at(10 * time.Minute), 30 * time.Second},
		{"6h", at(-6 * time.Hour), at(0), 90 * time.Second},
		{"step rounds up to 15s", at(-7 * time.Hour), at(0), 105 * time.Second}, // 105 s exactly
		{"7h plus 1m rounds up", at(-7*time.Hour - time.Minute), at(0), 120 * time.Second},
		{"30d", at(-30 * 24 * time.Hour), at(0), 3 * time.Hour},
		{"from after to", at(0), at(-time.Hour), 0},
		{"zero span", at(-time.Hour), at(-time.Hour), 0},
		{"under 5m", at(-4 * time.Minute), at(0), 0},
		{"90d", at(-90 * 24 * time.Hour), at(0), 0},
		{"just over 30d", at(-30*24*time.Hour - time.Millisecond), at(0), 0},
		{"to 11m ahead", at(-time.Hour), at(11 * time.Minute), 0},
		{"5m window shifted from 30s ahead", at(-5*time.Minute + 30*time.Second), at(30 * time.Second), 15 * time.Second},
		{"span under 5m stays under after the shift", at(-4*time.Minute + 30*time.Second), at(30 * time.Second), 0},
		{"30d window shifted from 5m ahead", at(-30*24*time.Hour + 5*time.Minute), at(5 * time.Minute), 3 * time.Hour},
		{"non-numeric from", "abc", at(0), 0},
		{"non-numeric to", at(-time.Hour), "1e3", 0},
		{"float", "1.5", at(0), 0},
		{"overflow", "99999999999999999999", at(0), 0},
		{"min int64 from", "-9223372036854775808", at(0), 0},
		{"negative", "-1", "-1", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w, err := ParseWindow(tc.from, tc.to, now)
			if tc.step == 0 {
				if !errors.Is(err, ErrBadWindow) {
					t.Fatalf("got %+v, %v; want ErrBadWindow", w, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if w.Step != tc.step {
				t.Errorf("step %v, want %v", w.Step, tc.step)
			}
			if w.Step%(15*time.Second) != 0 {
				t.Errorf("step %v not a multiple of 15s", w.Step)
			}
		})
	}
}

func TestParseWindowShiftsFutureTo(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	w, err := ParseWindow(ms(now.Add(-5*time.Minute+30*time.Second)), ms(now.Add(30*time.Second)), now)
	if err != nil || !w.To.Equal(now) || w.To.Sub(w.From) != 5*time.Minute {
		t.Fatalf("got %+v, %v", w, err)
	}
	w, err = ParseWindow(ms(now.Add(-time.Hour)), ms(now.Add(5*time.Minute)), now)
	if err != nil || !w.To.Equal(now) || w.To.Sub(w.From) != time.Hour+5*time.Minute {
		t.Fatalf("got %+v, %v", w, err)
	}
	// A shifted window still has at most 241 points.
	if n := int(w.To.Sub(w.From)/w.Step) + 1; n > 241 {
		t.Errorf("%d points", n)
	}
}

func TestParseWindowDefaultBounds(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 123e6, time.UTC)
	w, err := ParseWindow("", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if !w.To.Equal(now.Truncate(time.Millisecond)) || w.To.Sub(w.From) != time.Hour {
		t.Fatalf("window %+v", w)
	}
}

// The step keeps every series within 241 points, including after the
// window is rounded down to the step for the query.
func TestParseWindowPointBound(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, span := range []time.Duration{
		5 * time.Minute, 7 * time.Minute, time.Hour, 61 * time.Minute, 3*time.Hour + 17*time.Second,
		7*time.Hour + time.Millisecond, 25 * time.Hour, 30 * 24 * time.Hour,
	} {
		for _, shift := range []time.Duration{0, time.Millisecond, 7 * time.Second, 14999 * time.Millisecond} {
			to := now.Add(-shift)
			w, err := ParseWindow(ms(to.Add(-span)), ms(to), now)
			if err != nil {
				t.Fatalf("span %v: %v", span, err)
			}
			from, end := w.aligned()
			if n := int(end.Sub(from)/w.Step) + 1; n > 241 {
				t.Errorf("span %v shift %v: %d points", span, shift, n)
			}
			if !from.Before(end) {
				t.Errorf("span %v: aligned window empty", span)
			}
		}
	}
}
