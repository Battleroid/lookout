package readings

import (
	"errors"
	"strconv"
	"time"
)

// ErrBadWindow is returned for a time window that fails ParseWindow's rules.
var ErrBadWindow = errors.New("readings: bad time window")

const (
	defaultSpan  = time.Hour
	minSpan      = 5 * time.Minute
	maxSpan      = 30 * 24 * time.Hour
	futureSlack  = 10 * time.Minute // a to this far ahead is taken as now (client clock skew)
	stepQuantum  = 15 * time.Second
	targetPoints = 240
)

// Window is a validated chart time range. It is never changed after
// ParseWindow; the charts round it down to Step only for their queries.
type Window struct {
	From, To time.Time
	Step     time.Duration
}

// ParseWindow reads a window from integer Unix milliseconds. An empty to is
// now and an empty from is an hour before to, so two empty values give the
// last hour. A to ahead of now by at most 10 minutes (a client clock running
// fast) shifts the whole window back so that to is now and the span is kept.
// It returns ErrBadWindow unless to is then at most now, from is before to,
// and the span is 5 minutes to 30 days. The step is max(15s, span/240) rounded
// up to a multiple of 15s, so a series has at most 241 points.
func ParseWindow(fromMS, toMS string, now time.Time) (Window, error) {
	to := now.UnixMilli()
	if toMS != "" {
		v, err := strconv.ParseInt(toMS, 10, 64)
		if err != nil {
			return Window{}, ErrBadWindow
		}
		to = v
	}
	from := to - defaultSpan.Milliseconds()
	if fromMS != "" {
		v, err := strconv.ParseInt(fromMS, 10, 64)
		if err != nil {
			return Window{}, ErrBadWindow
		}
		from = v
	}
	nowMS := now.UnixMilli()
	if to > nowMS && to <= now.Add(futureSlack).UnixMilli() {
		from -= to - nowMS // a from that wraps is far after to and fails below
		to = nowMS
	}
	// to is bounded first, so to-maxSpan cannot overflow.
	if to > nowMS || from >= to ||
		to-from < minSpan.Milliseconds() || from < to-maxSpan.Milliseconds() {
		return Window{}, ErrBadWindow
	}
	span := time.Duration(to-from) * time.Millisecond
	step := (span/targetPoints + stepQuantum - 1) / stepQuantum * stepQuantum
	step = max(step, stepQuantum)
	return Window{From: time.UnixMilli(from).UTC(), To: time.UnixMilli(to).UTC(), Step: step}, nil
}

// aligned returns the window's bounds rounded down to its step, which is what
// is sent to Prometheus and keys the cache.
func (w Window) aligned() (from, to time.Time) {
	return w.From.Truncate(w.Step), w.To.Truncate(w.Step)
}
