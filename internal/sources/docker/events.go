package docker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxEventLine = 64 << 10
	idleTimeout  = 90 * time.Second
	backoffMin   = time.Second
	backoffMax   = 30 * time.Second
	healthyAfter = 60 * time.Second
)

var (
	// ErrLineTooLong means one event line exceeded 64 KiB: a protocol error.
	ErrLineTooLong = errors.New("docker: event line too long")
	// ErrStreamEnded means the daemon closed the event stream.
	ErrStreamEnded = errors.New("docker: event stream ended")
)

// streamCfg holds the stream timings; tests shorten them.
type streamCfg struct {
	idle, backoffMin, backoffMax, healthy time.Duration
	sleep                                 func(ctx context.Context, d time.Duration) // nil: real timer
}

var defaultStreamCfg = streamCfg{idle: idleTimeout, backoffMin: backoffMin, backoffMax: backoffMax, healthy: healthyAfter}

func (cfg streamCfg) wait(ctx context.Context, d time.Duration) {
	if cfg.sleep != nil {
		cfg.sleep(ctx, d)
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// sinceParam formats t exactly (integer seconds, 9-digit nanoseconds); Docker's
// since is inclusive, so rounding up would drop events.
func sinceParam(t time.Time) string {
	return fmt.Sprintf("%d.%09d", t.Unix(), t.Nanosecond())
}

// Event is one redacted container or network event. Attributes are passed
// through the label filter, so only compose and OCI image values survive.
type Event struct {
	Type, Action, ID, Project string
	Time                      time.Time // zero when the daemon sent no timestamp
	Attributes                map[string]string
}

type rawEvent struct {
	Type   string
	Action string
	Actor  struct {
		ID         string
		Attributes map[string]string
	}
	Time     int64 `json:"time"`
	TimeNano int64 `json:"timeNano"`
}

// decodeEvent returns false for lines that are not a usable event. It never
// reports why with any of the line's content.
func decodeEvent(line []byte) (Event, bool) {
	var r rawEvent
	if err := json.Unmarshal(line, &r); err != nil {
		return Event{}, false
	}
	if (r.Type != "container" && r.Type != "network") || !idRe.MatchString(r.Actor.ID) {
		return Event{}, false
	}
	// Exec actions look like "exec_start: <command line>"; keep the verb only.
	action, _, _ := strings.Cut(r.Action, ":")
	e := Event{
		Type: r.Type, Action: strings.TrimSpace(action), ID: r.Actor.ID,
		Project:    r.Actor.Attributes[labelProject],
		Attributes: filterLabels(r.Actor.Attributes),
	}
	switch {
	case r.TimeNano > 0:
		e.Time = time.Unix(0, r.TimeNano).UTC()
	case r.Time > 0:
		e.Time = time.Unix(r.Time, 0).UTC()
	}
	return e, true
}

// streamOnce opens one events connection and feeds every event to emit until
// the stream ends, goes idle, breaks protocol or ctx is cancelled. onConnect
// runs once the daemon has answered 200. It always returns a non-nil error.
func (c *Client) streamOnce(ctx context.Context, since time.Time, onConnect func(), emit func(Event) bool) error {
	q := url.Values{"filters": {`{"type":["container","network"]}`}}
	if !since.IsZero() {
		q.Set("since", sinceParam(since))
	}
	path := "/" + apiVersion + "/events"
	if err := check(http.MethodGet, path, q); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var idled atomic.Bool
	idle := time.AfterFunc(c.ev.idle, func() { idled.Store(true); cancel() })
	defer idle.Stop()
	fail := func(err error) error {
		switch {
		case idled.Load():
			return ErrTimeout
		case ctx.Err() != nil:
			return ctx.Err()
		}
		return mapErr(err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return errors.New("docker: invalid request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.stream.Do(req)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode)
	}
	onConnect()
	idle.Reset(c.ev.idle)

	br := bufio.NewReaderSize(resp.Body, maxEventLine+1)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return ErrLineTooLong
		}
		if len(line) > 0 {
			if ev, ok := decodeEvent(line); ok {
				// The idle timer is paused while the consumer works, so a slow
				// consumer is never mistaken for a silent stream.
				idle.Stop()
				ok := emit(ev)
				idle.Reset(c.ev.idle)
				if !ok {
					return ctx.Err()
				}
			} else {
				c.log.Debug("docker events: skipped an unusable line", "bytes", len(line))
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) && !idled.Load() && ctx.Err() == nil {
				return ErrStreamEnded
			}
			return fail(err)
		}
	}
}

// Events opens one stream of container and network events since the given
// time (zero means now). Both channels close when the stream ends; the error
// channel then holds the reason. It does not reconnect; see Subscribe. The
// caller must drain the event channel or cancel ctx, or the stream goroutine
// blocks.
func (c *Client) Events(ctx context.Context, since time.Time) (<-chan Event, <-chan error) {
	evs := make(chan Event)
	errs := make(chan error, 1)
	go func() {
		defer close(errs)
		defer close(evs)
		errs <- c.streamOnce(ctx, since, func() {}, func(e Event) bool {
			select {
			case evs <- e:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}()
	return evs, errs
}

// Subscribe keeps an event stream open until ctx is cancelled, reconnecting
// with jittered backoff (1s to 30s, reset after a stream that stayed up for
// 60s). Each reconnect resumes at the last event time. onStatus reports
// connected on every change, including the first result. Docker sends no
// keepalives, so a connected stream that stays silent for the idle timeout is
// refreshed quietly: no status change, no backoff. A resumed stream can repeat
// the last event, so handlers must be idempotent.
func (c *Client) Subscribe(ctx context.Context, since time.Time, onEvent func(Event), onStatus func(connected bool)) {
	var last *bool
	status := func(v bool) {
		if last == nil || *last != v {
			last = &v
			onStatus(v)
		}
	}
	var lastEvent time.Time
	backoff := c.ev.backoffMin
	down := false // for state-change logging
	for ctx.Err() == nil {
		start := time.Now()
		var connectedAt time.Time
		err := c.streamOnce(ctx, since, func() {
			connectedAt = time.Now()
			status(true)
			if down {
				down = false
				c.log.Info("docker events stream recovered")
			}
		}, func(e Event) bool {
			if !e.Time.IsZero() {
				lastEvent = e.Time
			}
			onEvent(e)
			return ctx.Err() == nil
		})
		if ctx.Err() != nil {
			return
		}
		switch {
		case !lastEvent.IsZero():
			since = lastEvent
		case since.IsZero():
			since = start
		}
		if errors.Is(err, ErrTimeout) && !connectedAt.IsZero() {
			c.log.Debug("docker events stream idle, refreshing")
			continue
		}
		status(false)
		if !down {
			down = true
			c.log.Warn("docker events stream down", "reason", err.Error())
		}
		if !connectedAt.IsZero() && time.Since(connectedAt) >= c.ev.healthy {
			backoff = c.ev.backoffMin
		}
		c.ev.wait(ctx, backoff/2+rand.N(backoff/2+1)) //nolint:gosec // jitter, not security
		backoff = min(backoff*2, c.ev.backoffMax)
	}
}
