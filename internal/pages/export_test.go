package pages

import (
	"context"
	"time"

	"github.com/Battleroid/lookout/internal/logs"
)

// SetTailTiming replaces the tail's poll, ping and lifetime intervals and its
// clock. Call it before serving.
func (p *Pages) SetTailTiming(poll, ping, life time.Duration, now func() time.Time, after func(time.Duration) <-chan time.Time) {
	p.tail = tailOptions{poll: poll, ping: ping, life: life, now: now, after: after}
}

// ActiveTails is how many tails hold a slot.
func (p *Pages) ActiveTails() int { return int(p.tails.total.Load()) }

// SetContainerRates replaces the stack page's container log rates lookup.
func (p *Pages) SetContainerRates(f func(ctx context.Context, stack string, end time.Time) (map[string]logs.Rate, error)) {
	p.rates = f
}

// SetNow replaces the clock the Timeline's day headings use.
func (p *Pages) SetNow(now func() time.Time) { p.now = now }
