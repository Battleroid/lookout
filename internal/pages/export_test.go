package pages

import "time"

// SetTailTiming replaces the tail's poll, ping and lifetime intervals and its
// clock. Call it before serving.
func (p *Pages) SetTailTiming(poll, ping, life time.Duration, now func() time.Time, after func(time.Duration) <-chan time.Time) {
	p.tail = tailOptions{poll: poll, ping: ping, life: life, now: now, after: after}
}

// ActiveTails is how many tails hold a slot.
func (p *Pages) ActiveTails() int { return int(p.tails.total.Load()) }
