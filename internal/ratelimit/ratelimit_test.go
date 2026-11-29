package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(2, time.Minute, 2).WithClock(func() time.Time { return now })
	for i := range 2 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("attempt %d refused", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok || wait <= 0 || wait > 30*time.Second {
		t.Fatalf("third: %v %v", ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("other key limited")
	}
	now = now.Add(30 * time.Second)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("not refilled")
	}
	l.Refund("a")
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("refund lost")
	}
	l.Reset("a")
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("reset lost")
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for _, c := range []struct {
		n     int
		per   time.Duration
		burst int
	}{{0, time.Minute, 1}, {1, 0, 1}, {1, time.Minute, 0}, {-1, time.Minute, 1}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New(%d, %v, %d) did not panic", c.n, c.per, c.burst)
				}
			}()
			New(c.n, c.per, c.burst)
		}()
	}
}
