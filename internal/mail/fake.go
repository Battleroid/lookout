package mail

import (
	"context"
	"sync"
)

// Fake records messages instead of sending them (tests, in this and other
// packages). Its zero value is ready to use and Enabled.
type Fake struct {
	mu   sync.Mutex
	sent []Message
	fail error
	// failNow fails SendNow only, like a Queue whose Send accepts a message
	// that the mail server later refuses.
	failNow error
}

// Enabled implements Sender.
func (*Fake) Enabled() bool { return true }

// Send implements Sender.
func (f *Fake) Send(_ context.Context, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, m)
	return nil
}

// FailWith makes every later Send return err without recording the message
// (nil: send again).
func (f *Fake) FailWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

// Sent returns a copy of the recorded messages.
func (f *Fake) Sent() []Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Message(nil), f.sent...)
}

// FailNowWith makes every later SendNow return err while Send still succeeds,
// the way a Queue enqueues what the server will refuse (nil: clear).
func (f *Fake) FailNowWith(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNow = err
}

// SendNow implements the optional immediate send that mail.SendNow looks for.
func (f *Fake) SendNow(ctx context.Context, m Message) error {
	f.mu.Lock()
	err := f.failNow
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.Send(ctx, m)
}
