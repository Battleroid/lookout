// Package mail sends lookout's outgoing email: invites, password resets and
// security notices. Sender is the interface feature packages use; the SMTP
// implementation (LOOKOUT_SMTP_*) lives beside it. With SMTP unset, Disabled is
// used and every email option in the UI is hidden.
package mail

import (
	"context"
	"errors"
)

// Message is one email. Text is required; HTML is optional and, when set, is
// sent as the alternative part. To holds bare addresses.
type Message struct {
	To      []string
	Subject string
	Text    string
	HTML    string
}

// Sender sends mail. Enabled reports whether sending is configured; callers
// hide email options when it is false.
type Sender interface {
	Enabled() bool
	Send(ctx context.Context, m Message) error
}

// ErrDisabled is returned by Disabled.Send.
var ErrDisabled = errors.New("mail: sending is not configured")

// Disabled is the Sender used when SMTP is not configured.
type Disabled struct{}

func (Disabled) Enabled() bool                       { return false }
func (Disabled) Send(context.Context, Message) error { return ErrDisabled }
