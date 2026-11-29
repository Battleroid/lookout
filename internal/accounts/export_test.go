package accounts

import (
	"context"
	"time"
)

// WaitResetWork waits for the background password-reset work to finish.
func (s *Service) WaitResetWork() { s.resetWG.Wait() }

// TOTPCode is the authenticator-app code for secret at t.
func TOTPCode(secret []byte, t time.Time) string { return totpCode(secret, totpStep(t)) }

// SetTOTPTime fixes the time codes are checked against.
func (s *Service) SetTOTPTime(t time.Time) { s.totpAt.Store(&t) }

// SweepChallengesForTest runs the hourly challenge sweep.
func (s *Service) SweepChallengesForTest(ctx context.Context) error { return s.sweepChallenges(ctx) }

// UnlinkForTest runs the unlink rule for uid's identity from provider.
func (s *Service) UnlinkForTest(ctx context.Context, uid, provider string) error {
	u, err := s.store.UserByID(ctx, uid)
	if err != nil {
		return err
	}
	return s.unlinkIdentity(ctx, u, provider, Actor{})
}
