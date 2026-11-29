package accounts

// WebAuthn (passkeys and security keys): the relying-party configuration.
// The ceremonies, the credential store and the pages build on webAuthn().

import (
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthn returns the relying party for this server. The RP ID is exactly
// the host of LOOKOUT_BASE_URL and the only accepted origin is the public
// origin.
//
// Registration asks for a discoverable credential and user verification
// without requiring either, so PIN-less security keys still work as a
// second step; a sign-in without a password checks user verification on
// each assertion instead. Attestation is not requested.
func (s *Service) webAuthn() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:                  s.d.Cfg.Host(),
		RPDisplayName:         SiteName,
		RPOrigins:             []string{s.d.Cfg.Origin()},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: challengeTTL, TimeoutUVD: challengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: challengeTTL, TimeoutUVD: challengeTTL},
		},
	})
}

// passkeysAvailable reports whether passkeys work here: LOOKOUT_BASE_URL
// names a domain (WebAuthn refuses IP addresses).
func (s *Service) passkeysAvailable() bool {
	_, err := s.webAuthn()
	return err == nil
}
