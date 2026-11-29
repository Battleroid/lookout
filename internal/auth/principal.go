// Package auth defines who a request acts as (Principal) and the primitives
// behind sign-in: Argon2id passwords and sealing of secrets at rest.
package auth

import "context"

// Site roles. A user has exactly one.
const (
	RoleAdmin  = "admin"
	RoleReader = "reader"
)

// Sign-in methods a session can come from.
const (
	MethodPassword = "password"
	MethodPasskey  = "passkey"
	MethodSSO      = "sso"
)

// Principal is the signed-in user of a request.
type Principal struct {
	UserID    string
	Username  string
	Role      string
	SessionID string // hex of the stored session hash; safe to show and post back
	Method    string // how the session signed in: password, passkey or sso

	// MustChangePassword: the account still has the temporary password an
	// admin gave it. Until it is changed, pages redirect to the password page.
	MustChangePassword bool

	// MustEnrollMFA: LOOKOUT_REQUIRE_MFA covers this password session's user
	// and they have no second factor yet. Until they set one up, pages
	// redirect to the two-factor settings.
	MustEnrollMFA bool
}

// IsAdmin reports whether the principal is a site admin.
func (p Principal) IsAdmin() bool { return p.Role == RoleAdmin }

type ctxKey struct{}

// WithPrincipal returns ctx carrying p.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the request's principal, or nil for anonymous requests.
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}
