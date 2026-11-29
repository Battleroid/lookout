package accounts

import (
	"net/http"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/clientip"
)

// Actor is who an audited change is made by.
type Actor struct {
	UserID string // "": none (CLI, anonymous)
	IP     string
	Via    string // how, when not a browser request: "cli"
}

// RequestActor is the request's principal and client address.
func RequestActor(r *http.Request) Actor {
	var a Actor
	if ip := clientip.From(r.Context()); ip.IsValid() {
		a.IP = ip.String()
	}
	if p := auth.FromContext(r.Context()); p != nil {
		a.UserID = p.UserID
	}
	return a
}

// CLIActor is the actor for admin CLI changes.
func CLIActor() Actor { return Actor{Via: "cli"} }
