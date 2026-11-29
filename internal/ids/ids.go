// Package ids makes the ids lookout stores: 16 lowercase base32 characters
// (80 bits) from crypto/rand, for users and invites.
package ids

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a fresh id.
func New() string {
	var b [10]byte
	_, _ = rand.Read(b[:]) // crypto/rand never fails on supported platforms
	return strings.ToLower(enc.EncodeToString(b[:]))
}

// Valid reports whether s has the shape of an id from New.
func Valid(s string) bool {
	if len(s) != 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
