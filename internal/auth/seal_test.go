package auth

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSealer(t *testing.T) {
	secret := []byte(strings.Repeat("k", 32))
	s := NewSealer("lookout test v1", secret)
	box, err := s.Seal("user-a", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := s.Open("user-a", box); err != nil || !bytes.Equal(pt, []byte("hello")) {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := s.Open("user-b", box); !errors.Is(err, ErrUnsealable) {
		t.Errorf("other subject: %v", err)
	}
	other := NewSealer("lookout other v1", secret)
	if _, err := other.Open("user-a", box); !errors.Is(err, ErrUnsealable) {
		t.Errorf("other label: %v", err)
	}
	if _, err := s.Open("user-a", box[:5]); !errors.Is(err, ErrUnsealable) {
		t.Errorf("short: %v", err)
	}
}

func TestSealerRejectsShortSecret(t *testing.T) {
	for _, secret := range [][]byte{nil, []byte(strings.Repeat("k", 31))} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%d-byte secret accepted", len(secret))
				}
			}()
			NewSealer("x", secret)
		}()
	}
}

func TestSealerTamper(t *testing.T) {
	s := NewSealer("lookout test v1", []byte(strings.Repeat("k", 32)))
	box, err := s.Seal("user-a", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	box[len(box)-1] ^= 1
	if _, err := s.Open("user-a", box); !errors.Is(err, ErrUnsealable) {
		t.Errorf("tampered ciphertext opened: %v", err)
	}
}
