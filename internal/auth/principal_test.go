package auth

import (
	"context"
	"testing"
)

func TestRoles(t *testing.T) {
	if (Principal{Role: "reader"}).IsAdmin() {
		t.Error("reader is admin")
	}
	if !(Principal{Role: RoleAdmin}).IsAdmin() {
		t.Error("admin is not admin")
	}
	if RoleAdmin != "admin" || RoleReader != "reader" {
		t.Errorf("role values: %q %q", RoleAdmin, RoleReader)
	}
}

func TestPrincipalContext(t *testing.T) {
	if FromContext(context.Background()) != nil {
		t.Error("anonymous context has a principal")
	}
	p := &Principal{UserID: "u1", Method: "password"}
	if got := FromContext(WithPrincipal(context.Background(), p)); got != p {
		t.Errorf("got %v", got)
	}
}
