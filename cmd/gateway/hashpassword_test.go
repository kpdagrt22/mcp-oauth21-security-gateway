package main

import (
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
)

func TestHashPasswordIsAcceptedByGateway(t *testing.T) {
	password := []byte("test-only-password")
	hash, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}

	approvers := fmt.Sprintf(`[{"username":"alice","password_hash":%q,"agents":["agent-1"]}]`, hash)
	if _, err := oauth.ParseApprovers(approvers); err != nil {
		t.Fatalf("gateway refused the hash: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), password); err != nil {
		t.Fatalf("hash does not match the password: %v", err)
	}
}

func TestHashPasswordRefusesBadLength(t *testing.T) {
	for _, password := range []string{"", strings.Repeat("a", 73)} {
		if _, err := hashPassword([]byte(password)); err == nil {
			t.Errorf("password of %d bytes was accepted", len(password))
		}
	}
}
