package oauth

import (
	"strings"
	"testing"
)

func TestPKCEKnownVector(t *testing.T) {
	t.Parallel()

	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	if got := S256Challenge(verifier); got != challenge {
		t.Fatalf("S256Challenge() = %q, want %q", got, challenge)
	}
	if !ValidCodeVerifier(verifier) || !ValidCodeChallenge(challenge) {
		t.Fatal("known RFC 7636 S256 vector rejected by validation")
	}
	if !VerifyPKCE(verifier, challenge) {
		t.Fatal("VerifyPKCE() = false, want true for known vector")
	}
	if VerifyPKCE(strings.Repeat("a", 64), challenge) {
		t.Fatal("VerifyPKCE() = true for wrong verifier")
	}
}

func TestPKCEValidationBoundaries(t *testing.T) {
	t.Parallel()

	if ValidCodeVerifier(strings.Repeat("a", 42)) || !ValidCodeVerifier(strings.Repeat("a", 43)) {
		t.Error("code verifier length boundary should be min 43")
	}
	if !ValidCodeVerifier(strings.Repeat("a", 128)) || ValidCodeVerifier(strings.Repeat("a", 129)) {
		t.Error("code verifier length boundary should be max 128")
	}
	if !ValidCodeVerifier(strings.Repeat("A-Za-z0-9._~-", 4)) {
		t.Error("valid verifier characters unexpectedly rejected")
	}
	if ValidCodeVerifier("has spaces or $") || ValidCodeVerifier("") {
		t.Error("invalid verifier characters accepted")
	}
	if !ValidCodeChallenge(strings.Repeat("A", 43)) {
		t.Error("valid 43-char challenge rejected")
	}
	if ValidCodeChallenge(strings.Repeat("A", 42)) || ValidCodeChallenge(strings.Repeat("A", 44)) || ValidCodeChallenge(strings.Repeat("A", 42)+"+") {
		t.Error("invalid challenge accepted")
	}
	if VerifyPKCE("short", strings.Repeat("A", 43)) {
		t.Error("invalid verifier accepted by VerifyPKCE")
	}
	if VerifyPKCE(strings.Repeat("a", 43), "short") {
		t.Error("invalid challenge accepted by VerifyPKCE")
	}
	if VerifyPKCE(strings.Repeat("a", 43), strings.Repeat("A", 43)) {
		t.Error("mismatched verifier/challenge accepted")
	}
}
