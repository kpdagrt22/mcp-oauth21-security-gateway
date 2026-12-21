package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
)

const pkceMethodS256 = "S256"

var (
	codeChallengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	codeVerifierPattern  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// ValidCodeChallenge reports whether challenge is a well-formed S256 challenge.
func ValidCodeChallenge(challenge string) bool {
	return codeChallengePattern.MatchString(challenge)
}

// ValidCodeVerifier reports whether verifier matches the RFC 7636 charset and
// length bounds for code verifiers.
func ValidCodeVerifier(verifier string) bool {
	return codeVerifierPattern.MatchString(verifier)
}

// S256Challenge computes the base64url-encoded SHA-256 challenge for verifier.
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifyPKCE verifies verifier against challenge using constant-time comparison.
func VerifyPKCE(verifier, challenge string) bool {
	if !ValidCodeVerifier(verifier) || !ValidCodeChallenge(challenge) {
		return false
	}
	expected := S256Challenge(verifier)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(challenge)) == 1
}

func hashOpaqueToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
