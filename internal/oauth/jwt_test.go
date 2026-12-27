package oauth

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newTestJWTManager(t *testing.T) *JWTManager {
	t.Helper()
	manager, err := NewJWTManager(testIssuer, bytes.Repeat([]byte{testSeedByte}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewJWTManager() error = %v", err)
	}
	return manager
}

func testClaims(now time.Time) Claims {
	return Claims{
		Issuer:    testIssuer,
		Subject:   testAgentSub,
		Audience:  testAudience,
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
		IssuedAt:  now.Unix(),
		JWTID:     "jti-1",
		Scope:     "mcp:tools:read",
		AgentID:   testAgentID,
		SessionID: "family-1",
		ClientID:  testClientID,
	}
}

func signRaw(t *testing.T, manager *JWTManager, headerJSON string, payloadJSON []byte) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := header + "." + payload
	signature := ed25519.Sign(manager.privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestNewJWTManagerValidation(t *testing.T) {
	t.Parallel()
	if _, err := NewJWTManager("", make([]byte, ed25519.SeedSize)); err == nil {
		t.Fatal("NewJWTManager(empty issuer) error = nil, want error")
	}
	if _, err := NewJWTManager(testIssuer, make([]byte, 8)); err == nil {
		t.Fatal("NewJWTManager(short seed) error = nil, want error")
	}
	manager := newTestJWTManager(t)
	if manager.Issuer() != testIssuer {
		t.Errorf("Issuer() = %q, want %q", manager.Issuer(), testIssuer)
	}
}

// TestJWTKeyReplacement has a token of each key, and gateways that know one or both.
func TestJWTKeyReplacement(t *testing.T) {
	t.Parallel()
	oldSeed, newSeed := bytes.Repeat([]byte{1}, ed25519.SeedSize), bytes.Repeat([]byte{2}, ed25519.SeedSize)
	now := time.Now()
	manager := func(seed []byte, others ...[]byte) *JWTManager {
		t.Helper()
		manager, err := NewJWTManager(testIssuer, seed, others...)
		if err != nil {
			t.Fatal(err)
		}
		return manager
	}
	sign := func(manager *JWTManager) string {
		t.Helper()
		token, err := manager.SignAccessToken(testClaims(now))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	onlyOld, prepared, switched, onlyNew := manager(oldSeed), manager(oldSeed, newSeed), manager(newSeed, oldSeed), manager(newSeed)
	oldToken, newToken := sign(onlyOld), sign(onlyNew)
	if sign(prepared) != oldToken || sign(switched) != newToken {
		t.Error("a gateway does not sign with its first key")
	}
	for _, test := range []struct {
		name         string
		manager      *JWTManager
		oldOK, newOK bool
	}{
		{"only the old key", onlyOld, true, false},
		{"new key accepted", prepared, true, true},
		{"new key signs", switched, true, true},
		{"only the new key", onlyNew, false, true},
	} {
		for token, want := range map[string]bool{oldToken: test.oldOK, newToken: test.newOK} {
			if _, err := test.manager.VerifyAccessToken(token, testAudience, now); (err == nil) != want {
				t.Errorf("%s: token of the old key %t: %v, want accepted %t", test.name, token == oldToken, err, want)
			}
		}
	}
	if _, err := NewJWTManager(testIssuer, oldSeed, make([]byte, 8)); err == nil {
		t.Error("NewJWTManager(short other seed) error = nil, want error")
	}
}

func TestJWTSignAndVerify(t *testing.T) {
	t.Parallel()
	manager := newTestJWTManager(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	token, err := manager.SignAccessToken(testClaims(now))
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header error = %v", err)
	}
	if string(headerBytes) != `{"alg":"EdDSA","typ":"JWT"}` {
		t.Errorf("header = %s, want fixed EdDSA JWT header", headerBytes)
	}
	claims, err := manager.VerifyAccessToken(token, testAudience, now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}
	if claims.Issuer != testIssuer || claims.Subject != testAgentSub || claims.Audience != testAudience ||
		claims.AgentID != testAgentID || claims.SessionID != "family-1" || claims.ClientID != testClientID ||
		claims.JWTID != "jti-1" || claims.Scope != "mcp:tools:read" {
		t.Errorf("claims = %+v", claims)
	}
	if strings.Join(claims.Scopes(), " ") != "mcp:tools:read" {
		t.Errorf("Scopes() = %v", claims.Scopes())
	}
}

func TestJWTVerifyRejectsInvalidClaimsAndAlgorithms(t *testing.T) {
	t.Parallel()
	manager := newTestJWTManager(t)
	otherManager, err := NewJWTManager(testIssuer, bytes.Repeat([]byte{0x99}, ed25519.SeedSize))
	if err != nil {
		t.Fatalf("NewJWTManager(other) error = %v", err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	signWith := func(mutate func(*Claims)) string {
		claims := testClaims(now)
		if mutate != nil {
			mutate(&claims)
		}
		signed, signErr := manager.SignAccessToken(claims)
		if signErr != nil {
			t.Fatalf("SignAccessToken() error = %v", signErr)
		}
		return signed
	}

	validToken := signWith(nil)
	otherKeyToken, err := otherManager.SignAccessToken(testClaims(now))
	if err != nil {
		t.Fatalf("otherManager.SignAccessToken() error = %v", err)
	}

	tests := []struct {
		name  string
		token string
		aud   string
	}{
		{name: "malformed two parts", token: "a.b", aud: testAudience},
		{name: "bad header base64", token: "!!!." + strings.Split(validToken, ".")[1] + ".sig", aud: testAudience},
		{name: "bad header json", token: base64.RawURLEncoding.EncodeToString([]byte("{")) + "." + strings.Split(validToken, ".")[1] + "." + strings.Split(validToken, ".")[2], aud: testAudience},
		{name: "alg none", token: signRaw(t, manager, `{"alg":"none","typ":"JWT"}`, []byte(`{}`)), aud: testAudience},
		{name: "alg HS256", token: signRaw(t, manager, `{"alg":"HS256","typ":"JWT"}`, []byte(`{}`)), aud: testAudience},
		{name: "wrong typ", token: signRaw(t, manager, `{"alg":"EdDSA","typ":"JWE"}`, []byte(`{}`)), aud: testAudience},
		{name: "bad signature base64", token: strings.Split(validToken, ".")[0] + "." + strings.Split(validToken, ".")[1] + ".!!!", aud: testAudience},
		{name: "short signature", token: strings.Split(validToken, ".")[0] + "." + strings.Split(validToken, ".")[1] + "." + base64.RawURLEncoding.EncodeToString([]byte("short")), aud: testAudience},
		{name: "other signing key", token: otherKeyToken, aud: testAudience},
		{name: "bad payload base64", token: strings.Split(validToken, ".")[0] + ".!!!" + "." + strings.Split(validToken, ".")[2], aud: testAudience},
		{name: "tampered payload", token: strings.Split(validToken, ".")[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+testIssuer+`"}`)) + "." + strings.Split(validToken, ".")[2], aud: testAudience},
		{name: "wrong audience", token: signWith(nil), aud: "https://other.example/mcp"},
		{name: "empty expected audience", token: signWith(nil), aud: ""},
		{name: "audience claim mismatch", token: signWith(func(c *Claims) { c.Audience = "https://other.example/mcp" }), aud: testAudience},
		{name: "wrong issuer", token: signWith(func(c *Claims) { c.Issuer = "https://other-issuer.example" }), aud: testAudience},
		{name: "expired", token: signWith(func(c *Claims) {
			c.IssuedAt = now.Add(-10 * time.Minute).Unix()
			c.ExpiresAt = now.Add(-time.Second).Unix()
		}), aud: testAudience},
		{name: "issued in future", token: signWith(func(c *Claims) {
			c.IssuedAt = now.Add(2 * time.Minute).Unix()
			c.ExpiresAt = now.Add(10 * time.Minute).Unix()
		}), aud: testAudience},
		{name: "missing subject", token: signWith(func(c *Claims) { c.Subject = "" }), aud: testAudience},
		{name: "missing agent id", token: signWith(func(c *Claims) { c.AgentID = "" }), aud: testAudience},
		{name: "missing jti", token: signWith(func(c *Claims) { c.JWTID = "" }), aud: testAudience},
		{name: "missing sid", token: signWith(func(c *Claims) { c.SessionID = "" }), aud: testAudience},
		{name: "missing client id", token: signWith(func(c *Claims) { c.ClientID = "" }), aud: testAudience},
		{name: "missing scope", token: signWith(func(c *Claims) { c.Scope = "  " }), aud: testAudience},
		{name: "non-positive iat", token: signWith(func(c *Claims) { c.IssuedAt = 0 }), aud: testAudience},
		{name: "exp not after iat", token: signWith(func(c *Claims) { c.ExpiresAt = c.IssuedAt }), aud: testAudience},
		{name: "unknown claim", token: signRaw(t, manager, `{"alg":"EdDSA","typ":"JWT"}`, []byte(`{"iss":"`+testIssuer+`","sub":"x","aud":"`+testAudience+`","exp":1,"iat":1,"jti":"x","scope":"s","agent_id":"a","sid":"s","client_id":"c","extra":true}`)), aud: testAudience},
		{name: "trailing payload data", token: signRaw(t, manager, `{"alg":"EdDSA","typ":"JWT"}`, []byte(`{"iss":"`+testIssuer+`"} {"extra":true}`)), aud: testAudience},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := manager.VerifyAccessToken(test.token, test.aud, now); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("VerifyAccessToken() error = %v, want ErrInvalidToken", err)
			}
		})
	}

	expired := signWith(func(c *Claims) {
		c.IssuedAt = now.Add(-10 * time.Minute).Unix()
		c.ExpiresAt = now.Add(-time.Minute).Unix()
	})
	parsed, err := manager.ParseAccessToken(expired)
	if err != nil {
		t.Fatalf("ParseAccessToken(expired) error = %v, want signature-valid claims", err)
	}
	if parsed.AgentID != testAgentID {
		t.Errorf("ParseAccessToken() agent = %q, want %q", parsed.AgentID, testAgentID)
	}
	wrongIssuer := signWith(func(c *Claims) { c.Issuer = "https://other-issuer.example" })
	if _, err := manager.ParseAccessToken(wrongIssuer); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ParseAccessToken(wrong issuer) error = %v, want ErrInvalidToken", err)
	}
}

func TestSignAccessTokenDeterministicEncodingAndVerifyFutureBoundary(t *testing.T) {
	t.Parallel()
	manager := newTestJWTManager(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	claims := testClaims(now)
	first, err := manager.SignAccessToken(claims)
	if err != nil {
		t.Fatalf("SignAccessToken() error = %v", err)
	}
	// Ed25519 signatures are deterministic, so identical claims yield identical tokens.
	second, err := manager.SignAccessToken(claims)
	if err != nil || first != second {
		t.Fatalf("SignAccessToken() not deterministic: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(first, ".")[1])
	if err != nil {
		t.Fatalf("decode payload error = %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("payload JSON error = %v", err)
	}
	for _, field := range []string{"iss", "sub", "aud", "exp", "iat", "jti", "scope", "agent_id", "sid", "client_id"} {
		if _, ok := decoded[field]; !ok {
			t.Errorf("payload missing claim %q", field)
		}
	}
	// Exactly one minute in the future is tolerated for iat.
	manager = newTestJWTManager(t)
	boundaryClaims := testClaims(now)
	boundaryClaims.IssuedAt = now.Add(time.Minute).Unix()
	boundaryToken, err := manager.SignAccessToken(boundaryClaims)
	if err != nil {
		t.Fatalf("SignAccessToken(boundary) error = %v", err)
	}
	if _, err := manager.VerifyAccessToken(boundaryToken, testAudience, now); err != nil {
		t.Fatalf("VerifyAccessToken(iat +1m boundary) error = %v, want allowed", err)
	}
}
