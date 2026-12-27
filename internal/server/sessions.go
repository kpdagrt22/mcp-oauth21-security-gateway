package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strings"
)

// rpcSessionNotFound is the code that the official SDKs use for it.
const rpcSessionNotFound = -32001

// sessionSigner ties each session of the MCP server to the sign-in that started
// it. The MCP server cannot do this behind the gateway, because it does not see who
// is calling. The signature is a part of the ID that the client gets. So every
// gateway with the same key accepts it, and none has to remember anything. The first
// key signs. The others are only accepted.
type sessionSigner [][]byte

func (keys sessionSigner) sign(id, signIn string) string {
	return signSession(keys[0], id, signIn)
}

func signSession(key []byte, id, signIn string) string {
	mac := hmac.New(sha256.New, key)
	// The gateway creates the name of a sign-in, and it contains no line break.
	mac.Write([]byte(signIn + "\n" + id))
	return id + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// open returns the ID that the MCP server knows, if this sign-in started the session.
func (keys sessionSigner) open(signed, signIn string) (id string, ok bool) {
	end := strings.LastIndexByte(signed, '.')
	if end < 0 {
		return "", false
	}
	id = signed[:end]
	return id, slices.ContainsFunc(keys, func(key []byte) bool {
		return hmac.Equal([]byte(signed), []byte(signSession(key, id, signIn)))
	})
}
