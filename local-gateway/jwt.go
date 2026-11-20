package main

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"time"
)

// Claims carried by tokens issued by the enterprise server.
type Claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ID        string `json:"jti"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	Expiry    int64  `json:"exp"`
	// Scope binds the token to one operation: "terminal:read" or "print".
	Scope string `json:"scope"`
	// The following claims are required for "print" tokens.
	TerminalID string `json:"terminal_id,omitempty"`
	DocSHA256  string `json:"doc_sha256,omitempty"`
	Printer    string `json:"printer,omitempty"`
}

// Rejection reasons reported to the enterprise audit log.
var (
	ErrTokenMalformed  = errors.New("token_malformed")
	ErrTokenAlgorithm  = errors.New("token_algorithm_not_allowed")
	ErrTokenSignature  = errors.New("token_invalid_signature")
	ErrTokenExpired    = errors.New("token_expired")
	ErrTokenNotYet     = errors.New("token_not_yet_valid")
	ErrTokenIssuer     = errors.New("token_wrong_issuer")
	ErrTokenAudience   = errors.New("token_wrong_audience")
	ErrTokenScope      = errors.New("token_scope_mismatch")
	ErrTokenMissingJTI = errors.New("token_missing_id")
)

var b64 = base64.RawURLEncoding

// VerifyToken checks an ES256-signed JWT (RFC 7519) following the
// best current practices of RFC 8725: the algorithm is fixed, never
// taken from the token, and every relevant claim is validated.
func VerifyToken(token string, pub *ecdsa.PublicKey, issuer, audience, scope string, skew time.Duration, now time.Time) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrTokenMalformed
	}
	headerJSON, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, ErrTokenMalformed
	}
	if header.Alg != "ES256" {
		return nil, ErrTokenAlgorithm
	}

	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, ErrTokenSignature
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, ErrTokenSignature
	}

	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrTokenMalformed
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrTokenMalformed
	}

	t := now.Unix()
	sk := int64(skew / time.Second)
	switch {
	case c.Issuer != issuer:
		return nil, ErrTokenIssuer
	case c.Audience != audience:
		return nil, ErrTokenAudience
	case c.Expiry == 0 || t > c.Expiry+sk:
		return nil, ErrTokenExpired
	case c.NotBefore != 0 && t+sk < c.NotBefore:
		return nil, ErrTokenNotYet
	case c.ID == "":
		return nil, ErrTokenMissingJTI
	case c.Scope != scope:
		return nil, ErrTokenScope
	}
	return &c, nil
}
