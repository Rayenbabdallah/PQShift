// Package token exercises third-party (JWT) detection.
package token

import "github.com/golang-jwt/jwt/v5"

// Issue signs an RS256 token.
func Issue(pemKey []byte) (string, error) {
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pemKey) // want PQ-JWT-KEY
	if err != nil {
		return "", err
	}
	return jwt.New(jwt.SigningMethodRS256).SignedString(key) // want PQ-JWT-ALG
}

// Internal uses HMAC, which is symmetric and not flagged.
func Internal(secret []byte) (string, error) {
	return jwt.New(jwt.SigningMethodHS256).SignedString(secret)
}
