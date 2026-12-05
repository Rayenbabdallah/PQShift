// Package jwt is a minimal offline stand-in for github.com/golang-jwt/jwt/v5,
// exposing just the symbols the fixture uses.
package jwt

import "crypto/rsa"

type SigningMethod interface{ Alg() string }

type method string

func (m method) Alg() string { return string(m) }

var (
	SigningMethodRS256 SigningMethod = method("RS256")
	SigningMethodES256 SigningMethod = method("ES256")
	SigningMethodHS256 SigningMethod = method("HS256")
)

type Token struct{ Method SigningMethod }

func New(m SigningMethod) *Token { return &Token{Method: m} }

func (t *Token) SignedString(key any) (string, error) { return "", nil }

func ParseRSAPrivateKeyFromPEM(pem []byte) (*rsa.PrivateKey, error) { return nil, nil }
