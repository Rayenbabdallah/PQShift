// Package auth uses Ed25519 signatures with classical size assumptions.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"

	"example.com/impact/store"
)

// SignFixed returns the signature as a fixed array.
func SignFixed(priv ed25519.PrivateKey, msg []byte) [64]byte {
	sig := ed25519.Sign(priv, msg)
	return [64]byte(sig) // sink PQ-IMPACT-ARRAY
}

// Issue signs and frames a message; the checks live in helpers.
func Issue(priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	sig := ed25519.Sign(priv, msg)
	if !checkLen(sig) {
		return nil, errors.New("bad signature")
	}
	return frame(sig)
}

func checkLen(sig []byte) bool {
	return len(sig) == ed25519.SignatureSize // sink PQ-IMPACT-LENCHECK
}

// frame writes a one-byte length prefix.
func frame(sig []byte) ([]byte, error) {
	if len(sig) > 255 { // sink PQ-IMPACT-LENMAX
		return nil, errors.New("signature too long")
	}
	out := []byte{byte(len(sig))} // sink PQ-IMPACT-LENPREFIX
	return append(out, sig...), nil
}

// SetSession puts a signed session token in a cookie.
func SetSession(w http.ResponseWriter, priv ed25519.PrivateKey, session []byte) {
	sig := ed25519.Sign(priv, session)
	token := base64.RawURLEncoding.EncodeToString(session) + "." + base64.RawURLEncoding.EncodeToString(sig)
	http.SetCookie(w, &http.Cookie{Name: "s", Value: token}) // sink PQ-IMPACT-COOKIE
	// ML-DSA-65 fits an 8 KB header; SLH-DSA-128s does not.
	w.Header().Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
}

// Pack lays out a 32-byte header followed by the signature.
func Pack(priv ed25519.PrivateKey, msg []byte) []byte {
	buf := make([]byte, 96)
	copy(buf[32:], ed25519.Sign(priv, msg)) // sink PQ-IMPACT-COPY
	return buf
}

// Announce sends a signed datagram.
func Announce(conn *net.UDPConn, priv ed25519.PrivateKey, msg []byte) error {
	_, err := conn.Write(append(msg, ed25519.Sign(priv, msg)...)) // sink PQ-IMPACT-DATAGRAM
	return err
}

// Envelope carries a detached signature.
type Envelope struct {
	Sig  []byte
	Body []byte
}

// Seal signs body into an Envelope.
func Seal(priv ed25519.PrivateKey, body []byte) *Envelope {
	return &Envelope{Sig: ed25519.Sign(priv, body), Body: body}
}

// Wire serializes the signature into a fixed slot.
func (e *Envelope) Wire() [64]byte {
	var out [64]byte
	copy(out[:], e.Sig) // sink PQ-IMPACT-COPY
	return out
}

// Deferred checks the signature length later, from a closure.
func Deferred(priv ed25519.PrivateKey, msg []byte) func() bool {
	sig := ed25519.Sign(priv, msg)
	return func() bool { return len(sig) == 64 } // sink PQ-IMPACT-LENCHECK
}

// NewUser stores the user's verification key.
func NewUser(name string) (*store.User, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return &store.User{Name: name, SigKey: pub}, priv, nil // sink PQ-IMPACT-COLUMN
}
