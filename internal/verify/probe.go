package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

// hybridGroups are the post-quantum key exchanges a probe offers.
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Probe connects to a TLS endpoint offering only hybrid post-quantum key
// exchanges. It passes if the server negotiates one. If it does not, a second,
// classical handshake tells "no post-quantum support" apart from "unreachable".
//
// The probe sends no application data and only inspects the handshake, so it
// does not verify the certificate chain; it reports the certificate's key type.
func Probe(ctx context.Context, addr string, timeout time.Duration) Check {
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	host, _, _ := net.SplitHostPort(addr)
	name := "probe " + addr

	state, err := handshake(ctx, addr, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   hybridGroups,
		InsecureSkipVerify: true, // handshake inspection only; no data is sent
	}, timeout)
	if err == nil {
		return Check{Name: name, Status: Pass,
			Summary: fmt.Sprintf("negotiated %v (%s)", state.CurveID, tls.VersionName(state.Version)),
			Details: certDetails(state)}
	}

	classical, cerr := handshake(ctx, addr, &tls.Config{ServerName: host, InsecureSkipVerify: true}, timeout)
	if cerr != nil {
		return Check{Name: name, Status: Fail, Summary: "cannot complete a TLS handshake: " + cerr.Error()}
	}
	d := []string{"post-quantum-only handshake: " + err.Error()}
	if classical.Version < tls.VersionTLS13 {
		d = append(d, "the server does not offer TLS 1.3, which hybrid key exchange requires")
	}
	return Check{Name: name, Status: Fail,
		Summary: fmt.Sprintf("no hybrid post-quantum key exchange; the server negotiates %v (%s)", classical.CurveID, tls.VersionName(classical.Version)),
		Details: append(d, certDetails(classical)...)}
}

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState(), nil
}

// certDetails describes the leaf certificate's key: post-quantum key exchange
// protects the session, but the certificate signature is a separate migration.
func certDetails(s tls.ConnectionState) []string {
	if len(s.PeerCertificates) == 0 {
		return nil
	}
	c := s.PeerCertificates[0]
	key := c.PublicKeyAlgorithm.String()
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		key = fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		key = "ECDSA " + k.Curve.Params().Name
	}
	vulnerable := c.PublicKeyAlgorithm == x509.RSA || c.PublicKeyAlgorithm == x509.ECDSA || c.PublicKeyAlgorithm == x509.Ed25519
	line := fmt.Sprintf("certificate key %s, signed with %s", key, c.SignatureAlgorithm)
	if vulnerable {
		line += ": quantum-vulnerable (NIST IR 8547: signatures deprecated after 2030); plan ML-DSA certificates with your CA"
	}
	return []string{line}
}
