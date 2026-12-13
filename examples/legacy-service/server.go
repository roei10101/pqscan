// Package server is a deliberately outdated TLS service used to demonstrate
// pqscan. Do not copy it.
package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

// NewKeys returns an undersized RSA key and a P-256 ECDSA key.
func NewKeys() (*rsa.PrivateKey, *ecdsa.PrivateKey, error) {
	rk, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, nil, err
	}
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return rk, ek, err
}

// Fingerprint hashes b with SHA-1.
func Fingerprint(b []byte) [20]byte {
	return sha1.Sum(b)
}

// TLSConfig pins classical-only key exchange curves.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
