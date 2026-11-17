package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"
)

var errTLSVerification = errors.New("tls_verification")
var keyUsageOID = asn1.ObjectIdentifier{2, 5, 29, 15}

func strongLeafKey(key any) bool {
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return key != nil && key.X != nil && key.Y != nil &&
			(key.Curve == elliptic.P256() || key.Curve == elliptic.P384() || key.Curve == elliptic.P521()) &&
			key.Curve.IsOnCurve(key.X, key.Y)
	case *rsa.PublicKey:
		return key != nil && key.N != nil && key.N.Sign() > 0 && key.N.BitLen() >= 2048 && key.E >= 3 && key.E%2 == 1
	case ed25519.PublicKey:
		return len(key) == ed25519.PublicKeySize
	default:
		return false
	}
}

// This is direct trust in an independently authenticated exact DER leaf, not
// CA/path validation. Never add the peer leaf to RootCAs or fabricate chains.
//
// The host is deliberately not matched against the leaf's names. The pin is
// the exact certificate, so only the holder of its private key can complete
// this handshake whatever address was dialled; a name check would add nothing
// to that, but it did stop the operator's entry boxes from relaying the API
// (the app dials https://<entry>:8443, the one pinned leaf names the API
// host), which is what lets a device reach the API through any entry.
func verifyPinnedLeaf(state tls.ConnectionState, expected [sha256.Size]byte, _ string, now time.Time) error {
	return verifyPinnedCertificate(state, expected, false, now)
}

// SPKI pins authenticate the DER SubjectPublicKeyInfo rather than an exact
// certificate. Renewal with the same key is allowed, but the current leaf must
// still satisfy the same validity, key strength and usage rules. This mode is
// selected only by the explicit independently authenticated pin contract.
func verifyPinnedSPKI(state tls.ConnectionState, expected [sha256.Size]byte, now time.Time) error {
	return verifyPinnedCertificate(state, expected, true, now)
}

func verifyPinnedCertificate(state tls.ConnectionState, expected [sha256.Size]byte, spki bool, now time.Time) error {
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h3" || state.DidResume || len(state.PeerCertificates) == 0 {
		return errTLSVerification
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || len(leaf.Raw) == 0 {
		return errTLSVerification
	}
	pinnedBytes := leaf.Raw
	if spki {
		pinnedBytes = leaf.RawSubjectPublicKeyInfo
		if len(pinnedBytes) == 0 {
			return errTLSVerification
		}
	}
	digest := sha256.Sum256(pinnedBytes)
	if subtle.ConstantTimeCompare(digest[:], expected[:]) != 1 || leaf.Version != 3 ||
		!leaf.BasicConstraintsValid || leaf.IsCA || len(leaf.UnhandledCriticalExtensions) != 0 ||
		now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || !strongLeafKey(leaf.PublicKey) {
		return errTLSVerification
	}
	// RFC 8446 section 4.4.2.2: digitalSignature is required if KU is
	// present. Absence means this extension imposes no restriction; it is not
	// equivalent to a present empty or incompatible usage extension.
	for _, extension := range leaf.Extensions {
		if extension.Id.Equal(keyUsageOID) && (leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0) {
			return errTLSVerification
		}
	}
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		serverAuth = serverAuth || usage == x509.ExtKeyUsageServerAuth
	}
	if !serverAuth {
		return errTLSVerification
	}
	return nil
}
