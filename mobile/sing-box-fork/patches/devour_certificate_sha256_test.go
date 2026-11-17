package tls

import (
	"crypto/sha256"
	"testing"
)

func TestDevourCertificateSHA256Verifier(t *testing.T) {
	leaf := []byte("exact-leaf-certificate-DER")
	pin := sha256.Sum256(leaf)
	if err := verifyDevourCertificateSHA256(
		[][]byte{pin[:]}, [][]byte{leaf}); err != nil {
		t.Fatal(err)
	}
	wrong := sha256.Sum256([]byte("other-certificate"))
	if err := verifyDevourCertificateSHA256(
		[][]byte{wrong[:]}, [][]byte{leaf}); err == nil {
		t.Fatal("wrong certificate pin accepted")
	}
	if err := verifyDevourCertificateSHA256(
		[][]byte{pin[:]}, nil); err == nil {
		t.Fatal("empty certificate chain accepted")
	}
}
