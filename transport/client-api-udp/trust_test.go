package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func pinTestCertificate(t *testing.T, key crypto.Signer, mutate func(*x509.Certificate)) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	if key == nil {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = generated
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-pin-issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	issuerDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	if mutate != nil {
		mutate(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, issuerDER}, PrivateKey: key}, parsed
}

func pinTestState(leaf *x509.Certificate) tls.ConnectionState {
	return tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h3", PeerCertificates: []*x509.Certificate{leaf}}
}

func TestPinSchema1UnchangedAndSchema2And3ExactFields(t *testing.T) {
	legacy := contractTestRequest(t)
	fields := contractTestFields(t, legacy)
	if len(fields) != 10 {
		t.Fatal("schema1 field set changed")
	}
	if _, ok := fields["trust_mode"]; ok {
		t.Fatal("schema1 acquired trust discriminator")
	}
	if _, ok := decodeRequest(contractTestJSON(t, legacy)); !ok {
		t.Fatal("schema1 rejected")
	}
	request := legacy
	request.Schema = 2
	request.TrustMode = "leaf_sha256"
	request.CAPEM = ""
	request.LeafSHA256 = strings.Repeat("a", 64)
	fields = contractTestFields(t, request)
	if len(fields) != 12 {
		t.Fatal("schema2 exact field set wrong")
	}
	decoded, ok := decodeRequest(contractTestJSON(t, fields))
	if !ok {
		t.Fatal("valid schema2 rejected")
	}
	prepared, code := prepare(decoded)
	if code != "none" || prepared.leafPin == nil || prepared.roots != nil {
		t.Fatal("pin trust was not distinct from CA trust")
	}
	for _, field := range []string{"trust_mode", "leaf_sha256"} {
		for _, mutation := range []string{"missing", "null", "case", "duplicate"} {
			t.Run(field+"/"+mutation, func(t *testing.T) {
				bad := contractTestFields(t, request)
				switch mutation {
				case "missing":
					delete(bad, field)
				case "null":
					bad[field] = json.RawMessage("null")
				case "case":
					bad[strings.ToUpper(field)] = bad[field]
					delete(bad, field)
				}
				raw := contractTestJSON(t, bad)
				if mutation == "duplicate" {
					raw = append(append([]byte{}, raw[:len(raw)-1]...), []byte(",\""+field+"\":"+string(bad[field])+"}")...)
				}
				if _, ok := decodeRequest(raw); ok {
					t.Fatal("ambiguous trust shape accepted")
				}
			})
		}
	}
	fields["schema"] = json.RawMessage("1")
	if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
		t.Fatal("pin fields accepted in legacy schema")
	}
	request.Schema = 3
	fields = contractTestFields(t, request)
	if len(fields) != 12 {
		t.Fatal("schema3 exact field set wrong")
	}
	decoded, ok = decodeRequest(contractTestJSON(t, fields))
	if !ok {
		t.Fatal("valid schema3 rejected")
	}
	prepared, code = prepare(decoded)
	if code != "none" || !prepared.diagnostics || prepared.leafPin == nil || prepared.roots != nil {
		t.Fatal("schema3 pin diagnostics trust was not selected")
	}
}

func TestPinTrustModeRefusalsBeforeTransport(t *testing.T) {
	base := contractTestRequest(t)
	base.Schema = 2
	base.TrustMode = "leaf_sha256"
	base.CAPEM = ""
	base.LeafSHA256 = strings.Repeat("a", 64)
	for _, test := range []struct {
		name   string
		mutate func(*Request)
	}{
		{"unknown-mode", func(r *Request) { r.TrustMode = "insecure" }},
		{"missing-mode", func(r *Request) { r.TrustMode = "" }},
		{"mixed-ca-pin", func(r *Request) { r.CAPEM = "not allowed even if CA were valid" }},
		{"empty-pin", func(r *Request) { r.LeafSHA256 = "" }},
		{"short-pin", func(r *Request) { r.LeafSHA256 = strings.Repeat("a", 63) }},
		{"long-pin", func(r *Request) { r.LeafSHA256 = strings.Repeat("a", 65) }},
		{"uppercase-pin", func(r *Request) { r.LeafSHA256 = strings.Repeat("A", 64) }},
		{"nonhex-pin", func(r *Request) { r.LeafSHA256 = strings.Repeat("g", 64) }},
		{"ca-with-pin", func(r *Request) { r.TrustMode = "ca"; r.CAPEM = contractTestCA(t) }},
		{"legacy-with-pin", func(r *Request) { r.Schema = 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := base
			test.mutate(&r)
			if _, code := prepare(r); code != "invalid_request" {
				t.Fatalf("trust ambiguity accepted: %s", code)
			}
		})
	}
	ca := contractTestRequest(t)
	ca.Schema = 2
	ca.TrustMode = "ca"
	fields := contractTestFields(t, ca)
	fields["leaf_sha256"] = json.RawMessage(`""`)
	decoded, ok := decodeRequest(contractTestJSON(t, fields))
	if !ok {
		t.Fatal("explicit schema2 CA rejected")
	}
	p, code := prepare(decoded)
	if code != "none" || p.roots == nil || p.leafPin != nil {
		t.Fatal("schema2 CA mode changed")
	}
	decoded.CAPEM = ""
	if _, code := prepare(decoded); code != "invalid_ca" {
		t.Fatal("empty CA silently became pin mode")
	}
	ca = contractTestRequest(t)
	ca.Schema = 3
	ca.TrustMode = "ca"
	fields = contractTestFields(t, ca)
	fields["leaf_sha256"] = json.RawMessage(`""`)
	decoded, ok = decodeRequest(contractTestJSON(t, fields))
	if !ok {
		t.Fatal("explicit schema3 CA rejected")
	}
	p, code = prepare(decoded)
	if code != "none" || !p.diagnostics || p.roots == nil || p.leafPin != nil {
		t.Fatal("schema3 CA mode changed")
	}
}

func TestPinKeyUsageAbsenceAndPresentIncompatibility(t *testing.T) {
	for _, test := range []struct {
		name     string
		usage    x509.KeyUsage
		empty    bool
		accepted bool
	}{
		{"absent", 0, false, true},
		{"digital-signature", x509.KeyUsageDigitalSignature, false, true},
		{"digital-plus-encipherment", x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, false, true},
		{"present-empty", 0, true, false},
		{"encipherment-only", x509.KeyUsageKeyEncipherment, false, false},
		{"certificate-signing", x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, false, false},
		{"crl-signing", x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, leaf := pinTestCertificate(t, nil, func(c *x509.Certificate) {
				c.KeyUsage = test.usage
				if test.empty {
					value, _ := asn1.Marshal(asn1.BitString{})
					c.ExtraExtensions = []pkix.Extension{{Id: keyUsageOID, Critical: true, Value: value}}
				}
			})
			present := false
			for _, extension := range leaf.Extensions {
				present = present || extension.Id.Equal(keyUsageOID)
			}
			if present != (test.usage != 0 || test.empty) {
				t.Fatal("fixture KU presence mismatch")
			}
			err := verifyPinnedLeaf(pinTestState(leaf), sha256.Sum256(leaf.Raw), "127.0.0.1", time.Now())
			if (err == nil) != test.accepted {
				t.Fatal("KU absent/present semantics changed")
			}
		})
	}
}

func TestPinStateRequiresExactDERAndFreshFullProtocol(t *testing.T) {
	_, leaf := pinTestCertificate(t, nil, nil)
	pin := sha256.Sum256(leaf.Raw)
	state := pinTestState(leaf)
	if state.HandshakeComplete || len(state.VerifiedChains) != 0 {
		t.Fatal("fixture fakes completed CA handshake")
	}
	if verifyPinnedLeaf(state, pin, "127.0.0.1", time.Now()) != nil {
		t.Fatal("callback incorrectly requires completed handshake or fabricated CA chain")
	}
	for _, test := range []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"tls12", func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 }},
		{"wrong-alpn", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "h2" }},
		{"resumption", func(s *tls.ConnectionState) { s.DidResume = true }},
		{"empty-certificates", func(s *tls.ConnectionState) { s.PeerCertificates = nil }},
		{"nil-leaf", func(s *tls.ConnectionState) { s.PeerCertificates = []*x509.Certificate{nil} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := state
			test.mutate(&s)
			if verifyPinnedLeaf(s, pin, "127.0.0.1", time.Now()) == nil {
				t.Fatal("invalid connection state accepted")
			}
		})
	}
	pin[0] ^= 1
	if verifyPinnedLeaf(state, pin, "127.0.0.1", time.Now()) == nil {
		t.Fatal("wrong exact DER pin accepted")
	}
}

func TestPinStrongKeyAllowlist(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !strongLeafKey(&key.PublicKey) {
			t.Fatal("modern EC key rejected")
		}
	}
	weakEC, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strongLeafKey(edKey.Public()) {
		t.Fatal("Ed25519 rejected")
	}
	validRSA := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}
	if !strongLeafKey(validRSA) {
		t.Fatal("RSA2048 size rejected")
	}
	for _, key := range []any{nil, (*rsa.PublicKey)(nil), (*ecdsa.PublicKey)(nil), &weakEC.PublicKey, ed25519.PublicKey{1},
		&rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}, &rsa.PublicKey{N: validRSA.N, E: 1}} {
		if strongLeafKey(key) {
			t.Fatal("unsupported or weak key accepted")
		}
	}
}

func TestPinHTTP3AcceptsExactLeafWithAbsentKU(t *testing.T) {
	cert, leaf := pinTestCertificate(t, nil, func(c *x509.Certificate) { c.KeyUsage = 0 })
	var calls atomic.Int32
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.TLS == nil || r.TLS.DidResume {
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		_, _ = w.Write([]byte("pinned"))
	}))
	p := loopbackRequest(remote, nil)
	pin := sha256.Sum256(leaf.Raw)
	p.leafPin = &pin
	p.request.Schema = 2
	p.request.TrustMode = "leaf_sha256"
	p.request.LeafSHA256 = hex.EncodeToString(pin[:])
	response := perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 200 || calls.Load() != 1 {
		t.Fatalf("authenticated exact leaf failed: %s", response.ErrorCode)
	}
	if response.Schema != 1 || response.UDPSentDatagrams != 0 {
		t.Fatal("legacy schema2 leaf-pin request did not retain response schema1")
	}
	p.request.Schema = 3
	p.diagnostics = true
	response = perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 200 || response.Schema != 2 ||
		response.UDPWriteAttempts < response.UDPSentDatagrams || response.UDPWriteErrors > response.UDPWriteAttempts {
		t.Fatal("schema3 leaf-pin diagnostics response changed")
	}
}

func TestPinHTTP3AcceptsExactLeafRelayNames(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"different-IP-SAN", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 2)} }},
		{"CN-only", func(c *x509.Certificate) { c.IPAddresses = nil; c.Subject.CommonName = "127.0.0.1" }},
		{"DNS-not-IP-SAN", func(c *x509.Certificate) { c.IPAddresses = nil; c.DNSNames = []string{"127.0.0.1"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cert, leaf := pinTestCertificate(t, nil, test.mutate)
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = w.Write([]byte("relayed"))
			}))
			p := loopbackRequest(remote, nil)
			pin := sha256.Sum256(leaf.Raw)
			p.leafPin = &pin
			response := perform(context.Background(), p)
			if response.ErrorCode != "none" || response.Status != 200 || calls.Load() != 1 {
				t.Fatalf("exact pinned relay leaf was rejected: status=%d code=%s", response.Status, response.ErrorCode)
			}
		})
	}
}

func TestPinHTTP3RejectsInvalidLeafBeforeHTTP(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"expired", func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }},
		{"future", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
		{"CA", func(c *x509.Certificate) { c.IsCA = true }},
		{"absent-basicConstraints", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		{"absent-EKU", func(c *x509.Certificate) { c.ExtKeyUsage = nil }},
		{"client-only-EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }},
		{"any-without-server-EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }},
		{"bad-KU", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{"signing-CA-KU", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign }},
		{"signing-CRL-KU", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign }},
		{"critical-extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cert, leaf := pinTestCertificate(t, nil, test.mutate)
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			p := loopbackRequest(remote, nil)
			pin := sha256.Sum256(leaf.Raw)
			p.leafPin = &pin
			requireFailure(t, perform(context.Background(), p), "tls_verification")
			if calls.Load() != 0 {
				t.Fatal("HTTP data sent before strict pin authentication")
			}
		})
	}
}

func TestPinHTTP3WrongPinRenewalAndWrongPrivateKey(t *testing.T) {
	for _, test := range []string{"wrong-pin", "same-key-new-DER", "wrong-private-key", "weak-RSA-key"} {
		t.Run(test, func(t *testing.T) {
			cert, leaf := pinTestCertificate(t, nil, nil)
			pin := sha256.Sum256(leaf.Raw)
			switch test {
			case "wrong-pin":
				pin[0] ^= 1
			case "same-key-new-DER":
				cert, _ = pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), func(c *x509.Certificate) { c.SerialNumber = big.NewInt(3) })
			case "wrong-private-key":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				cert.PrivateKey = key
			case "weak-RSA-key":
				key, err := rsa.GenerateKey(rand.Reader, 1024)
				if err != nil {
					t.Fatal(err)
				}
				cert, leaf = pinTestCertificate(t, key, nil)
				pin = sha256.Sum256(leaf.Raw)
			}
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			p := loopbackRequest(remote, nil)
			p.leafPin = &pin
			requireFailure(t, perform(context.Background(), p), "tls_verification")
			if calls.Load() != 0 {
				t.Fatal("certificate bytes alone authorized HTTP without exact certificate/private-key proof")
			}
		})
	}
}

func TestPinCannotRelaxLegacyCATrust(t *testing.T) {
	cert, _ := pinTestCertificate(t, nil, func(c *x509.Certificate) { c.KeyUsage = 0 })
	_, unrelatedRoots := testTLS(t, "127.0.0.1")
	var calls atomic.Int32
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	requireFailure(t, perform(context.Background(), loopbackRequest(remote, unrelatedRoots)), "tls_verification")
	if calls.Load() != 0 {
		t.Fatal("CA failure fell back to direct-leaf trust")
	}
}

func spkiTestPin(leaf *x509.Certificate) string {
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(pin[:])
}

func TestSPKISchema3ExactFieldsWithoutLegacyChange(t *testing.T) {
	_, leaf := pinTestCertificate(t, nil, nil)
	r := contractTestRequest(t)
	r.Schema, r.TrustMode, r.CAPEM, r.SPKISHA256 = 3, "spki_sha256", "", spkiTestPin(leaf)
	fields := contractTestFields(t, r)
	if len(fields) != 12 || fields["leaf_sha256"] != nil || fields["spki_sha256"] == nil {
		t.Fatal("SPKI acquired ambiguous legacy pin fields")
	}
	decoded, ok := decodeRequest(contractTestJSON(t, fields))
	if !ok {
		t.Fatal("exact schema3 SPKI request rejected")
	}
	p, code := prepare(decoded)
	expected := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if code != "none" || !p.diagnostics || p.spkiPin == nil || *p.spkiPin != expected || p.leafPin != nil || p.roots != nil {
		t.Fatal("SPKI mode did not select only the authenticated public-key pin")
	}
	for _, mutation := range []string{"missing", "null", "case", "duplicate", "leaf-extra", "leaf-instead", "schema2", "schema1"} {
		t.Run(mutation, func(t *testing.T) {
			bad := contractTestFields(t, r)
			switch mutation {
			case "missing":
				delete(bad, "spki_sha256")
			case "null":
				bad["spki_sha256"] = json.RawMessage("null")
			case "case":
				bad["SPKI_SHA256"] = bad["spki_sha256"]
				delete(bad, "spki_sha256")
			case "leaf-extra":
				bad["leaf_sha256"] = json.RawMessage(`""`)
			case "leaf-instead":
				bad["leaf_sha256"] = bad["spki_sha256"]
				delete(bad, "spki_sha256")
			case "schema2":
				bad["schema"] = json.RawMessage("2")
			case "schema1":
				bad["schema"] = json.RawMessage("1")
			}
			raw := contractTestJSON(t, bad)
			if mutation == "duplicate" {
				raw = append(append([]byte{}, raw[:len(raw)-1]...), []byte(",\"spki_sha256\":"+string(bad["spki_sha256"])+"}")...)
			}
			if _, ok := decodeRequest(raw); ok {
				t.Fatal("ambiguous or unsupported SPKI schema accepted")
			}
		})
	}
	for _, schema := range []int{1, 2, 3} {
		legacy := contractTestRequest(t)
		legacy.Schema = schema
		if schema != 1 {
			legacy.TrustMode = "ca"
		}
		legacyFields := contractTestFields(t, legacy)
		if schema != 1 {
			legacyFields["leaf_sha256"] = json.RawMessage(`""`)
		}
		legacyFields["spki_sha256"] = json.RawMessage(`""`)
		if _, ok := decodeRequest(contractTestJSON(t, legacyFields)); ok {
			t.Fatal("legacy CA schema admitted the new SPKI field")
		}
	}
}

func TestSPKIRefusesNoncanonicalAndMixedTrustBeforeTransport(t *testing.T) {
	r := contractTestRequest(t)
	r.Schema, r.TrustMode, r.CAPEM = 3, "spki_sha256", ""
	canonical := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	r.SPKISHA256 = canonical
	for _, test := range []struct {
		name   string
		mutate func(*Request)
	}{
		{"empty", func(r *Request) { r.SPKISHA256 = "" }},
		{"wrong-prefix", func(r *Request) { r.SPKISHA256 = "SHA256/" + canonical[7:] }},
		{"missing-padding", func(r *Request) { r.SPKISHA256 = strings.TrimSuffix(canonical, "=") }},
		{"newline", func(r *Request) { r.SPKISHA256 = canonical[:8] + "\n" + canonical[8:] }},
		{"unused-bits", func(r *Request) { r.SPKISHA256 = canonical[:49] + "B=" }},
		{"bad-alphabet", func(r *Request) { r.SPKISHA256 = canonical[:7] + "_" + canonical[8:] }},
		{"hex-leaf", func(r *Request) { r.SPKISHA256 = strings.Repeat("a", 64) }},
		{"short-digest", func(r *Request) { r.SPKISHA256 = "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 31)) }},
		{"long-digest", func(r *Request) { r.SPKISHA256 = "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 33)) }},
		{"mixed-CA", func(r *Request) { r.CAPEM = contractTestCA(t) }},
		{"mixed-leaf", func(r *Request) { r.LeafSHA256 = strings.Repeat("a", 64) }},
		{"legacy-schema1", func(r *Request) { r.Schema = 1 }},
		{"legacy-schema2", func(r *Request) { r.Schema = 2 }},
		{"CA-mode", func(r *Request) { r.TrustMode = "ca"; r.CAPEM = contractTestCA(t) }},
		{"leaf-mode", func(r *Request) { r.TrustMode = "leaf_sha256"; r.LeafSHA256 = strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := r
			test.mutate(&bad)
			if _, code := prepare(bad); code != "invalid_request" {
				t.Fatal("SPKI ambiguity reached transport preparation")
			}
		})
	}
}

func TestSPKIVerifierAcceptsRenewalButChecksCurrentLeaf(t *testing.T) {
	cert, leaf := pinTestCertificate(t, nil, nil)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	_, renewed := pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), func(c *x509.Certificate) {
		c.SerialNumber = big.NewInt(3)
		c.IPAddresses = nil
		c.DNSNames = []string{"relayed.synthetic.example"}
	})
	if sha256.Sum256(leaf.Raw) == sha256.Sum256(renewed.Raw) || verifyPinnedSPKI(pinTestState(renewed), pin, time.Now()) != nil {
		t.Fatal("same-key renewed certificate or relay hostname rejected")
	}
	for _, test := range []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"expired", func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }},
		{"future", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
		{"CA", func(c *x509.Certificate) { c.IsCA = true }},
		{"no-basicConstraints", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		{"no-serverAuth", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }},
		{"no-digitalSignature", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{"critical-extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, invalid := pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), test.mutate)
			if verifyPinnedSPKI(pinTestState(invalid), pin, time.Now()) == nil {
				t.Fatal("same-key pin bypassed current certificate constraints")
			}
		})
	}
	for _, test := range []struct {
		name   string
		mutate func(*tls.ConnectionState)
	}{
		{"tls12", func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 }},
		{"wrong-ALPN", func(s *tls.ConnectionState) { s.NegotiatedProtocol = "h2" }},
		{"resumed", func(s *tls.ConnectionState) { s.DidResume = true }},
		{"no-leaf", func(s *tls.ConnectionState) { s.PeerCertificates = nil }},
		{"nil-leaf", func(s *tls.ConnectionState) { s.PeerCertificates = []*x509.Certificate{nil} }},
		{"no-SPKI", func(s *tls.ConnectionState) {
			copy := *renewed
			copy.RawSubjectPublicKeyInfo = nil
			s.PeerCertificates = []*x509.Certificate{&copy}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := pinTestState(renewed)
			test.mutate(&state)
			if verifyPinnedSPKI(state, pin, time.Now()) == nil {
				t.Fatal("invalid pinned TLS state accepted")
			}
		})
	}
	pin[0] ^= 1
	if verifyPinnedSPKI(pinTestState(renewed), pin, time.Now()) == nil {
		t.Fatal("wrong SPKI pin accepted")
	}
}

func TestSPKIHTTP3AuthenticatesRenewedKeyBeforeCredentials(t *testing.T) {
	cert, leaf := pinTestCertificate(t, nil, nil)
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	cert, _ = pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), func(c *x509.Certificate) {
		c.SerialNumber = big.NewInt(3)
		c.IPAddresses = nil
		c.DNSNames = []string{"relayed.synthetic.example"}
	})
	var calls atomic.Int32
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.DidResume || r.ProtoMajor != 3 ||
			r.Header.Get("Authorization") != "DPoP synthetic-SPKI-token" {
			w.WriteHeader(400)
			return
		}
		calls.Add(1)
		_, _ = w.Write([]byte("pinned-SPKI"))
	}))
	p := loopbackRequest(remote, nil)
	p.spkiPin, p.diagnostics = &pin, true
	p.request.Schema, p.request.TrustMode, p.request.SPKISHA256 = 3, "spki_sha256", spkiTestPin(leaf)
	p.request.Headers = []Header{{"Authorization", "DPoP synthetic-SPKI-token"}}
	response := perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 200 || response.Schema != 2 || calls.Load() != 1 {
		t.Fatalf("authenticated renewed SPKI failed: %s", response.ErrorCode)
	}
}

func TestSPKIHTTP3RejectsInvalidAuthenticationBeforeHTTP(t *testing.T) {
	for _, test := range []string{"wrong-pin", "different-key", "expired", "future", "wrong-private-key", "weak-RSA-key"} {
		t.Run(test, func(t *testing.T) {
			cert, leaf := pinTestCertificate(t, nil, nil)
			pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			switch test {
			case "wrong-pin":
				pin[0] ^= 1
			case "different-key":
				cert, _ = pinTestCertificate(t, nil, nil)
			case "expired":
				cert, _ = pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
			case "future":
				cert, _ = pinTestCertificate(t, cert.PrivateKey.(crypto.Signer), func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) })
			case "wrong-private-key":
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				cert.PrivateKey = key
			case "weak-RSA-key":
				key, err := rsa.GenerateKey(rand.Reader, 1024)
				if err != nil {
					t.Fatal(err)
				}
				cert, leaf = pinTestCertificate(t, key, nil)
				pin = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			}
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			p := loopbackRequest(remote, nil)
			p.spkiPin = &pin
			p.request.Headers = []Header{{"Authorization", "DPoP must-not-reach-handler"}}
			requireFailure(t, perform(context.Background(), p), "tls_verification")
			if calls.Load() != 0 {
				t.Fatal("HTTP credentials sent before SPKI authentication")
			}
		})
	}
}
