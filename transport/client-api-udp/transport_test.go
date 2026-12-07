package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
)

// Ephemeral synthetic credentials only: neither tests nor the helper read or
// write a certificate/key file. Loopback bypass is private to this test file.
func TestHTTP3HandshakeBudgetPreservesSlowOperationBudget(t *testing.T) {
	config := clientAPIQUICConfig()
	if config.HandshakeIdleTimeout != 3*time.Second || config.MaxIdleTimeout != 30*time.Second {
		t.Fatal("QUIC authentication budget must be bounded independently from delivered HTTP work")
	}
	if config.Allow0RTT || config.InitialPacketSize != 1200 || !config.DisablePathMTUDiscovery {
		t.Fatal("handshake budget changed HTTP delivery or packet admission policy")
	}
}

func testTLS(t *testing.T, leafIP string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP(leafIP)}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}, roots
}

func testServer(t *testing.T, certificate tls.Certificate, handler http.Handler) netip.AddrPort {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		Handler: handler, Logger: quietLogger, IdleTimeout: time.Second}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(udp) }()
	t.Cleanup(func() { _ = server.Close(); _ = udp.Close(); <-done })
	return udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

func loopbackRequest(remote netip.AddrPort, roots *x509.CertPool) preparedRequest {
	u, _ := url.Parse("https://" + remote.String() + "/v1/catalog")
	return preparedRequest{request: Request{Schema: 1, Method: "GET", URL: u.String(), Headers: []Header{},
		TimeoutMS: 2000, MaxResponseBodyBytes: 8 << 20, MaxResponseHeaderBytes: 64 << 10}, url: u, remote: remote, roots: roots}
}

func requireFailure(t *testing.T, response Response, code string) {
	t.Helper()
	if response.ErrorCode != code || response.Status != 0 || len(response.Headers) != 0 || response.BodyBase64 != "" ||
		(response.Schema != 1 && response.Schema != 2) {
		t.Fatalf("fixed failure mismatch: status=%d code=%s", response.Status, response.ErrorCode)
	}
}

func TestHTTP3VerifiedExactRequest(t *testing.T) {
	cert, roots := testTLS(t, "127.0.0.1")
	type observation struct {
		method, host, path, dpop, authorization, body string
		h3, verified                                  bool
	}
	seen := make(chan observation, 1)
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- observation{r.Method, r.Host, r.URL.RequestURI(), r.Header.Get("DPoP"), r.Header.Get("Authorization"), string(body),
			r.ProtoMajor == 3, r.TLS != nil && !r.TLS.DidResume}
		w.Header().Set("DPoP-Nonce", "synthetic-response-nonce")
		w.Header().Set("ETag", "\"synthetic\"")
		w.WriteHeader(201)
		_, _ = w.Write([]byte("verified"))
	}))
	p := loopbackRequest(remote, roots)
	p.request.Method = "POST"
	p.url.Path = "/v1/profile/reconcile"
	p.body = []byte(`{"field":"synthetic-body"}`)
	p.request.Headers = []Header{{"DPoP", "synthetic.exact.signature"}, {"Authorization", "DPoP synthetic-token"}, {"Content-Type", "application/json"}}
	response := perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 201 || response.BodyBase64 != base64.StdEncoding.EncodeToString([]byte("verified")) {
		t.Fatalf("HTTP3 exchange failed: status=%d code=%s", response.Status, response.ErrorCode)
	}
	if response.Schema != 1 || response.UDPSocketMode != 0 || response.UDPSentDatagrams != 0 ||
		response.UDPRawReceivedDatagrams != 0 || response.UDPAcceptedDatagrams != 0 {
		t.Fatal("legacy schema1 request did not retain exact schema1 response")
	}
	got := <-seen
	if !got.h3 || !got.verified || got.host != remote.String() || got.path != "/v1/profile/reconcile" || got.method != "POST" ||
		got.dpop != p.request.Headers[0].Value || got.authorization != p.request.Headers[1].Value || got.body != string(p.body) {
		t.Fatal("exact authenticated request was altered or sent before full handshake")
	}
	found := false
	for _, h := range response.Headers {
		if strings.EqualFold(h.Name, "DPoP-Nonce") && h.Value == "synthetic-response-nonce" {
			found = true
		}
	}
	if !found {
		t.Fatal("response proof nonce lost")
	}
}

func TestHTTP3Schema3DiagnosticsExactRequest(t *testing.T) {
	cert, roots := testTLS(t, "127.0.0.1")
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	}))
	p := loopbackRequest(remote, roots)
	p.request.Schema = 3
	p.request.TrustMode = "ca"
	p.request.LeafSHA256 = ""
	p.diagnostics = true
	response := perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 204 {
		t.Fatalf("HTTP3 schema3 exchange failed: status=%d code=%s", response.Status, response.ErrorCode)
	}
	if response.Schema != 2 || response.UDPSocketMode != uint32(udpSocketModeDirectConnected) ||
		response.UDPSentDatagrams == 0 || response.UDPWriteAttempts < response.UDPSentDatagrams ||
		response.UDPWriteErrors > response.UDPWriteAttempts || response.UDPRawReceivedDatagrams == 0 ||
		response.UDPAcceptedDatagrams == 0 || response.UDPRejectedDatagrams != 0 ||
		response.UDPFirstSentMS == 0 || response.UDPFirstRawReceivedMS == 0 ||
		response.UDPFirstAcceptedMS == 0 || response.UDPFailureStage != uint32(udpFailureNone) {
		t.Fatalf("schema3 diagnostics were not returned as schema2 numeric counters: %#v", response)
	}
}

func TestHTTP3RejectsUntrustedTLS(t *testing.T) {
	for _, test := range []string{"wrong-ca", "wrong-ip"} {
		t.Run(test, func(t *testing.T) {
			ip := "127.0.0.1"
			if test == "wrong-ip" {
				ip = "127.0.0.2"
			}
			cert, roots := testTLS(t, ip)
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			if test == "wrong-ca" {
				_, roots = testTLS(t, "127.0.0.1")
			}
			p := loopbackRequest(remote, roots)
			p.request.Schema = 3
			p.diagnostics = true
			response := perform(context.Background(), p)
			requireFailure(t, response, "tls_verification")
			if response.UDPFailureStage != uint32(udpFailureDial) || response.UDPAcceptedDatagrams == 0 {
				t.Fatalf("TLS handshake failure lost its Dial stage or accepted datagrams: %#v", response)
			}
			if calls.Load() != 0 {
				t.Fatal("application request reached untrusted peer")
			}
		})
	}
}

func listenLoopbackUDPTCPPair(t *testing.T) (*net.UDPConn, *net.TCPListener) {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 64; attempt++ {
		port := randomLoopbackTestPort(t)
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			lastErr = err
			if retryableLoopbackPortPairError(err) {
				continue
			}
			t.Fatalf("reserve UDP loopback endpoint on candidate port %d: %v", port, err)
		}
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			return udp, tcp
		}
		lastErr = err
		_ = udp.Close()
		if !retryableLoopbackPortPairError(err) {
			t.Fatalf("reserve TCP listener on UDP-reserved loopback port %d: %v", port, err)
		}
	}
	t.Fatalf("could not reserve a random loopback UDP/TCP test port pair after retries: %v", lastErr)
	return nil, nil
}

func randomLoopbackTestPort(t *testing.T) int {
	t.Helper()
	const firstUnprivileged = 1024
	const portCount = 65535 - firstUnprivileged + 1
	n, err := rand.Int(rand.Reader, big.NewInt(portCount))
	if err != nil {
		t.Fatalf("choose random loopback test port: %v", err)
	}
	return firstUnprivileged + int(n.Int64())
}

func retryableLoopbackPortPairError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		if errno == syscall.EADDRINUSE || errno == syscall.EACCES {
			return true
		}
		if runtime.GOOS == "windows" {
			// WSAEACCES and WSAEADDRINUSE. Keep these test-only constants here so the
			// production transport does not learn socket bind retries.
			return errno == syscall.Errno(10013) || errno == syscall.Errno(10048)
		}
	}
	return false
}
func TestHTTP3NoTCPFallbackAndDeadline(t *testing.T) {
	_, roots := testTLS(t, "127.0.0.1")
	udp, tcp := listenLoopbackUDPTCPPair(t)
	defer tcp.Close()
	defer udp.Close()
	p := loopbackRequest(udp.LocalAddr().(*net.UDPAddr).AddrPort(), roots)
	p.request.TimeoutMS = 100
	p.request.Schema = 3
	p.request.TrustMode = "ca"
	p.diagnostics = true
	started := time.Now()
	response := perform(context.Background(), p)
	requireFailure(t, response, "deadline")
	if response.Schema != 2 || response.UDPSocketMode != uint32(udpSocketModeDirectConnected) ||
		response.UDPSentDatagrams == 0 || response.UDPWriteAttempts < response.UDPSentDatagrams ||
		response.UDPWriteErrors > response.UDPWriteAttempts || response.UDPFailureStage != uint32(udpFailureDial) {
		t.Fatalf("unexpected deadline diagnostics: schema=%d mode=%d sent=%d attempts=%d errors=%d stage=%d",
			response.Schema, response.UDPSocketMode, response.UDPSentDatagrams, response.UDPWriteAttempts,
			response.UDPWriteErrors, response.UDPFailureStage)
	}
	if time.Since(started) > time.Second {
		t.Fatal("request deadline not bounded")
	}
	_ = udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	packet := make([]byte, 1500)
	if n, _, err := udp.ReadFromUDP(packet); err != nil || n < 1200 {
		t.Fatal("QUIC UDP handshake was not attempted")
	}
	_ = tcp.SetDeadline(time.Now().Add(20 * time.Millisecond))
	if conn, err := tcp.Accept(); err == nil {
		conn.Close()
		t.Fatal("TCP fallback attempted")
	}
}

func TestHTTP3ResponseCapsRedirectAndStatus(t *testing.T) {
	for _, test := range []string{"body-limit", "chunked-limit", "headers-limit", "redirect", "not-modified", "http-error", "trailer"} {
		t.Run(test, func(t *testing.T) {
			cert, roots := testTLS(t, "127.0.0.1")
			var calls atomic.Int32
			remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch test {
				case "body-limit":
					_, _ = w.Write(bytes.Repeat([]byte("b"), 1025))
				case "chunked-limit":
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					_, _ = w.Write(bytes.Repeat([]byte("b"), 1025))
				case "headers-limit":
					w.Header().Set("X-Synthetic", strings.Repeat("h", 4096))
					w.WriteHeader(200)
				case "redirect":
					w.Header().Set("Location", "https://127.0.0.2/should-never-follow")
					w.WriteHeader(302)
				case "not-modified":
					w.Header().Set("ETag", "\"synthetic\"")
					w.WriteHeader(304)
				case "http-error":
					w.WriteHeader(401)
					_, _ = w.Write([]byte("denied"))
				case "trailer":
					w.Header().Set("Trailer", "X-Synthetic")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					w.Header().Set("X-Synthetic", "late")
				}
			}))
			p := loopbackRequest(remote, roots)
			p.request.MaxResponseBodyBytes = 1024
			p.request.MaxResponseHeaderBytes = 512
			response := perform(context.Background(), p)
			switch test {
			case "body-limit", "chunked-limit":
				requireFailure(t, response, "response_too_large")
			case "headers-limit":
				if response.ErrorCode == "none" {
					t.Fatal("oversized header accepted")
				}
			case "redirect":
				requireFailure(t, response, "redirect_rejected")
			case "not-modified":
				if response.ErrorCode != "none" || response.Status != 304 || response.BodyBase64 != "" {
					t.Fatalf("304 lost: %s", response.ErrorCode)
				}
			case "http-error":
				if response.ErrorCode != "none" || response.Status != 401 {
					t.Fatal("authenticated HTTP error was converted to a network error")
				}
			case "trailer":
				requireFailure(t, response, "http3_unavailable")
			}
			if calls.Load() != 1 {
				t.Fatal("request replayed or redirect followed")
			}
		})
	}
}

func TestHTTP3BodyReadDeadlineAndCancellation(t *testing.T) {
	cert, roots := testTLS(t, "127.0.0.1")
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	p := loopbackRequest(remote, roots)
	p.request.TimeoutMS = 100
	requireFailure(t, perform(context.Background(), p), "deadline")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	requireFailure(t, perform(ctx, p), "cancelled")
}

func TestResponseHeaderBound(t *testing.T) {
	if _, ok := responseHeaders(http.Header{"X-Test": []string{strings.Repeat("x", 20)}}, 10); ok {
		t.Fatal("metadata cap bypass")
	}
	if _, ok := responseHeaders(http.Header{"X-Test": []string{"raw\r\nheader"}}, 1024); ok {
		t.Fatal("control byte accepted")
	}
	values := make([]string, 129)
	if _, ok := responseHeaders(http.Header{"X-Test": values}, 65536); ok {
		t.Fatal("metadata count bypass")
	}
}

func TestHTTP3ProductionSizedManifest(t *testing.T) {
	cert, roots := testTLS(t, "127.0.0.1")
	body := bytes.Repeat([]byte("m"), 6<<20)
	remote := testServer(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
		if err != nil || len(requestBody) != maxRequestBody {
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write(body)
	}))
	p := loopbackRequest(remote, roots)
	p.request.Method = "POST"
	p.request.TimeoutMS = 10000
	p.body = bytes.Repeat([]byte("r"), maxRequestBody)
	response := perform(context.Background(), p)
	if response.ErrorCode != "none" || response.Status != 200 || response.BodyBase64 != base64.StdEncoding.EncodeToString(body) {
		t.Fatalf("production-sized exchange failed: status=%d code=%s", response.Status, response.ErrorCode)
	}
}

func TestBoundRouteFailsClosedOnUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows native binding is covered by the fake-native suite")
	}
	conn, _, mode, err := platformUDP(&Route{InterfaceID: 7, SourceAddresses: []string{"10.0.0.2", "fd00::2"}},
		netip.MustParseAddrPort("8.8.8.8:8443"))
	if conn != nil || mode != udpSocketModeRouteConnected || err != errUnsupportedRoute {
		t.Fatal("bound route fell back to a non-Windows wildcard socket")
	}
}
