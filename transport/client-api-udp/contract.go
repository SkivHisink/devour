package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	maxInput           = 1 << 20
	maxRequestBody     = 512 << 10
	maxCA              = 256 << 10
	maxRequestHeaders  = 32 << 10
	maxResponseBody    = 8 << 20
	maxResponseHeaders = 64 << 10
	maxOutput          = 12 << 20
)

var ErrRouteUnavailable = errors.New("route_unavailable")
var errUnsupportedRoute = errors.New("unsupported_route")

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Route struct {
	InterfaceID     uint64   `json:"interface_id"`
	SourceAddresses []string `json:"source_addresses"`
}
type Request struct {
	Schema                 int      `json:"schema"`
	Method                 string   `json:"method"`
	URL                    string   `json:"url"`
	Headers                []Header `json:"headers"`
	BodyBase64             string   `json:"body_base64"`
	CAPEM                  string   `json:"ca_pem"`
	TimeoutMS              uint32   `json:"timeout_ms"`
	MaxResponseBodyBytes   uint32   `json:"max_response_body_bytes"`
	MaxResponseHeaderBytes uint32   `json:"max_response_header_bytes"`
	Route                  *Route   `json:"route"`
	TrustMode              string   `json:"trust_mode,omitempty"`
	LeafSHA256             string   `json:"leaf_sha256,omitempty"`
	SPKISHA256             string   `json:"spki_sha256,omitempty"`
}
type Response struct {
	Schema                  int      `json:"schema"`
	Status                  int      `json:"status"`
	Headers                 []Header `json:"headers"`
	BodyBase64              string   `json:"body_base64"`
	ErrorCode               string   `json:"error_code"`
	UDPSentDatagrams        uint64   `json:"udp_sent_datagrams,omitempty"`
	UDPWriteAttempts        uint64   `json:"udp_write_attempts,omitempty"`
	UDPWriteErrors          uint64   `json:"udp_write_errors,omitempty"`
	UDPRawReceivedDatagrams uint64   `json:"udp_raw_received_datagrams,omitempty"`
	UDPAcceptedDatagrams    uint64   `json:"udp_accepted_datagrams,omitempty"`
	UDPRejectedDatagrams    uint64   `json:"udp_rejected_peer_datagrams,omitempty"`
	UDPFirstSentMS          uint32   `json:"udp_first_sent_ms,omitempty"`
	UDPFirstRawReceivedMS   uint32   `json:"udp_first_raw_received_ms,omitempty"`
	UDPFirstAcceptedMS      uint32   `json:"udp_first_accepted_ms,omitempty"`
	UDPSocketMode           uint32   `json:"udp_socket_mode,omitempty"`
	UDPFailureStage         uint32   `json:"udp_failure_stage,omitempty"`
}

func (r Response) MarshalJSON() ([]byte, error) {
	if r.Schema == 2 {
		type schema2 struct {
			Schema                  int      `json:"schema"`
			Status                  int      `json:"status"`
			Headers                 []Header `json:"headers"`
			BodyBase64              string   `json:"body_base64"`
			ErrorCode               string   `json:"error_code"`
			UDPSentDatagrams        uint64   `json:"udp_sent_datagrams"`
			UDPWriteAttempts        uint64   `json:"udp_write_attempts"`
			UDPWriteErrors          uint64   `json:"udp_write_errors"`
			UDPRawReceivedDatagrams uint64   `json:"udp_raw_received_datagrams"`
			UDPAcceptedDatagrams    uint64   `json:"udp_accepted_datagrams"`
			UDPRejectedDatagrams    uint64   `json:"udp_rejected_peer_datagrams"`
			UDPFirstSentMS          uint32   `json:"udp_first_sent_ms"`
			UDPFirstRawReceivedMS   uint32   `json:"udp_first_raw_received_ms"`
			UDPFirstAcceptedMS      uint32   `json:"udp_first_accepted_ms"`
			UDPSocketMode           uint32   `json:"udp_socket_mode"`
			UDPFailureStage         uint32   `json:"udp_failure_stage"`
		}
		return json.Marshal(schema2{
			Schema:                  r.Schema,
			Status:                  r.Status,
			Headers:                 r.Headers,
			BodyBase64:              r.BodyBase64,
			ErrorCode:               r.ErrorCode,
			UDPSentDatagrams:        r.UDPSentDatagrams,
			UDPWriteAttempts:        r.UDPWriteAttempts,
			UDPWriteErrors:          r.UDPWriteErrors,
			UDPRawReceivedDatagrams: r.UDPRawReceivedDatagrams,
			UDPAcceptedDatagrams:    r.UDPAcceptedDatagrams,
			UDPRejectedDatagrams:    r.UDPRejectedDatagrams,
			UDPFirstSentMS:          r.UDPFirstSentMS,
			UDPFirstRawReceivedMS:   r.UDPFirstRawReceivedMS,
			UDPFirstAcceptedMS:      r.UDPFirstAcceptedMS,
			UDPSocketMode:           r.UDPSocketMode,
			UDPFailureStage:         r.UDPFailureStage,
		})
	}
	type schema1 struct {
		Schema     int      `json:"schema"`
		Status     int      `json:"status"`
		Headers    []Header `json:"headers"`
		BodyBase64 string   `json:"body_base64"`
		ErrorCode  string   `json:"error_code"`
	}
	return json.Marshal(schema1{Schema: 1, Status: r.Status, Headers: r.Headers, BodyBase64: r.BodyBase64, ErrorCode: r.ErrorCode})
}

type preparedRequest struct {
	request     Request
	url         *url.URL
	remote      netip.AddrPort
	body        []byte
	roots       *x509.CertPool
	leafPin     *[sha256.Size]byte
	spkiPin     *[sha256.Size]byte
	diagnostics bool
}

func failure(code string) Response { return Response{Schema: 1, Headers: []Header{}, ErrorCode: code} }

// JSON decoding rejects duplicate keys at every nesting level before the
// concrete decoder can fold differently cased field names or lose duplicates.
func uniqueJSON(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("shape")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return e
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errors.New("duplicate")
			}
			seen[name] = true
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := uniqueJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("shape")
	}
	_, err = d.Token()
	return err
}

func exactFields(raw []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, name := range names {
		value, ok := fields[name]
		if !ok || (name != "route" && bytes.Equal(bytes.TrimSpace(value), []byte("null"))) {
			return false
		}
	}
	return true
}

func decodeRequest(raw []byte) (Request, bool) {
	var r Request
	if len(raw) == 0 || len(raw) > maxInput {
		return r, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if uniqueJSON(d, 0) != nil {
		return r, false
	}
	if _, err := d.Token(); err != io.EOF {
		return r, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["schema"], &r.Schema) != nil {
		return r, false
	}
	names := []string{"schema", "method", "url", "headers", "body_base64", "ca_pem", "timeout_ms",
		"max_response_body_bytes", "max_response_header_bytes", "route"}
	if r.Schema == 3 {
		var mode string
		if json.Unmarshal(fields["trust_mode"], &mode) != nil {
			return r, false
		}
		if mode == "spki_sha256" {
			names = append(names, "trust_mode", "spki_sha256")
		} else {
			names = append(names, "trust_mode", "leaf_sha256")
		}
	} else if r.Schema == 2 {
		names = append(names, "trust_mode", "leaf_sha256")
	} else if r.Schema != 1 {
		return r, false
	}
	if !exactFields(raw, names...) {
		return r, false
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Headers == nil {
		return r, false
	}
	var headers []json.RawMessage
	if json.Unmarshal(fields["headers"], &headers) != nil {
		return r, false
	}
	for _, header := range headers {
		if !exactFields(header, "name", "value") {
			return r, false
		}
	}
	if r.Route != nil && !exactFields(fields["route"], "interface_id", "source_addresses") {
		return r, false
	}
	return r, true
}

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, text := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"} {
		if netip.MustParsePrefix(text).Contains(ip) {
			return false
		}
	}
	return true
}

func canonicalUUID(text string) bool {
	if len(text) != 36 {
		return false
	}
	for i, c := range text {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func allowedTarget(method, path string) bool {
	switch method {
	case "GET":
		return path == "/v1/catalog" || path == "/v1/profile" || path == "/healthz" || path == "/readyz" ||
			path == "/v1/subscription" || path == "/v1/exits" || path == "/v1/client-config" ||
			path == "/v1/notices" || path == "/v1/status" || path == "/v1/devices"
	case "POST":
		return path == "/v1/enrollment/challenge" || path == "/v1/enrollment/complete" ||
			path == "/v1/session/refresh" || path == "/v1/profile/reconcile" || path == "/v1/exits" ||
			path == "/v1/diagnostics" || (strings.HasPrefix(path, "/v1/devices/") && strings.HasSuffix(path, "/revoke") &&
			canonicalUUID(strings.TrimSuffix(strings.TrimPrefix(path, "/v1/devices/"), "/revoke")))
	case "PATCH":
		return strings.HasPrefix(path, "/v1/devices/") && canonicalUUID(strings.TrimPrefix(path, "/v1/devices/"))
	case "DELETE":
		return strings.HasPrefix(path, "/v1/devices/") && canonicalUUID(strings.TrimPrefix(path, "/v1/devices/"))
	default:
		return false
	}
}

func allowedQuery(method, path, query string) bool {
	if query == "" {
		return true
	}
	if method != "GET" || path != "/v1/notices" {
		return false
	}
	switch query {
	case "locale=ru", "locale=en", "locale=zh", "locale=fr", "locale=de":
		return true
	default:
		return false
	}
}

func canonicalURL(text, method string) (*url.URL, netip.AddrPort, bool) {
	u, err := url.Parse(text)
	if err != nil || len(text) > 512 || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" ||
		u.RawFragment != "" || !allowedQuery(method, u.Path, u.RawQuery) || u.ForceQuery || u.RawPath != "" || !allowedTarget(method, u.Path) ||
		u.String() != text {
		return nil, netip.AddrPort{}, false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !publicIPv4(ip) || ip.String() != u.Hostname() {
		return nil, netip.AddrPort{}, false
	}
	port := uint64(443)
	if value := u.Port(); value != "" {
		port, err = strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != value || u.Host != ip.String()+":"+value {
			return nil, netip.AddrPort{}, false
		}
	} else if u.Host != ip.String() {
		return nil, netip.AddrPort{}, false
	}
	return u, netip.AddrPortFrom(ip, uint16(port)), true
}

func visibleASCII(value string) bool {
	for _, b := range []byte(value) {
		if b < 32 || b > 126 {
			return false
		}
	}
	return true
}

func validHeaders(headers []Header) bool {
	allowed := map[string]bool{"accept": true, "accept-encoding": true, "user-agent": true, "content-type": true,
		"x-request-id": true, "idempotency-key": true, "dpop": true, "authorization": true, "if-none-match": true,
		"x-devour-profile-boot-id": true, "x-devour-profile-boot-elapsed-ms": true, "x-devour-client-version": true,
		"x-devour-profile-refresh": true, "x-devour-profile-min-version": true, "x-rb-subscription-schema": true,
		"x-rb-lan-capabilities": true}
	seen := map[string]bool{}
	size := 0
	if len(headers) > 64 {
		return false
	}
	for _, h := range headers {
		name := strings.ToLower(h.Name)
		if !allowed[name] || seen[name] || len(h.Value) > 16<<10 || !visibleASCII(h.Value) {
			return false
		}
		if name == "accept-encoding" && h.Value != "identity" {
			return false
		}
		if name == "content-type" && h.Value != "application/json" {
			return false
		}
		if name == "x-rb-subscription-schema" && h.Value != "2" {
			return false
		}
		if name == "x-rb-lan-capabilities" && h.Value != "lan-profile-v1" {
			return false
		}
		seen[name] = true
		size += len(h.Name) + len(h.Value) + 4
		if size > maxRequestHeaders {
			return false
		}
	}
	return true
}

func caPool(text string) (*x509.CertPool, bool) {
	if len(text) == 0 || len(text) > maxCA {
		return nil, false
	}
	pool := x509.NewCertPool()
	rest := []byte(text)
	count := 0
	for len(bytes.TrimSpace(rest)) > 0 {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, false
		}
		// Decode exactly the first block. pem.Decode otherwise skips a malformed
		// first block and could silently accept a later certificate.
		endMarker := []byte("-----END CERTIFICATE-----")
		end := bytes.Index(rest, endMarker)
		if end < 0 || bytes.Contains(rest[len("-----BEGIN CERTIFICATE-----"):end], []byte("-----BEGIN")) {
			return nil, false
		}
		end += len(endMarker)
		block, suffix := pem.Decode(rest[:end])
		next := rest[end:]
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(suffix)) != 0 {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, false
		}
		pool.AddCert(cert)
		rest = next
		count++
		if count > 32 {
			return nil, false
		}
	}
	if count == 0 {
		return nil, false
	}
	return pool, true
}

func prepare(r Request) (preparedRequest, string) {
	p := preparedRequest{request: r}
	if (r.Schema != 1 && r.Schema != 2 && r.Schema != 3) || r.TimeoutMS < 1 || r.TimeoutMS > 30000 || r.MaxResponseBodyBytes < 1 ||
		r.MaxResponseBodyBytes > maxResponseBody || r.MaxResponseHeaderBytes < 1 || r.MaxResponseHeaderBytes > maxResponseHeaders {
		return p, "invalid_request"
	}
	p.diagnostics = r.Schema == 3
	var ok bool
	p.url, p.remote, ok = canonicalURL(r.URL, r.Method)
	if !ok {
		return p, "invalid_url"
	}
	if !validHeaders(r.Headers) {
		return p, "invalid_headers"
	}
	body, err := base64.StdEncoding.Strict().DecodeString(r.BodyBase64)
	if err != nil || base64.StdEncoding.EncodeToString(body) != r.BodyBase64 || len(body) > maxRequestBody ||
		(r.Method != "POST" && r.Method != "PATCH" && len(body) != 0) {
		return p, "invalid_request"
	}
	p.body = body
	// Schema 1 remains CA-only with its original exact field set. Trust is
	// selected before any socket exists; a failed mode never tries another.
	if r.Schema == 1 {
		if r.TrustMode != "" || r.LeafSHA256 != "" || r.SPKISHA256 != "" {
			return p, "invalid_request"
		}
	} else if r.TrustMode != "ca" && r.TrustMode != "leaf_sha256" && !(r.Schema == 3 && r.TrustMode == "spki_sha256") {
		return p, "invalid_request"
	}
	if r.TrustMode == "leaf_sha256" {
		if r.CAPEM != "" || r.SPKISHA256 != "" || len(r.LeafSHA256) != sha256.Size*2 || strings.ToLower(r.LeafSHA256) != r.LeafSHA256 {
			return p, "invalid_request"
		}
		pin, err := hex.DecodeString(r.LeafSHA256)
		if err != nil || len(pin) != sha256.Size {
			return p, "invalid_request"
		}
		p.leafPin = new([sha256.Size]byte)
		copy(p.leafPin[:], pin)
	} else if r.TrustMode == "spki_sha256" {
		if r.CAPEM != "" || r.LeafSHA256 != "" || len(r.SPKISHA256) != 51 || !strings.HasPrefix(r.SPKISHA256, "sha256/") {
			return p, "invalid_request"
		}
		encoded := strings.TrimPrefix(r.SPKISHA256, "sha256/")
		pin, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(pin) != sha256.Size || base64.StdEncoding.EncodeToString(pin) != encoded {
			return p, "invalid_request"
		}
		p.spkiPin = new([sha256.Size]byte)
		copy(p.spkiPin[:], pin)
	} else {
		if r.LeafSHA256 != "" || r.SPKISHA256 != "" {
			return p, "invalid_request"
		}
		p.roots, ok = caPool(r.CAPEM)
		if !ok {
			return p, "invalid_ca"
		}
	}
	if r.Route != nil {
		if r.Route.InterfaceID == 0 || len(r.Route.SourceAddresses) < 1 || len(r.Route.SourceAddresses) > 8 {
			return p, "invalid_request"
		}
		seen := map[string]bool{}
		hasIPv4 := false
		for _, source := range r.Route.SourceAddresses {
			ip, e := netip.ParseAddr(source)
			if e != nil || ip.Is4In6() || ip.Zone() != "" || ip.String() != source || !ip.IsGlobalUnicast() || ip.IsLoopback() ||
				ip.IsMulticast() || ip.IsLinkLocalUnicast() || seen[source] {
				return p, "invalid_request"
			}
			seen[source] = true
			hasIPv4 = hasIPv4 || ip.Is4()
		}
		if !hasIPv4 {
			return p, "route_unavailable"
		}
	}
	return p, "none"
}
