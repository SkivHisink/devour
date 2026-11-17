package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

// All keys/certificates are ephemeral test values. These helpers neither
// access certificate files/system roots nor contact any URL used as input.
func contractTestCertificate(t *testing.T, isCA bool) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate in-memory test key:", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "contract-test-only"},
		NotBefore:             time.Unix(1577836800, 0),
		NotAfter:              time.Unix(2208988800, 0),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal("create in-memory certificate:", err)
	}
	return der, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func contractTestCA(t *testing.T) string {
	t.Helper()
	_, text := contractTestCertificate(t, true)
	return text
}

func contractTestRequest(t *testing.T) Request {
	t.Helper()
	return Request{
		Schema:                 1,
		Method:                 "GET",
		URL:                    "https://1.1.1.1/v1/catalog",
		Headers:                []Header{{Name: "Accept", Value: "application/json"}, {Name: "Accept-Encoding", Value: "identity"}},
		BodyBase64:             "",
		CAPEM:                  contractTestCA(t),
		TimeoutMS:              1500,
		MaxResponseBodyBytes:   8192,
		MaxResponseHeaderBytes: 4096,
		Route:                  nil,
	}
}

func contractTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal("marshal fixture:", err)
	}
	return raw
}

func contractTestFields(t *testing.T, request Request) map[string]json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(contractTestJSON(t, request), &fields); err != nil {
		t.Fatal("decode fixture map:", err)
	}
	return fields
}

func TestContractDecodeValidAndBoundedInput(t *testing.T) {
	request := contractTestRequest(t)
	raw := contractTestJSON(t, request)
	decoded, ok := decodeRequest(raw)
	if !ok || decoded.Route != nil || decoded.Method != request.Method || decoded.CAPEM != request.CAPEM {
		t.Fatal("valid explicit-null route contract did not decode")
	}
	prepared, code := prepare(decoded)
	if code != "none" || prepared.remote.String() != "1.1.1.1:443" || len(prepared.body) != 0 || prepared.roots == nil {
		t.Fatal("valid request did not prepare:", code)
	}
	bounded := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), maxInput-len(raw))...)
	if _, ok := decodeRequest(bounded); !ok {
		t.Fatal("exact input bound rejected")
	}
	if _, ok := decodeRequest(append(bounded, ' ')); ok {
		t.Fatal("input above bound accepted")
	}
	for _, invalid := range [][]byte{nil, {}, []byte("null"), []byte("[]"), []byte("{}"), append(append([]byte{}, raw...), []byte(" null")...), append(append([]byte{}, raw...), []byte(" {}")...), append(append([]byte{}, raw...), 'x')} {
		if _, ok := decodeRequest(invalid); ok {
			t.Fatal("empty/wrong-shaped/trailing-token JSON accepted")
		}
	}
}

func TestContractDecodeRejectsDuplicateKeysAtEveryLevel(t *testing.T) {
	base := contractTestJSON(t, contractTestRequest(t))
	cases := map[string][]byte{
		"root":             bytes.Replace(base, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		"escaped root key": bytes.Replace(base, []byte(`"schema":1`), []byte(`"schema":1,"\u0073chema":1`), 1),
		"header":           bytes.Replace(base, []byte(`"name":"Accept"`), []byte(`"name":"Accept","name":"Accept"`), 1),
		"route":            bytes.Replace(base, []byte(`"route":null`), []byte(`"route":{"interface_id":7,"interface_id":8,"source_addresses":["10.0.0.2"]}`), 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := decodeRequest(raw); ok {
				t.Fatal("duplicate JSON key accepted")
			}
		})
	}
	for _, raw := range []string{`{"a":1,"a":2}`, `[{"a":{"b":[{"x":1,"x":2}]}}]`, `{"a":{"b":1,"\u0062":2}}`} {
		decoder := json.NewDecoder(strings.NewReader(raw))
		if err := uniqueJSON(decoder, 0); err == nil {
			t.Fatal("recursive duplicate detector lost a nested key")
		}
	}
	decoder := json.NewDecoder(strings.NewReader(`{"text":"{\"x\":1,\"x\":2}"}`))
	if err := uniqueJSON(decoder, 0); err != nil {
		t.Fatal("JSON-looking text was treated as an object")
	}
}

func TestContractDecodeRejectsUnknownCaseAndMissingFields(t *testing.T) {
	base := contractTestRequest(t)
	for _, field := range []string{"schema", "method", "url", "headers", "body_base64", "ca_pem", "timeout_ms", "max_response_body_bytes", "max_response_header_bytes", "route"} {
		t.Run("missing "+field, func(t *testing.T) {
			fields := contractTestFields(t, base)
			delete(fields, field)
			if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
				t.Fatal("missing required field accepted")
			}
		})
		t.Run("case "+field, func(t *testing.T) {
			fields := contractTestFields(t, base)
			fields[strings.ToUpper(field)] = fields[field]
			delete(fields, field)
			if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
				t.Fatal("case-folded JSON field accepted")
			}
		})
	}
	for _, replacement := range []struct{ field, raw string }{
		{"headers", `[{"name":"Accept","value":"x","extra":1}]`},
		{"headers", `[{"Name":"Accept","value":"x"}]`},
		{"headers", `[{"name":"Accept"}]`},
		{"route", `{"interface_id":7,"source_addresses":["10.0.0.2"],"extra":1}`},
		{"route", `{"Interface_ID":7,"source_addresses":["10.0.0.2"]}`},
		{"route", `{"interface_id":7}`},
		{"route", `[]`},
	} {
		fields := contractTestFields(t, base)
		fields[replacement.field] = json.RawMessage(replacement.raw)
		if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
			t.Fatal("nested unknown/case/missing/wrong-type field accepted")
		}
	}
	fields := contractTestFields(t, base)
	fields["extra"] = json.RawMessage(`true`)
	if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
		t.Fatal("unknown root field accepted")
	}
}

func TestContractDecodeRejectsNullRequiredValues(t *testing.T) {
	base := contractTestRequest(t)
	for _, field := range []string{"schema", "method", "url", "headers", "body_base64", "ca_pem", "timeout_ms", "max_response_body_bytes", "max_response_header_bytes"} {
		t.Run(field, func(t *testing.T) {
			fields := contractTestFields(t, base)
			fields[field] = json.RawMessage(`null`)
			if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
				t.Fatal("required value decoded from JSON null")
			}
		})
	}
	for _, raw := range []string{`[null]`, `[{"name":null,"value":"x"}]`, `[{"name":"Accept","value":null}]`} {
		fields := contractTestFields(t, base)
		fields["headers"] = json.RawMessage(raw)
		if _, ok := decodeRequest(contractTestJSON(t, fields)); ok {
			t.Fatal("null header object/name/value accepted")
		}
	}
}

func TestContractJSONDepthIsBounded(t *testing.T) {
	for _, depth := range []int{8, 9, 32} {
		text := strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth)
		err := uniqueJSON(json.NewDecoder(strings.NewReader(text)), 0)
		if (err == nil) != (depth == 8) {
			t.Fatalf("unexpected depth decision at %d", depth)
		}
	}
}

func TestContractCanonicalTargetsAndMethods(t *testing.T) {
	for method, paths := range map[string][]string{
		"GET":    {"/v1/catalog", "/v1/profile", "/healthz", "/readyz"},
		"POST":   {"/v1/enrollment/challenge", "/v1/enrollment/complete", "/v1/session/refresh", "/v1/profile/reconcile"},
		"DELETE": {"/v1/devices/12345678-9abc-def0-1234-56789abcdef0"},
	} {
		for _, path := range paths {
			for _, suffix := range []string{"", ":443", ":8443", ":1", ":65535"} {
				text := "https://1.1.1.1" + suffix + path
				u, remote, ok := canonicalURL(text, method)
				if !ok || u.String() != text || remote.Addr().String() != "1.1.1.1" || remote.Port() == 0 {
					t.Fatal("canonical allowlisted method/path/port rejected")
				}
			}
		}
	}
	for _, method := range []string{"get", "HEAD", "PUT", "PATCH", "OPTIONS", "CONNECT", "GET\r\nX: y", ""} {
		if _, _, ok := canonicalURL("https://1.1.1.1/v1/catalog", method); ok {
			t.Fatal("unallowlisted method accepted")
		}
	}
	for _, pair := range [][2]string{{"POST", "/v1/catalog"}, {"GET", "/v1/session/refresh"}, {"DELETE", "/v1/profile"}, {"DELETE", "/v1/devices/12345678-9ABC-def0-1234-56789abcdef0"}, {"DELETE", "/v1/devices/12345678-9abc-def0-1234-56789abcdef0/extra"}} {
		if _, _, ok := canonicalURL("https://1.1.1.1"+pair[1], pair[0]); ok {
			t.Fatal("method/path or noncanonical UUID mismatch accepted")
		}
	}
}

func TestWave1CanonicalTargetsAndNoticeQueries(t *testing.T) {
	device := "12345678-9abc-def0-1234-56789abcdef0"
	for method, paths := range map[string][]string{
		"GET":   {"/v1/client-config", "/v1/notices", "/v1/status", "/v1/devices", "/v1/subscription"},
		"POST":  {"/v1/diagnostics", "/v1/devices/" + device + "/revoke"},
		"PATCH": {"/v1/devices/" + device},
	} {
		for _, path := range paths {
			if _, _, ok := canonicalURL("https://1.1.1.1:8443"+path, method); !ok {
				t.Fatal("wave1 allowlisted method/path rejected")
			}
		}
	}
	for _, locale := range []string{"ru", "en", "zh", "fr", "de"} {
		text := "https://1.1.1.1:8443/v1/notices?locale=" + locale
		if u, _, ok := canonicalURL(text, "GET"); !ok || u.RequestURI() != "/v1/notices?locale="+locale {
			t.Fatal("exact notice locale was changed or rejected")
		}
	}
	for _, text := range []string{
		"/v1/notices?", "/v1/notices?locale=", "/v1/notices?locale=es", "/v1/notices?locale=RU",
		"/v1/notices?locale=r%75", "/v1/notices?%6cocale=ru", "/v1/notices?locale=ru&locale=en",
		"/v1/notices?locale=ru&x=1", "/v1/notices?locale=ru;locale=en", "/v1/notices?locale=ru#x",
		"/v1/client-config?locale=ru", "/v1/catalog?locale=ru", "/v1/devices?locale=ru",
		"/v1/notices/extra?locale=ru", "/v1/pairing", "/v1/devices/pairing",
	} {
		if _, _, ok := canonicalURL("https://1.1.1.1"+text, "GET"); ok {
			t.Fatal("unsupported metadata target/query accepted")
		}
	}
	for _, pair := range [][2]string{
		{"POST", "/v1/notices?locale=ru"}, {"PATCH", "/v1/diagnostics"}, {"POST", "/v1/devices/" + device},
		{"PATCH", "/v1/devices/" + device + "/revoke"}, {"POST", "/v1/devices/" + strings.ToUpper(device) + "/revoke"},
		{"POST", "/v1/devices/" + device + "/revoke/extra"}, {"POST", "/v1/pairing"},
	} {
		if _, _, ok := canonicalURL("https://1.1.1.1"+pair[1], pair[0]); ok {
			t.Fatal("metadata mutation method/target weakened")
		}
	}
}

func TestLanCapabilityHeader(t *testing.T) {
	if !validHeaders([]Header{{Name: "X-RB-LAN-Capabilities", Value: "lan-profile-v1"}}) {
		t.Fatal("explicit LAN routing capability rejected")
	}
	for _, value := range []string{"", "LAN-PROFILE-V1", "lan-profile-v2", "lan-profile-v1 ", " lan-profile-v1", "lan-profile-v1,other", "lan-profile-v1\n"} {
		if validHeaders([]Header{{Name: "X-RB-LAN-Capabilities", Value: value}}) {
			t.Fatal("unknown or ambiguous LAN capability accepted")
		}
	}
	if validHeaders([]Header{{Name: "X-RB-LAN-Capabilities", Value: "lan-profile-v1"}, {Name: "x-rb-lan-capabilities", Value: "lan-profile-v1"}}) {
		t.Fatal("duplicate LAN capability accepted")
	}
}

func TestWave1SubscriptionSchemaHeaderAndDevicePatchBody(t *testing.T) {
	if !validHeaders([]Header{{Name: "X-RB-Subscription-Schema", Value: "2"}}) {
		t.Fatal("explicit subscription schema2 negotiation rejected")
	}
	for _, value := range []string{"", "1", "3", "02", "2 ", " 2", "2,1", "2\n"} {
		if validHeaders([]Header{{Name: "X-RB-Subscription-Schema", Value: value}}) {
			t.Fatal("unknown or ambiguous subscription schema accepted")
		}
	}
	if validHeaders([]Header{{Name: "X-RB-Subscription-Schema", Value: "2"}, {Name: "x-rb-subscription-schema", Value: "2"}}) {
		t.Fatal("duplicate subscription schema accepted")
	}
	r := contractTestRequest(t)
	r.Method, r.URL = "PATCH", "https://1.1.1.1/v1/devices/12345678-9abc-def0-1234-56789abcdef0"
	r.BodyBase64 = base64.StdEncoding.EncodeToString([]byte(`{"name":"synthetic-device"}`))
	if p, code := prepare(r); code != "none" || string(p.body) != `{"name":"synthetic-device"}` {
		t.Fatal("canonical device rename body was changed or rejected")
	}
	r.Method = "GET"
	if _, code := prepare(r); code != "invalid_url" {
		t.Fatal("device mutation acquired unsupported GET path")
	}
	r.URL = "https://1.1.1.1/v1/devices"
	if _, code := prepare(r); code != "invalid_request" {
		t.Fatal("GET metadata request accepted body")
	}
}

func TestContractRejectsNoncanonicalAndNonpublicTargets(t *testing.T) {
	for _, host := range []string{"localhost", "example.test", "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "0.1.2.3", "100.64.0.1", "192.0.0.1", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "[::1]", "[2001:4860:4860::8888]", "[::ffff:1.1.1.1]", "01.1.1.1", "1.1.1.1.", "16843009", "0x01010101"} {
		if _, _, ok := canonicalURL("https://"+host+"/v1/catalog", "GET"); ok {
			t.Fatal("nonpublic/nonliteral/noncanonical target accepted:", host)
		}
	}
	for _, text := range []string{
		"http://1.1.1.1/v1/catalog", "HTTPS://1.1.1.1/v1/catalog", "//1.1.1.1/v1/catalog", "https:1.1.1.1/v1/catalog",
		"https://user:pass@1.1.1.1/v1/catalog", "https://1.1.1.1:0/v1/catalog", "https://1.1.1.1:0443/v1/catalog", "https://1.1.1.1:65536/v1/catalog", "https://1.1.1.1:/v1/catalog", "https://1.1.1.1:+443/v1/catalog",
		"https://1.1.1.1/v1/catalog?x=1", "https://1.1.1.1/v1/catalog?", "https://1.1.1.1/v1/catalog#x", "https://1.1.1.1/v1/catalog#",
		"https://1.1.1.1/%76%31/catalog", "https://1.1.1.1/v1%2fcatalog", "https://1.1.1.1/v1/catalog/", "https://1.1.1.1/v1/../v1/catalog", "https://1.1.1.1//v1/catalog", "https://1.1.1.1/V1/catalog", "https://1.1.1.1/v1/catalog\r\nX: y",
		"https://1.1.1.1/" + strings.Repeat("x", 512),
	} {
		if _, _, ok := canonicalURL(text, "GET"); ok {
			t.Fatal("noncanonical URL accepted")
		}
	}
}

func TestContractHeaderAllowlistInjectionAndDuplicates(t *testing.T) {
	var headers []Header
	for _, name := range []string{"accept", "accept-encoding", "user-agent", "content-type", "x-request-id", "idempotency-key", "dpop", "authorization", "if-none-match", "x-devour-profile-boot-id", "x-devour-profile-boot-elapsed-ms", "x-devour-client-version", "x-devour-profile-refresh", "x-devour-profile-min-version"} {
		value := "test-value"
		if name == "accept-encoding" {
			value = "identity"
		}
		if name == "content-type" {
			value = "application/json"
		}
		headers = append(headers, Header{Name: strings.ToUpper(name), Value: value})
	}
	if !validHeaders(headers) || !validHeaders([]Header{}) {
		t.Fatal("allowlisted headers or empty header array rejected")
	}
	for _, name := range []string{"Host", "Content-Length", "Connection", "Transfer-Encoding", "Cookie", "Proxy-Authorization", "Upgrade", "X-Unknown", " Accept", "Accept ", "Accept\r\nX"} {
		if validHeaders([]Header{{Name: name, Value: "test"}}) {
			t.Fatal("unallowlisted/injected header name accepted")
		}
	}
	for _, value := range []string{"x\r\nHost: other", "x\n", "x\r", "x\t", "x\x00", "x\x7f", "caf\u00e9"} {
		if validHeaders([]Header{{Name: "Accept", Value: value}}) {
			t.Fatal("nonvisible or injected header value accepted")
		}
	}
	for _, bad := range [][]Header{{{Name: "Accept", Value: "a"}, {Name: "accept", Value: "b"}}, {{Name: "Accept-Encoding", Value: "gzip"}}, {{Name: "Accept-Encoding", Value: "Identity"}}, {{Name: "Content-Type", Value: "application/json; charset=utf-8"}}} {
		if validHeaders(bad) {
			t.Fatal("duplicate or unsupported negotiated header accepted")
		}
	}
}

func TestContractHeaderCaps(t *testing.T) {
	if !validHeaders([]Header{{Name: "Accept", Value: strings.Repeat("x", 16<<10)}}) || validHeaders([]Header{{Name: "Accept", Value: strings.Repeat("x", (16<<10)+1)}}) {
		t.Fatal("per-header value bound changed")
	}
	first := Header{Name: "authorization", Value: strings.Repeat("x", 16<<10)}
	second := Header{Name: "user-agent", Value: strings.Repeat("x", maxRequestHeaders-len(first.Name)-len(first.Value)-len("user-agent")-8)}
	if !validHeaders([]Header{first, second}) {
		t.Fatal("exact aggregate header bound rejected")
	}
	second.Value += "x"
	if validHeaders([]Header{first, second}) || validHeaders(make([]Header, 65)) {
		t.Fatal("aggregate/count header cap exceeded")
	}
}

func TestContractBodyBase64AndBounds(t *testing.T) {
	base := contractTestRequest(t)
	base.Method, base.URL = "POST", "https://1.1.1.1/v1/enrollment/challenge"
	for _, text := range []string{"", "Zg==", "Zm8=", "Zm9v", "+/8="} {
		request := base
		request.BodyBase64 = text
		prepared, code := prepare(request)
		if code != "none" || base64.StdEncoding.EncodeToString(prepared.body) != text {
			t.Fatal("canonical body rejected:", code)
		}
	}
	for _, text := range []string{"Zg", "Zg===", "Zg==\n", " Zg==", "Zg== ", "AB==", "AAB=", "-_8=", "!!!!"} {
		request := base
		request.BodyBase64 = text
		if _, code := prepare(request); code != "invalid_request" {
			t.Fatal("noncanonical base64 body accepted:", code)
		}
	}
	for _, size := range []int{maxRequestBody, maxRequestBody + 1} {
		request := base
		request.BodyBase64 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, size))
		_, code := prepare(request)
		if (code == "none") != (size == maxRequestBody) {
			t.Fatal("request body bound changed:", code)
		}
	}
	for _, target := range [][2]string{{"GET", "/v1/profile"}, {"DELETE", "/v1/devices/12345678-9abc-def0-1234-56789abcdef0"}} {
		request := base
		request.Method, request.URL = target[0], "https://1.1.1.1"+target[1]
		request.BodyBase64 = "Zg=="
		if _, code := prepare(request); code != "invalid_request" {
			t.Fatal("non-POST request carried a body:", code)
		}
	}
}

func TestContractRequestNumericBoundsAndErrorCodes(t *testing.T) {
	base := contractTestRequest(t)
	for _, mutate := range []func(*Request){func(r *Request) { r.Schema = 0 }, func(r *Request) { r.Schema = 2 }, func(r *Request) { r.TimeoutMS = 0 }, func(r *Request) { r.TimeoutMS = 30001 }, func(r *Request) { r.MaxResponseBodyBytes = 0 }, func(r *Request) { r.MaxResponseBodyBytes = maxResponseBody + 1 }, func(r *Request) { r.MaxResponseHeaderBytes = 0 }, func(r *Request) { r.MaxResponseHeaderBytes = maxResponseHeaders + 1 }} {
		request := base
		mutate(&request)
		if _, code := prepare(request); code != "invalid_request" {
			t.Fatal("invalid numeric boundary accepted:", code)
		}
	}
	request := base
	request.TimeoutMS, request.MaxResponseBodyBytes, request.MaxResponseHeaderBytes = 30000, maxResponseBody, maxResponseHeaders
	if _, code := prepare(request); code != "none" {
		t.Fatal("maximum valid numeric boundaries rejected:", code)
	}
	for _, test := range []struct {
		mutate func(*Request)
		code   string
	}{{func(r *Request) { r.URL = "https://localhost/v1/catalog" }, "invalid_url"}, {func(r *Request) { r.Headers = []Header{{Name: "Host", Value: "x"}} }, "invalid_headers"}, {func(r *Request) { r.CAPEM = "" }, "invalid_ca"}} {
		request := base
		test.mutate(&request)
		if _, code := prepare(request); code != test.code {
			t.Fatal("fixed contract error code changed:", code)
		}
	}
}

func TestContractCAPoolStrictPEMAndLeafRejection(t *testing.T) {
	der, ca := contractTestCertificate(t, true)
	_, leaf := contractTestCertificate(t, false)
	for _, text := range []string{ca, " \r\n" + ca + "\t ", strings.Repeat(ca, 32), ca + strings.Repeat(" ", maxCA-len(ca))} {
		if pool, ok := caPool(text); !ok || pool == nil {
			t.Fatal("valid bounded in-memory CA bundle rejected")
		}
	}
	for _, text := range []string{"", " \n\t", "not PEM", leaf, ca + leaf, "junk" + ca, ca + "junk", "-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Comment": "not-allowed"}, Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0xff}})), strings.Repeat(ca, 33), strings.Repeat(" ", maxCA+1)} {
		if pool, ok := caPool(text); ok || pool != nil {
			t.Fatal("invalid PEM/leaf/oversized CA bundle accepted")
		}
	}
	// pem.Decode is a searching decoder. A malformed first CERTIFICATE block
	// must not be skipped merely because a later valid trust anchor exists.
	malformedPrefix := "-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n"
	if _, ok := caPool(malformedPrefix + ca); ok {
		t.Fatal("malformed leading PEM block was skipped before a valid CA")
	}
}

func TestContractRouteShapeAndSourceBounds(t *testing.T) {
	base := contractTestRequest(t)
	for _, count := range []int{1, 8} {
		request := base
		request.Route = &Route{InterfaceID: 7}
		for i := 1; i <= count; i++ {
			request.Route.SourceAddresses = append(request.Route.SourceAddresses, "10.66.0."+strconv.Itoa(i))
		}
		decoded, ok := decodeRequest(contractTestJSON(t, request))
		if !ok {
			t.Fatal("valid route JSON rejected")
		}
		if _, code := prepare(decoded); code != "none" {
			t.Fatal("private tunnel source route rejected:", code)
		}
	}
	dualStack := base
	dualStack.Route = &Route{InterfaceID: 7, SourceAddresses: []string{"2001:db8::2", "10.66.0.2"}}
	if _, code := prepare(dualStack); code != "none" {
		t.Fatal("valid dual-stack route with an IPv4 source rejected:", code)
	}
	ipv6Only := base
	ipv6Only.Route = &Route{InterfaceID: 7, SourceAddresses: []string{"2001:db8::2"}}
	if _, code := prepare(ipv6Only); code != "route_unavailable" {
		t.Fatal("IPv6-only route did not report unavailable UDP4 transport:", code)
	}
	for _, route := range []*Route{{InterfaceID: 0, SourceAddresses: []string{"10.0.0.2"}}, {InterfaceID: 7, SourceAddresses: nil}, {InterfaceID: 7, SourceAddresses: []string{}}, {InterfaceID: 7, SourceAddresses: []string{"10.0.0.2", "10.0.0.2"}}, {InterfaceID: 7, SourceAddresses: []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9"}}} {
		request := base
		request.Route = route
		if _, code := prepare(request); code != "invalid_request" {
			t.Fatal("invalid route identity/count/duplicates accepted:", code)
		}
	}
	for _, source := range []string{"", "localhost", "10.0.0.2/32", "010.0.0.2", "10.0.0.2 ", "0.0.0.0", "127.0.0.1", "169.254.0.1", "224.0.0.1", "::1", "2001:0db8::2", "2001:db8::2%eth0", "fe80::1", "::ffff:10.0.0.2", "255.255.255.255"} {
		request := base
		request.Route = &Route{InterfaceID: 7, SourceAddresses: []string{source}}
		if _, code := prepare(request); code != "invalid_request" {
			t.Fatal("invalid source route address accepted:", source, code)
		}
	}
	for _, raw := range []string{`{"interface_id":null,"source_addresses":["10.0.0.2"]}`, `{"interface_id":7,"source_addresses":null}`, `{"interface_id":7,"source_addresses":[null]}`, `{"interface_id":-1,"source_addresses":["10.0.0.2"]}`, `{"interface_id":18446744073709551616,"source_addresses":["10.0.0.2"]}`} {
		fields := contractTestFields(t, base)
		fields["route"] = json.RawMessage(raw)
		if request, ok := decodeRequest(contractTestJSON(t, fields)); ok {
			if _, code := prepare(request); code == "none" {
				t.Fatal("malformed/null route values reached a prepared request")
			}
		}
	}
}
