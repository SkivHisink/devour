package hysteria

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
)

func TestDevourHysteriaLeafPin(t *testing.T) {
	base := &tls.Config{ServerName: "entry.example.test"}
	endpoint := net.ParseAddress("2001:db8::1")
	plain, err := configureClientTLS(base, &Config{}, endpoint)
	if err != nil || plain.standard != base || plain.deferred != nil || plain.standard.InsecureSkipVerify {
		t.Fatal("system-trust TLS changed")
	}
	leaf := []byte("fixture leaf certificate DER")
	pin := sha256.Sum256(leaf)
	config := &Config{DevourLeafPinSha256: pin[:], DevourDeferSni: true}
	encoded, err := proto.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := proto.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(config, &decoded) {
		t.Fatal("transport protobuf lost the leaf pin or deferred SNI")
	}
	selected, err := configureClientTLS(base, &decoded, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if selected.standard.ServerName != base.ServerName || selected.deferred.ServerName != "2001:db8::1" {
		t.Fatal("signed name or literal endpoint was lost")
	}
	for _, value := range []*tls.Config{selected.standard, selected.deferred} {
		if !value.InsecureSkipVerify || !value.SessionTicketsDisabled || value.ClientSessionCache != nil {
			t.Fatal("pinned TLS must check the leaf for every handshake")
		}
		if err := value.VerifyPeerCertificate([][]byte{leaf}, nil); err != nil {
			t.Fatal(err)
		}
		if err := value.VerifyPeerCertificate([][]byte{[]byte("other leaf"), leaf}, nil); err == nil {
			t.Fatal("accepted the pinned hash on a certificate other than the leaf")
		}
		if err := value.VerifyPeerCertificate(nil, nil); err == nil {
			t.Fatal("accepted a missing leaf certificate")
		}
	}
	for _, invalid := range []struct {
		base     *tls.Config
		config   *Config
		endpoint net.Address
	}{
		{base, &Config{DevourDeferSni: true}, endpoint},
		{base, &Config{DevourLeafPinSha256: pin[:31]}, endpoint},
		{&tls.Config{}, config, endpoint},
		{base, config, net.DomainAddress("host.example.test")},
	} {
		if _, err := configureClientTLS(invalid.base, invalid.config, invalid.endpoint); err == nil {
			t.Fatal("accepted invalid leaf pin or deferred SNI settings")
		}
	}
}

func TestDevourHysteriaDeferredSNIRetry(t *testing.T) {
	const signed = "entry.example.test"
	const literal = "192.0.2.1"
	peerRejection := fmt.Errorf("wrapped: %w", &quic.TransportError{Remote: true, ErrorCode: 0x150})
	for _, test := range []struct {
		name        string
		failure     error
		expected    []string
		reconnectTo string
	}{
		{"peer TLS alert", peerRejection, []string{literal, signed}, signed},
		{"local TLS alert", &quic.TransportError{ErrorCode: 0x150}, []string{literal}, literal},
		{"peer transport failure", &quic.TransportError{Remote: true, ErrorCode: 0x1}, []string{literal}, literal},
		{"timeout", errors.New("timeout"), []string{literal}, literal},
		{"authenticated without SNI", nil, []string{literal}, literal},
	} {
		t.Run(test.name, func(t *testing.T) {
			choice := clientTLS{
				standard: &tls.Config{ServerName: signed},
				deferred: &tls.Config{ServerName: literal},
			}
			var actual []string
			err := choice.connect(func(config *tls.Config) error {
				actual = append(actual, config.ServerName)
				if len(actual) == 1 {
					return test.failure
				}
				return nil
			})
			if !reflect.DeepEqual(actual, test.expected) {
				t.Fatalf("got attempts %v, want %v", actual, test.expected)
			}
			if len(test.expected) == 1 && err != test.failure || len(test.expected) == 2 && err != nil {
				t.Fatalf("unexpected result %v", err)
			}
			actual = nil
			if err := choice.connect(func(config *tls.Config) error {
				actual = append(actual, config.ServerName)
				return nil
			}); err != nil || len(actual) != 1 || actual[0] != test.reconnectTo {
				t.Fatalf("reconnect attempts %v, want %v", actual, test.reconnectTo)
			}
			actual = nil
			if err := choice.connect(func(config *tls.Config) error {
				actual = append(actual, config.ServerName)
				return peerRejection
			}); err != peerRejection || len(actual) != 1 || actual[0] != test.reconnectTo {
				t.Fatalf("changed established TLS choice after peer alert: %v", actual)
			}
		})
	}
}
