package hysteria

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common/net"
)

type clientTLS struct {
	standard *tls.Config
	deferred *tls.Config
	settled  bool
}

func configureClientTLS(base *tls.Config, config *Config, endpoint net.Address) (clientTLS, error) {
	if len(config.DevourLeafPinSha256) == 0 && !config.DevourDeferSni {
		return clientTLS{standard: base}, nil
	}
	if len(config.DevourLeafPinSha256) != sha256.Size || base.ServerName == "" {
		return clientTLS{}, errors.New("Hysteria leaf certificate pin requires a SHA-256 digest and server name")
	}
	var pin [sha256.Size]byte
	copy(pin[:], config.DevourLeafPinSha256)
	standard := base.Clone()
	standard.InsecureSkipVerify = true // Exact leaf verification is performed below.
	standard.ClientSessionCache = nil
	standard.SessionTicketsDisabled = true
	standard.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) > 0 {
			leaf := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(leaf[:], pin[:]) == 1 {
				return nil
			}
		}
		return errors.New("Hysteria leaf certificate does not match the pinned hash")
	}
	result := clientTLS{standard: standard}
	if config.DevourDeferSni {
		if endpoint == nil || !endpoint.Family().IsIP() {
			return clientTLS{}, errors.New("Hysteria deferred SNI requires a literal endpoint")
		}
		result.deferred = standard.Clone()
		// An IP suppresses TLS SNI without allowing the HTTP/3 transport to
		// substitute its synthetic HTTP host for an empty ServerName.
		result.deferred.ServerName = endpoint.IP().String()
	}
	return result, nil
}

func (c *clientTLS) connect(attempt func(*tls.Config) error) error {
	if c.deferred == nil {
		return attempt(c.standard)
	}
	err := attempt(c.deferred)
	if err == nil {
		c.settled = true
		return nil
	}
	var rejection *quic.TransportError
	if c.settled || !errors.As(err, &rejection) || !rejection.Remote || !rejection.ErrorCode.IsCryptoError() {
		return err
	}
	// Retry only an initial peer TLS rejection. Keep the first successful
	// choice for the lifetime of this outbound, including reconnects.
	if err := attempt(c.standard); err != nil {
		return err
	}
	c.deferred = nil
	return nil
}
