package deferredsni

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	bTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"
)

const configuredName = "www.microsoft.com"

var remoteAlert = &quic.TransportError{Remote: true, ErrorCode: 0x150}

type fakeClient struct {
	access    sync.Mutex
	dials     int
	packets   int
	closes    int
	operation func(context.Context, bool) error
	onClose   func(error, int)
}

func (f *fakeClient) invoke(ctx context.Context, packet bool) error {
	f.access.Lock()
	if packet {
		f.packets++
	} else {
		f.dials++
	}
	f.access.Unlock()
	if f.operation != nil {
		return f.operation(ctx, packet)
	}
	return nil
}

func (f *fakeClient) DialConn(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
	return nil, f.invoke(ctx, false)
}

func (f *fakeClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return nil, f.invoke(ctx, true)
}

func (f *fakeClient) CloseWithError(err error) error {
	f.access.Lock()
	f.closes++
	count := f.closes
	f.access.Unlock()
	if f.onClose != nil {
		f.onClose(err, count)
	}
	return nil
}

func (f *fakeClient) counts() (int, int, int) {
	f.access.Lock()
	defer f.access.Unlock()
	return f.dials, f.packets, f.closes
}

type offer struct {
	ctx    context.Context
	config aTLS.Config
	client *fakeClient
}

type fakeFactory struct {
	access sync.Mutex
	offers []offer
	make   func(int, context.Context, aTLS.Config) (*fakeClient, error)
}

func (f *fakeFactory) create(ctx context.Context, config aTLS.Config) (Client, error) {
	f.access.Lock()
	defer f.access.Unlock()
	client := &fakeClient{}
	var err error
	if f.make != nil {
		client, err = f.make(len(f.offers), ctx, config)
	}
	f.offers = append(f.offers, offer{ctx, config, client})
	return client, err
}

func (f *fakeFactory) snapshot() []offer {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]offer(nil), f.offers...)
}

func tlsConfig(t *testing.T, options option.OutboundTLSOptions) aTLS.Config {
	t.Helper()
	config, err := bTLS.NewSTDClient(context.Background(), nil, "203.0.113.8", options)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func pinnedConfig(t *testing.T) aTLS.Config {
	t.Helper()
	pin := sha256.Sum256([]byte("expected certificate DER"))
	return tlsConfig(t, option.OutboundTLSOptions{
		Enabled: true, ServerName: configuredName, Insecure: true,
		DevourCertificateSHA256: [][]byte{pin[:]},
	})
}

func deferredClient(t *testing.T, factory *fakeFactory) *DeferredClient {
	t.Helper()
	client, err := New(context.Background(), pinnedConfig(t), "203.0.113.8", true, factory.create)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func receive[T any](t *testing.T, channel <-chan T) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for test operation")
		var zero T
		return zero
	}
}

func TestRemoteTLSRejected(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"wrapped remote alert", fmt.Errorf("initialize: %w", remoteAlert), true},
		{"first crypto code", &quic.TransportError{Remote: true, ErrorCode: 0x100}, true},
		{"last crypto code", &quic.TransportError{Remote: true, ErrorCode: 0x1ff}, true},
		{"below crypto range", &quic.TransportError{Remote: true, ErrorCode: 0xff}, false},
		{"above crypto range", &quic.TransportError{Remote: true, ErrorCode: 0x200}, false},
		{"local crypto alert", &quic.TransportError{ErrorCode: 0x150}, false},
		{"remote noncrypto", &quic.TransportError{Remote: true, ErrorCode: quic.ConnectionRefused}, false},
		{"application crypto lookalike", &quic.ApplicationError{Remote: true, ErrorCode: 0x150}, false},
		{"handshake timeout", &quic.HandshakeTimeoutError{}, false},
		{"idle timeout", &quic.IdleTimeoutError{}, false},
		{"deadline", context.DeadlineExceeded, false},
		{"text lookalike", errors.New("CRYPTO_ERROR 0x150 (remote)"), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := remoteTLSRejected(test.err); got != test.want {
				t.Fatalf("remoteTLSRejected(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestRemoteCryptoRetryOccursExactlyOnce(t *testing.T) {
	initial := &fakeClient{operation: func(context.Context, bool) error {
		return fmt.Errorf("initialize: %w", remoteAlert)
	}}
	retry := &fakeClient{operation: func(context.Context, bool) error { return remoteAlert }}
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		if index == 0 {
			return initial, nil
		}
		return retry, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, remoteAlert) {
		t.Fatalf("retry returned %v, want remote alert", err)
	}
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, remoteAlert) {
		t.Fatalf("later SNI call returned %v, want remote alert", err)
	}
	offers := factory.snapshot()
	if len(offers) != 2 || offers[0].config.ServerName() != "203.0.113.8" ||
		offers[1].config.ServerName() != configuredName {
		t.Fatalf("want one no-SNI offer and one configured-SNI offer, got %d", len(offers))
	}
	if dials, _, closes := initial.counts(); dials != 1 || closes != 1 {
		t.Fatalf("initial calls/closes = %d/%d, want 1/1", dials, closes)
	}
	if dials, _, _ := retry.counts(); dials != 2 {
		t.Fatalf("SNI calls = %d, want retry plus later call", dials)
	}
}

func TestNonRemoteCryptoFailureDoesNotRetry(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"handshake timeout", &quic.HandshakeTimeoutError{}},
		{"wrapped timeout", fmt.Errorf("dial: %w", context.DeadlineExceeded)},
		{"local crypto", &quic.TransportError{ErrorCode: 0x150}},
		{"remote noncrypto", &quic.TransportError{Remote: true, ErrorCode: quic.ConnectionRefused}},
		{"application error", &quic.ApplicationError{Remote: true, ErrorCode: 0x150}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			native := &fakeClient{operation: func(context.Context, bool) error { return test.err }}
			factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
				return native, nil
			}}
			client := deferredClient(t, factory)
			for attempt := 0; attempt < 2; attempt++ {
				if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, test.err) {
					t.Fatalf("call returned %v, want original error %v", err, test.err)
				}
			}
			if offers := factory.snapshot(); len(offers) != 1 || offers[0].config.ServerName() != "203.0.113.8" {
				t.Fatal("failed no-SNI calls changed to SNI")
			}
			if dials, _, _ := native.counts(); dials != 2 {
				t.Fatalf("native calls = %d, want one per caller", dials)
			}
		})
	}
}

func TestSelectedSNISurvivesRetryFailureAndReset(t *testing.T) {
	for _, retryErr := range []error{nil, remoteAlert, context.DeadlineExceeded} {
		t.Run(fmt.Sprint(retryErr), func(t *testing.T) {
			factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
				return &fakeClient{operation: func(context.Context, bool) error {
					if index == 0 {
						return remoteAlert
					}
					return retryErr
				}}, nil
			}}
			client := deferredClient(t, factory)
			if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, retryErr) {
				t.Fatalf("retry returned %v, want %v", err, retryErr)
			}
			if err := client.Reset(errors.New("underlay changed")); err != nil {
				t.Fatal(err)
			}
			if _, err := client.ListenPacket(context.Background()); !errors.Is(err, retryErr) {
				t.Fatalf("reconnect returned %v, want %v", err, retryErr)
			}
			offers := factory.snapshot()
			if len(offers) != 3 || offers[2].config.ServerName() != configuredName {
				t.Fatal("reset forgot the selected SNI mode")
			}
			if offers[0].ctx.Err() == nil || offers[1].ctx.Err() == nil || offers[2].ctx.Err() != nil {
				t.Fatal("reset did not retire exactly the old generation")
			}
		})
	}
}

func TestSNIFactoryFailureKeepsSelection(t *testing.T) {
	factoryErr := errors.New("synthetic client construction failure")
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		if index == 1 {
			return nil, factoryErr
		}
		return &fakeClient{operation: func(context.Context, bool) error {
			if index == 0 {
				return remoteAlert
			}
			return nil
		}}, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, factoryErr) {
		t.Fatalf("retry construction returned %v, want factory error", err)
	}
	if _, err := client.ListenPacket(context.Background()); err != nil {
		t.Fatal(err)
	}
	offers := factory.snapshot()
	if len(offers) != 3 || offers[1].config.ServerName() != configuredName || offers[2].config.ServerName() != configuredName {
		t.Fatal("retry construction failure reverted the selected SNI mode")
	}
}

func TestSuccessfulNoSNIStartNeverFallsBackLater(t *testing.T) {
	var access sync.Mutex
	calls := 0
	factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			access.Lock()
			defer access.Unlock()
			calls++
			if calls == 1 {
				return nil
			}
			return remoteAlert
		}}, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListenPacket(context.Background()); !errors.Is(err, remoteAlert) {
		t.Fatalf("later UDP call returned %v", err)
	}
	if err := client.Reset(errors.New("underlay changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, remoteAlert) {
		t.Fatalf("later reconnect returned %v", err)
	}
	offers := factory.snapshot()
	if len(offers) != 2 || offers[0].config.ServerName() != "203.0.113.8" || offers[1].config.ServerName() != "203.0.113.8" {
		t.Fatal("successful no-SNI initialization allowed a later SNI fallback")
	}
}

func TestTCPAndUDPShareSNISelection(t *testing.T) {
	for _, packetFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("packet_first_%v", packetFirst), func(t *testing.T) {
			factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
				return &fakeClient{operation: func(context.Context, bool) error {
					if index == 0 {
						return remoteAlert
					}
					return nil
				}}, nil
			}}
			client := deferredClient(t, factory)
			operations := []func() error{
				func() error { _, err := client.DialConn(context.Background(), M.Socksaddr{}); return err },
				func() error { _, err := client.ListenPacket(context.Background()); return err },
			}
			if packetFirst {
				operations[0], operations[1] = operations[1], operations[0]
			}
			for _, operation := range operations {
				if err := operation(); err != nil {
					t.Fatal(err)
				}
			}
			offers := factory.snapshot()
			if len(offers) != 2 {
				t.Fatalf("created %d clients, want shared no-SNI and SNI clients", len(offers))
			}
			if dials, packets, _ := offers[0].client.counts(); dials+packets != 1 {
				t.Fatalf("initial native calls = %d, want 1", dials+packets)
			}
			if dials, packets, _ := offers[1].client.counts(); dials != 1 || packets != 1 {
				t.Fatalf("selected native TCP/UDP calls = %d/%d, want 1/1", dials, packets)
			}
		})
	}
}

func TestConcurrentTCPAndUDPShareOneFallback(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			if index == 0 {
				close(started)
				<-release
				return remoteAlert
			}
			return nil
		}}, nil
	}}
	client := deferredClient(t, factory)
	const callers = 16
	results := make(chan error, callers)
	go func() { _, err := client.DialConn(context.Background(), M.Socksaddr{}); results <- err }()
	receive(t, started)
	for index := 1; index < callers; index++ {
		go func(packet bool) {
			if packet {
				_, err := client.ListenPacket(context.Background())
				results <- err
			} else {
				_, err := client.DialConn(context.Background(), M.Socksaddr{})
				results <- err
			}
		}(index%2 == 1)
	}
	releaseOnce.Do(func() { close(release) })
	for index := 0; index < callers; index++ {
		if err := receive(t, results); err != nil {
			t.Fatal(err)
		}
	}
	offers := factory.snapshot()
	if len(offers) != 2 {
		t.Fatalf("concurrent initialization created %d clients, want 2", len(offers))
	}
	if dials, packets, _ := offers[0].client.counts(); dials+packets != 1 {
		t.Fatalf("concurrent initialization made %d no-SNI calls, want 1", dials+packets)
	}
	if dials, packets, _ := offers[1].client.counts(); dials+packets != callers {
		t.Fatalf("selected client received %d calls, want %d", dials+packets, callers)
	}
}

func TestCanceledCallerDoesNotSelectSNI(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			cancel()
			return remoteAlert
		}}, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(ctx, M.Socksaddr{}); !errors.Is(err, remoteAlert) {
		t.Fatalf("call returned %v, want original remote error", err)
	}
	offers := factory.snapshot()
	if len(offers) != 1 || offers[0].ctx.Err() != nil {
		t.Fatal("caller cancellation retried SNI or canceled the native client lifetime")
	}
}

func TestWaitingCallerCancellationDoesNotWaitForInitialization(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			close(started)
			<-release
			return nil
		}}, nil
	}}
	client := deferredClient(t, factory)
	first := make(chan error, 1)
	go func() { _, err := client.DialConn(context.Background(), M.Socksaddr{}); first <- err }()
	receive(t, started)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	second := make(chan error, 1)
	go func() { _, err := client.ListenPacket(ctx); second <- err }()
	if err := receive(t, second); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting caller returned %v, want canceled", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := receive(t, first); err != nil {
		t.Fatal(err)
	}
	if dials, packets, _ := factory.snapshot()[0].client.counts(); dials != 1 || packets != 0 {
		t.Fatal("canceled waiter reached the native client")
	}
}

func TestCloseCancelsNativeLifetimeAndRejectsReconnect(t *testing.T) {
	started := make(chan struct{})
	factory := &fakeFactory{make: func(_ int, lifetime context.Context, _ aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			close(started)
			<-lifetime.Done()
			return lifetime.Err()
		}}, nil
	}}
	client := deferredClient(t, factory)
	result := make(chan error, 1)
	go func() { _, err := client.DialConn(context.Background(), M.Socksaddr{}); result <- err }()
	receive(t, started)
	closed := make(chan error, 1)
	go func() { closed <- client.Close() }()
	if err := receive(t, closed); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight call returned %v, want canceled", err)
	}
	if _, err := client.ListenPacket(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed client returned %v, want net.ErrClosed", err)
	}
	if len(factory.snapshot()) != 1 {
		t.Fatal("Close allowed a new offer")
	}
}

func TestResetFencesLateRemoteErrorFromRetiredGeneration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			if index == 0 {
				close(started)
				<-release
				return remoteAlert
			}
			return nil
		}}, nil
	}}
	client := deferredClient(t, factory)
	oldResult := make(chan error, 1)
	go func() { _, err := client.DialConn(context.Background(), M.Socksaddr{}); oldResult <- err }()
	receive(t, started)
	if err := client.Reset(errors.New("underlay changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListenPacket(context.Background()); err != nil {
		t.Fatal(err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := receive(t, oldResult); !errors.Is(err, remoteAlert) {
		t.Fatalf("retired operation returned %v", err)
	}
	offers := factory.snapshot()
	if len(offers) != 2 || offers[1].config.ServerName() != "203.0.113.8" {
		t.Fatal("retired remote alert changed the new generation's no-SNI mode")
	}
	if offers[0].ctx.Err() == nil || offers[1].ctx.Err() != nil {
		t.Fatal("Reset failed to fence the retired generation")
	}
}

func TestRetireAtRetryBoundaryPreventsRetiredSNIOperation(t *testing.T) {
	for _, closeClient := range []bool{false, true} {
		t.Run(fmt.Sprintf("close_%v", closeClient), func(t *testing.T) {
			atBoundary := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
				if index != 0 {
					return &fakeClient{}, nil
				}
				return &fakeClient{
					operation: func(context.Context, bool) error { return remoteAlert },
					onClose: func(_ error, count int) {
						if count == 1 {
							close(atBoundary)
							<-release
						}
					},
				}, nil
			}}
			client := deferredClient(t, factory)
			result := make(chan error, 1)
			go func() { _, err := client.DialConn(context.Background(), M.Socksaddr{}); result <- err }()
			receive(t, atBoundary)
			retired := make(chan error, 1)
			go func() {
				if closeClient {
					retired <- client.Close()
				} else {
					retired <- client.Reset(errors.New("underlay changed"))
				}
			}()
			if err := receive(t, retired); err != nil {
				t.Fatal(err)
			}
			releaseOnce.Do(func() { close(release) })
			if err := receive(t, result); !errors.Is(err, context.Canceled) {
				t.Fatalf("retired retry returned %v, want canceled", err)
			}
			offers := factory.snapshot()
			if len(offers) != 2 || offers[1].ctx.Err() == nil {
				t.Fatal("retry context was not canceled at retirement")
			}
			if dials, packets, _ := offers[1].client.counts(); dials+packets != 0 {
				t.Fatal("SNI operation started after its generation was retired")
			}
			if !closeClient {
				if _, err := client.ListenPacket(context.Background()); err != nil {
					t.Fatal(err)
				}
				offers = factory.snapshot()
				if len(offers) != 3 || offers[2].config.ServerName() != configuredName {
					t.Fatal("retry-boundary reset lost the selected SNI mode")
				}
			}
		})
	}
}

func TestBothAttemptConfigsKeepMandatoryLeafPin(t *testing.T) {
	config := pinnedConfig(t)
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			if index == 0 {
				return remoteAlert
			}
			return nil
		}}, nil
	}}
	client, err := New(context.Background(), config, "203.0.113.8", true, factory.create)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	offers := factory.snapshot()
	if len(offers) != 2 {
		t.Fatalf("got %d offers, want both TLS modes", len(offers))
	}
	for index, offer := range offers {
		standard, err := offer.config.STDConfig()
		if err != nil {
			t.Fatal(err)
		}
		if !standard.InsecureSkipVerify || standard.VerifyPeerCertificate == nil {
			t.Fatalf("attempt %d lost mandatory pin callback", index)
		}
		if err := standard.VerifyPeerCertificate([][]byte{[]byte("expected certificate DER")}, nil); err != nil {
			t.Fatalf("attempt %d rejected pinned leaf: %v", index, err)
		}
		for _, raw := range [][][]byte{nil, {}, {[]byte("wrong certificate DER")},
			{[]byte("wrong leaf"), []byte("expected certificate DER")}} {
			if err := standard.VerifyPeerCertificate(raw, nil); err == nil {
				t.Fatalf("attempt %d accepted missing/wrong pinned leaf", index)
			}
		}
	}
	if config.ServerName() != configuredName {
		t.Fatal("cloning changed the original configured SNI")
	}
	// A native client can change its own cloned configuration without changing
	// the policy templates used by a later generation.
	offers[1].config.SetServerName("changed.invalid")
	if err := client.Reset(errors.New("underlay changed")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListenPacket(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := factory.snapshot()[2].config.ServerName(); got != configuredName {
		t.Fatalf("native client mutated stored template: %q", got)
	}
}

func TestDeferredNewRejectsCAAndUnpinnedModes(t *testing.T) {
	tests := []struct {
		name   string
		config func(*testing.T) aTLS.Config
		ip     string
	}{
		{"CA validated", func(t *testing.T) aTLS.Config {
			return tlsConfig(t, option.OutboundTLSOptions{Enabled: true, ServerName: configuredName})
		}, "203.0.113.8"},
		{"insecure without pin", func(t *testing.T) aTLS.Config {
			return tlsConfig(t, option.OutboundTLSOptions{Enabled: true, ServerName: configuredName, Insecure: true})
		}, "203.0.113.8"},
		{"missing configured SNI", func(t *testing.T) aTLS.Config {
			config := pinnedConfig(t)
			config.SetServerName("")
			return config
		}, "203.0.113.8"},
		{"nonliteral endpoint", pinnedConfig, "endpoint.invalid"},
		{"empty endpoint", pinnedConfig, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			factory := &fakeFactory{}
			if _, err := New(context.Background(), test.config(t), test.ip, true, factory.create); err == nil {
				t.Fatal("unsafe deferred configuration accepted")
			}
			if len(factory.snapshot()) != 0 {
				t.Fatal("validation constructed a native client")
			}
		})
	}
}

func TestDisabledCAConfigRemainsUnchanged(t *testing.T) {
	config := tlsConfig(t, option.OutboundTLSOptions{Enabled: true, ServerName: configuredName})
	factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error { return remoteAlert }}, nil
	}}
	client, err := New(context.Background(), config, "203.0.113.8", false, factory.create)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, remoteAlert) {
		t.Fatalf("CA call returned %v, want original error", err)
	}
	offers := factory.snapshot()
	if len(offers) != 1 || offers[0].config.ServerName() != configuredName {
		t.Fatal("disabled deferred mode changed configured SNI or retried")
	}
	standard, err := offers[0].config.STDConfig()
	if err != nil {
		t.Fatal(err)
	}
	if standard.InsecureSkipVerify || standard.VerifyPeerCertificate != nil || standard.VerifyConnection != nil {
		t.Fatal("disabled deferred mode changed CA verification")
	}
	if config.ServerName() != configuredName {
		t.Fatal("original CA configuration changed")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestObservedTransportLatchesOnlySuccessfulAuthentication(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		err       error
		createErr error
		want      bool
	}{
		{"Hysteria auth OK", 233, nil, nil, true},
		{"ordinary HTTP success", http.StatusOK, nil, nil, false},
		{"auth rejected", http.StatusForbidden, nil, nil, false},
		{"response with error", 233, context.Canceled, nil, false},
		{"transport error", 0, remoteAlert, nil, false},
		{"transport construction error", 233, nil, errors.New("create transport failed"), false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			callbacks, roundTrips := 0, 0
			transport := &observedTransport{
				createErr: test.createErr,
				transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
					roundTrips++
					if test.status == 0 {
						return nil, test.err
					}
					return &http.Response{StatusCode: test.status}, test.err
				}),
				authenticated: func() { callbacks++ },
			}
			_, err := transport.RoundTrip(&http.Request{})
			wantErr := test.err
			if test.createErr != nil {
				wantErr = test.createErr
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("RoundTrip error = %v, want %v", err, wantErr)
			}
			if (callbacks == 1) != test.want || callbacks > 1 {
				t.Fatalf("authentication callbacks = %d, want successful auth %v", callbacks, test.want)
			}
			if (roundTrips == 0) != (test.createErr != nil) {
				t.Fatal("transport construction failure reached the RoundTripper")
			}
		})
	}
}

func TestObservedAuthenticationPreventsFallbackOnLaterOperationError(t *testing.T) {
	for _, operationErr := range []error{remoteAlert, context.DeadlineExceeded, errors.New("UDP unavailable")} {
		t.Run(fmt.Sprint(operationErr), func(t *testing.T) {
			factory := &fakeFactory{make: func(_ int, _ context.Context, config aTLS.Config) (*fakeClient, error) {
				observed, ok := config.(*observedConfig)
				if !ok {
					t.Fatal("no-SNI client did not receive authentication observer")
				}
				return &fakeClient{operation: func(context.Context, bool) error {
					transport := &observedTransport{
						transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
							return &http.Response{StatusCode: 233}, nil
						}),
						authenticated: observed.authenticated,
					}
					if _, err := transport.RoundTrip(&http.Request{}); err != nil {
						return err
					}
					return operationErr
				}}, nil
			}}
			client := deferredClient(t, factory)
			if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, operationErr) {
				t.Fatalf("post-authentication call returned %v, want %v", err, operationErr)
			}
			if _, err := client.ListenPacket(context.Background()); !errors.Is(err, operationErr) {
				t.Fatalf("later post-authentication call returned %v, want %v", err, operationErr)
			}
			if len(factory.snapshot()) != 1 {
				t.Fatal("an application operation failure retried SNI after successful authentication")
			}
		})
	}
}

func TestBackgroundAuthenticationAfterCallerTimeoutPreventsLaterFallback(t *testing.T) {
	first := true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	factory := &fakeFactory{make: func(int, context.Context, aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			if first {
				first = false
				cancel()
				return context.DeadlineExceeded
			}
			return remoteAlert
		}}, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(ctx, M.Socksaddr{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("foreground caller returned %v, want timeout", err)
	}
	offers := factory.snapshot()
	if len(offers) != 1 || offers[0].ctx.Err() != nil {
		t.Fatal("foreground timeout ended the shared offer lifetime")
	}
	// The native shared QUIC offer finishes after its initiating caller stops
	// waiting. Clone must retain the same generation-fenced observer.
	observed, ok := offers[0].config.Clone().(*observedConfig)
	if !ok {
		t.Fatal("cloning removed the authentication observer")
	}
	observed.authenticated()
	if _, err := client.ListenPacket(context.Background()); !errors.Is(err, remoteAlert) {
		t.Fatalf("later call returned %v, want original remote error", err)
	}
	if len(factory.snapshot()) != 1 {
		t.Fatal("late successful authentication allowed a later SNI fallback")
	}
}

func TestRetiredAuthenticationObserverCannotChangeNewGeneration(t *testing.T) {
	factory := &fakeFactory{make: func(index int, _ context.Context, _ aTLS.Config) (*fakeClient, error) {
		return &fakeClient{operation: func(context.Context, bool) error {
			if index == 0 {
				return context.DeadlineExceeded
			}
			if index == 1 {
				return remoteAlert
			}
			return nil
		}}, nil
	}}
	client := deferredClient(t, factory)
	if _, err := client.DialConn(context.Background(), M.Socksaddr{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first call returned %v, want timeout", err)
	}
	oldObserver := factory.snapshot()[0].config.(*observedConfig)
	if err := client.Reset(errors.New("underlay changed")); err != nil {
		t.Fatal(err)
	}
	oldObserver.authenticated()
	if _, err := client.ListenPacket(context.Background()); err != nil {
		t.Fatalf("new generation did not perform its SNI fallback: %v", err)
	}
	offers := factory.snapshot()
	if len(offers) != 3 || offers[1].config.ServerName() != "203.0.113.8" || offers[2].config.ServerName() != configuredName {
		t.Fatal("retired authentication callback changed the new generation's initial policy")
	}
}

// observeClientHello uses only an in-memory pipe. The server intentionally stops
// after parsing ClientHello; no certificate, listener, or external host is used.
func observeClientHello(t *testing.T, config aTLS.Config) string {
	t.Helper()
	clientPipe, serverPipe := net.Pipe()
	defer clientPipe.Close()
	defer serverPipe.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientPipe.SetDeadline(deadline)
	_ = serverPipe.SetDeadline(deadline)
	names := make(chan string, 1)
	server := tls.Server(serverPipe, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- hello.ServerName
		return nil, errors.New("stop after ClientHello")
	}})
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.Handshake() }()
	tlsClient, err := config.Client(clientPipe)
	if err != nil {
		t.Fatal(err)
	}
	if err := tlsClient.HandshakeContext(context.Background()); err == nil {
		t.Fatal("intentional server rejection unexpectedly completed TLS")
	}
	if err := receive(t, serverResult); err == nil {
		t.Fatal("server unexpectedly completed TLS")
	}
	return receive(t, names)
}

func TestTLSClientHelloOmitsLiteralIPAndRetainsConfiguredSNI(t *testing.T) {
	for _, ip := range []string{"203.0.113.8", "2001:db8::8"} {
		t.Run(ip, func(t *testing.T) {
			client, err := New(context.Background(), pinnedConfig(t), ip, true, (&fakeFactory{}).create)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if got := observeClientHello(t, client.configs[0].Clone()); got != "" {
				t.Fatalf("no-SNI ClientHello contains server_name %q", got)
			}
			if got := observeClientHello(t, client.configs[1].Clone()); got != configuredName {
				t.Fatalf("SNI ClientHello contains %q, want %q", got, configuredName)
			}
		})
	}
}
