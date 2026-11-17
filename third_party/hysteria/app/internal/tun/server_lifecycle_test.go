package tun

import (
	"context"
	"errors"
	"testing"
	"time"
)

type blockingLifecycleDevice struct {
	started chan struct{}
	finish  chan struct{}
}

func (d *blockingLifecycleDevice) Close() error {
	close(d.started)
	<-d.finish
	return nil
}

func TestCancellationJoinsTunClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	device := &blockingLifecycleDevice{make(chan struct{}), make(chan struct{})}
	join := closeTunOnCancel(ctx, device)
	cancel()
	select {
	case <-device.started:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not close the held TUN")
	}
	joined := make(chan struct{})
	go func() { join(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("shutdown returned before TUN close completed")
	default:
	}
	close(device.finish)
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("shutdown failed to join TUN close")
	}
}

func TestCancelledServeDoesNotCreateAnAdapter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server := Server{Context: ctx}
	if err := server.Serve(); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled TUN started initialization: %v", err)
	}
}
