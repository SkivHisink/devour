package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// ManagedRouteFlow owns retirement of a TUN dispatch and its physical Direct
// socket. It also tracks in-flight dialing so a pending connect cannot become
// an untracked physical socket after a successful routing acknowledgement.
type ManagedRouteFlow struct {
	mu              sync.Mutex
	revoked         bool
	lateCloseFailed bool
	dialDone        chan struct{}
	socket          net.Conn
	cancel          context.CancelFunc
	closeTun        func()
}

func NewManagedRouteFlow(cancel context.CancelFunc, closeTun func()) *ManagedRouteFlow {
	return &ManagedRouteFlow{cancel: cancel, closeTun: closeTun}
}

func (f *ManagedRouteFlow) BeginDirectDial() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked {
		return false
	}
	f.dialDone = make(chan struct{})
	return true
}

func (f *ManagedRouteFlow) FinishDirectDial(socket net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer close(f.dialDone)
	if f.revoked {
		f.lateCloseFailed = !abortManagedSocket(socket)
		return false
	}
	f.socket = socket
	return true
}

func abortManagedSocket(socket net.Conn) bool {
	if socket == nil {
		return true
	}
	linger := true
	if tcp, ok := socket.(interface{ SetLinger(int) error }); ok {
		err := tcp.SetLinger(0)
		linger = err == nil || errors.Is(err, net.ErrClosed)
	}
	err := socket.Close()
	return linger && (err == nil || errors.Is(err, net.ErrClosed))
}

func (f *ManagedRouteFlow) Revoke(deadline time.Time) bool {
	f.mu.Lock()
	f.revoked = true
	closed := abortManagedSocket(f.socket)
	dialDone := f.dialDone
	f.mu.Unlock()
	f.cancel()
	f.closeTun()
	if dialDone == nil {
		return closed
	}
	select {
	case <-dialDone:
		f.mu.Lock()
		defer f.mu.Unlock()
		return closed && !f.lateCloseFailed
	case <-time.After(time.Until(deadline)):
		return false
	}
}
