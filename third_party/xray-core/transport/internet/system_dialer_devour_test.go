package internet

import (
	"errors"
	"testing"
)

type boundSocketControl struct{ err error }

func (c boundSocketControl) Control(apply func(uintptr)) error {
	if c.err == nil {
		apply(123)
	}
	return c.err
}
func (boundSocketControl) Read(func(uintptr) bool) error  { panic("unexpected read") }
func (boundSocketControl) Write(func(uintptr) bool) error { panic("unexpected write") }

func TestBoundDirectSocketCannotIgnoreInterfaceFailure(t *testing.T) {
	failure := errors.New("physical interface unavailable")
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			called := false
			err := controlBoundSocket(boundSocketControl{}, &SocketConfig{Interface: "synthetic-underlay"}, func(fd uintptr) error {
				called = fd == 123
				return failure
			})
			if !called || !errors.Is(err, failure) {
				t.Fatal("failed binding became a usable unbound direct socket")
			}
			if err := controlBoundSocket(boundSocketControl{}, &SocketConfig{Interface: "synthetic-underlay"}, func(uintptr) error { return nil }); err != nil {
				t.Fatal("successful socket binding was refused")
			}
			if err := controlBoundSocket(boundSocketControl{failure}, nil, func(uintptr) error { t.Fatal("control callback after failure"); return nil }); !errors.Is(err, failure) {
				t.Fatal("raw socket control failure was discarded")
			}
		})
	}
}
