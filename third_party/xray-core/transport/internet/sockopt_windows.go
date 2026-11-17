package internet

import (
	"context"
	"encoding/binary"
	"net"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/sys/windows"
)

const (
	TCP_FASTOPEN    = 15
	IP_UNICAST_IF   = 31
	IPV6_UNICAST_IF = 31
)

func setTFO(fd syscall.Handle, tfo int) error {
	if tfo > 0 {
		tfo = 1
	}
	if tfo >= 0 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, TCP_FASTOPEN, tfo); err != nil {
			return err
		}
	}
	return nil
}

func applyOutboundSocketOptions(network string, address string, fd uintptr, config *SocketConfig) error {
	if config.Interface != "" {
		var index uint32
		boundIdentity := strings.HasPrefix(config.Interface, devourUnderlaySelectorPrefix)
		if boundIdentity {
			var err error
			index, err = resolveDevourUnderlayIndex(config.Interface, readDevourUnderlay)
			if err != nil {
				return err
			}
		} else {
			inf, err := net.InterfaceByName(config.Interface)
			if err != nil {
				return errors.New("failed to find the interface").Base(err)
			}
			index = uint32(inf.Index)
		}
		// easy way to check if the address is ipv4
		isV4 := strings.Contains(address, ".")
		// note: DO NOT trust the passed network variable, it can be udp6 even if the address is ipv4
		// because operating system might(always) use ipv6 socket to process ipv4
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errors.New("invalid physical socket destination").Base(err)
		}
		if isV4 {
			var bytes [4]byte
			binary.BigEndian.PutUint32(bytes[:], index)
			idx := *(*uint32)(unsafe.Pointer(&bytes[0]))
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, IP_UNICAST_IF, int(idx)); err != nil {
				return errors.New("failed to set IP_UNICAST_IF").Base(err)
			}
			if ip := net.ParseIP(host); ip != nil && ip.IsMulticast() && isUDPSocket(network) {
				if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, int(idx)); err != nil {
					return errors.New("failed to set IP_MULTICAST_IF").Base(err)
				}
			}
		} else {
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, IPV6_UNICAST_IF, int(index)); err != nil {
				return errors.New("failed to set IPV6_UNICAST_IF").Base(err)
			}
			if ip := net.ParseIP(host); ip != nil && ip.IsMulticast() && isUDPSocket(network) {
				if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, int(index)); err != nil {
					return errors.New("failed to set IPV6_MULTICAST_IF").Base(err)
				}
			}
		}
		if boundIdentity {
			// Indexes can be recycled and aliases renamed. Reject a changed
			// LUID/index/alias before exposing this socket to the dialer.
			if err := verifyDevourUnderlayIndex(config.Interface, index, readDevourUnderlay); err != nil {
				return err
			}
		}
	}

	if isTCPSocket(network) {
		if err := setTFO(syscall.Handle(fd), config.ParseTFOValue()); err != nil {
			return err
		}
		if config.TcpKeepAliveIdle > 0 {
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); err != nil {
				return errors.New("failed to set SO_KEEPALIVE", err)
			}
		} else if config.TcpKeepAliveIdle < 0 {
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 0); err != nil {
				return errors.New("failed to unset SO_KEEPALIVE", err)
			}
		}
	}

	if len(config.CustomSockopt) > 0 {
		for _, custom := range config.CustomSockopt {
			if custom.System != "" && custom.System != runtime.GOOS {
				errors.LogDebug(context.Background(), "CustomSockopt system not match: ", "want ", custom.System, " got ", runtime.GOOS)
				continue
			}
			// Skip unwanted network type
			// network might be tcp4 or tcp6
			// use HasPrefix so that "tcp" can match tcp4/6 with "tcp" if user want to control all tcp (udp is also the same)
			// if it is empty, strings.HasPrefix will always return true to make it apply for all networks
			if !strings.HasPrefix(network, custom.Network) {
				continue
			}
			var level = 0x6 // default TCP
			var opt int
			if len(custom.Opt) == 0 {
				return errors.New("No opt!")
			} else {
				opt, _ = strconv.Atoi(custom.Opt)
			}
			if custom.Level != "" {
				level, _ = strconv.Atoi(custom.Level)
			}
			if custom.Type == "int" {
				value, _ := strconv.Atoi(custom.Value)
				if err := syscall.SetsockoptInt(syscall.Handle(fd), level, opt, value); err != nil {
					return errors.New("failed to set CustomSockoptInt", opt, value, err)
				}
			} else if custom.Type == "str" {
				return errors.New("failed to set CustomSockoptString: Str type does not supported on windows")
			} else {
				return errors.New("unknown CustomSockopt type:", custom.Type)
			}
		}
	}

	return nil
}

const devourUnderlaySelectorPrefix = "devour-luid/"

func readDevourUnderlay(luid uint64) (windows.MibIfRow2, error) {
	row := windows.MibIfRow2{InterfaceLuid: luid}
	err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row)
	return row, err
}

func verifyDevourUnderlayIndex(selector string, expected uint32, read func(uint64) (windows.MibIfRow2, error)) error {
	current, err := resolveDevourUnderlayIndex(selector, read)
	if err != nil || current != expected {
		return errors.New("physical interface changed while binding").Base(err)
	}
	return nil
}

func resolveDevourUnderlayIndex(selector string, read func(uint64) (windows.MibIfRow2, error)) (uint32, error) {
	parts := strings.SplitN(selector, "/", 3)
	if len(parts) != 3 || parts[0] != "devour-luid" || parts[2] == "" {
		return 0, errors.New("invalid physical interface identity")
	}
	luid, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || luid == 0 || strconv.FormatUint(luid, 10) != parts[1] {
		return 0, errors.New("invalid physical interface LUID")
	}
	row, err := read(luid)
	if err != nil || row.InterfaceLuid != luid || row.InterfaceIndex == 0 ||
		windows.UTF16ToString(row.Alias[:]) != parts[2] || row.OperStatus != 1 ||
		row.MediaConnectState == 2 || row.InterfaceAndOperStatusFlags&(2|16|32) != 0 {
		return 0, errors.New("physical interface identity unavailable").Base(err)
	}
	// The service has already classified the exact LUID as underlay (including
	// native RAS evidence for PPP). Recheck immutable identity and reject any
	// virtual TUN/loopback or unfamiliar software interface at each socket.
	physical := row.InterfaceAndOperStatusFlags&1 != 0 || row.Type == 23 || row.Type == 243 || row.Type == 244
	if row.Type == 6 {
		description := strings.ToLower(windows.UTF16ToString(row.Description[:]))
		physical = physical || strings.Contains(description, "hyper-v virtual ethernet") ||
			strings.Contains(description, "network adapter multiplexor") || strings.Contains(description, "network bridge")
	}
	if !physical || row.Type == 0 || row.Type == 24 || row.Type == 53 || row.Type == 131 {
		return 0, errors.New("physical interface changed to unsupported interface")
	}
	return row.InterfaceIndex, nil
}

func applyInboundSocketOptions(network string, fd uintptr, config *SocketConfig) error {
	if isTCPSocket(network) {
		if err := setTFO(syscall.Handle(fd), config.ParseTFOValue()); err != nil {
			return err
		}
		if config.TcpKeepAliveIdle > 0 {
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1); err != nil {
				return errors.New("failed to set SO_KEEPALIVE", err)
			}
		} else if config.TcpKeepAliveIdle < 0 {
			if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 0); err != nil {
				return errors.New("failed to unset SO_KEEPALIVE", err)
			}
		}
	}

	if config.V6Only {
		if err := syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); err != nil {
			return errors.New("failed to set IPV6_V6ONLY").Base(err)
		}
	}

	if len(config.CustomSockopt) > 0 {
		for _, custom := range config.CustomSockopt {
			if custom.System != "" && custom.System != runtime.GOOS {
				errors.LogDebug(context.Background(), "CustomSockopt system not match: ", "want ", custom.System, " got ", runtime.GOOS)
				continue
			}
			// Skip unwanted network type
			// network might be tcp4 or tcp6
			// use HasPrefix so that "tcp" can match tcp4/6 with "tcp" if user want to control all tcp (udp is also the same)
			// if it is empty, strings.HasPrefix will always return true to make it apply for all networks
			if !strings.HasPrefix(network, custom.Network) {
				continue
			}
			var level = 0x6 // default TCP
			var opt int
			if len(custom.Opt) == 0 {
				return errors.New("No opt!")
			} else {
				opt, _ = strconv.Atoi(custom.Opt)
			}
			if custom.Level != "" {
				level, _ = strconv.Atoi(custom.Level)
			}
			if custom.Type == "int" {
				value, _ := strconv.Atoi(custom.Value)
				if err := syscall.SetsockoptInt(syscall.Handle(fd), level, opt, value); err != nil {
					return errors.New("failed to set CustomSockoptInt", opt, value, err)
				}
			} else if custom.Type == "str" {
				return errors.New("failed to set CustomSockoptString: Str type does not supported on windows")
			} else {
				return errors.New("unknown CustomSockopt type:", custom.Type)
			}
		}
	}

	return nil
}

func bindAddr(fd uintptr, ip []byte, port uint32) error {
	return nil
}

func setReuseAddr(fd uintptr) error {
	return nil
}

func setReusePort(fd uintptr) error {
	return nil
}
