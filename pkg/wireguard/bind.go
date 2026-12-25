// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file bind.go
 * @brief UDP conn.Bind implementation supporting specific NIC IP binding and actual ephemeral port tracking.
 * @ingroup wireguard
 */
package wireguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

type trackableBind interface {
	conn.Bind
	ActualPort() uint16
}

func newServerBind(listenIP string) trackableBind {
	ipStr := strings.TrimSpace(listenIP)
	if ipStr == "" || ipStr == "0.0.0.0" || ipStr == "::" {
		return &portTrackingBind{inner: conn.NewDefaultBind()}
	}
	if ip, err := netip.ParseAddr(ipStr); err == nil {
		return &specificIPBind{listenIP: ip}
	}
	return &portTrackingBind{inner: conn.NewDefaultBind()}
}

type portTrackingBind struct {
	inner      conn.Bind
	actualPort atomic.Uint32
}

func (b *portTrackingBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err == nil {
		b.actualPort.Store(uint32(actual))
	}
	return fns, actual, err
}

func (b *portTrackingBind) Close() error {
	b.actualPort.Store(0)
	return b.inner.Close()
}

func (b *portTrackingBind) SetMark(mark uint32) error {
	return b.inner.SetMark(mark)
}

func (b *portTrackingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	return b.inner.Send(bufs, ep)
}

func (b *portTrackingBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}

func (b *portTrackingBind) BatchSize() int {
	return b.inner.BatchSize()
}

func (b *portTrackingBind) ActualPort() uint16 {
	return uint16(b.actualPort.Load())
}

// specificIPBind implements conn.Bind bound strictly to a single local IP address (e.g. 127.0.0.1 or a chosen NIC IP).
type specificIPBind struct {
	listenIP   netip.Addr
	mu         sync.RWMutex
	udpConn    *net.UDPConn
	actualPort atomic.Uint32
}

func (b *specificIPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udpConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	network := "udp4"
	if b.listenIP.Is6() {
		network = "udp6"
	}
	laddr := &net.UDPAddr{
		IP:   net.IP(b.listenIP.AsSlice()),
		Port: int(port),
	}
	pc, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, 0, err
	}
	actual := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	b.udpConn = pc
	b.actualPort.Store(uint32(actual))

	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(packets) == 0 {
			return 0, nil
		}
		n, addr, rErr := pc.ReadFromUDPAddrPort(packets[0])
		if rErr != nil {
			if errors.Is(rErr, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, rErr
		}
		sizes[0] = n
		eps[0] = &udpEndpoint{dst: addr}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, actual, nil
}

func (b *specificIPBind) Close() error {
	b.mu.Lock()
	pc := b.udpConn
	b.udpConn = nil
	b.actualPort.Store(0)
	b.mu.Unlock()
	if pc != nil {
		return pc.Close()
	}
	return nil
}

func (b *specificIPBind) SetMark(mark uint32) error {
	return nil
}

func (b *specificIPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	pc := b.udpConn
	b.mu.RUnlock()
	if pc == nil {
		return net.ErrClosed
	}
	uEp, ok := ep.(*udpEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
		if _, err := pc.WriteToUDPAddrPort(buf, uEp.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *specificIPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("parse endpoint %q: %w", s, err)
	}
	return &udpEndpoint{dst: ap}, nil
}

func (b *specificIPBind) BatchSize() int {
	return 1
}

func (b *specificIPBind) ActualPort() uint16 {
	return uint16(b.actualPort.Load())
}

type udpEndpoint struct {
	dst netip.AddrPort
}

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.dst.String() }
func (e *udpEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}
func (e *udpEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr { return netip.Addr{} }
