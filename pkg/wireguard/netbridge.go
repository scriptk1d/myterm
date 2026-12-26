// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file netbridge.go
 * @brief Userspace gVisor forwarder bridging inbound WireGuard mesh TCP/UDP flows to host loopback (127.0.0.1 / ::1)
 *        or user-configured L4 port/target mappings according to active IngressMode policy.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	bridgeNICID          tcpip.NICID = 1
	bridgeTCPDialDelay               = 1200 * time.Millisecond
	bridgeUDPIdleTTL                 = 60 * time.Second
	bridgeMaxTCPFlows                = 1024
	bridgeMaxUDPFlows                = 512
	bridgeMaxOutUDPPorts             = 2048
)

var udpBridgeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type flowTarget uint8

const (
	flowTargetUnknown flowTarget = iota
	flowTargetBase
	flowTargetForward
)

type flowKey struct {
	proto   uint8
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
}

// localServiceBridge wraps a netstack tun.Device and bridges inbound TCP/UDP connections
// destined for the node's WireGuard virtual IP(s) to host OS loopback (127.0.0.1 / ::1)
// or configured custom L4 targets according to the active IngressMode policy.
type localServiceBridge struct {
	base    tun.Device
	mtu     int
	enabled atomic.Bool

	policyMu     sync.RWMutex
	ingressMode  string
	ingressRules []IngressRule

	localIPMu sync.RWMutex
	localIPs  map[netip.Addr]struct{}

	fwdEP    *channel.Endpoint
	fwdStack *stack.Stack

	flowMu           sync.Mutex
	tcpFlows         map[flowKey]flowTarget
	udpFlows         map[flowKey]flowTarget
	nsOutUDPPorts    map[uint16]time.Time
	reservedTCPPorts map[uint16]struct{}
	reservedUDPPorts map[uint16]struct{}

	activeTCPCount atomic.Int32
	activeUDPCount atomic.Int32

	connMu      sync.Mutex
	activeConns map[io.Closer]struct{}

	outCh   chan []byte
	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
	closeMu sync.RWMutex
	closed  bool
	pumpWG  sync.WaitGroup
}

func newLocalServiceBridge(base tun.Device, localIPs []netip.Addr, mtu int, enabled bool) (*localServiceBridge, error) {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if mtu < 576 {
		mtu = 576
	}
	ipMap := make(map[netip.Addr]struct{}, len(localIPs))
	for _, ip := range localIPs {
		if ip.IsValid() {
			ipMap[ip.Unmap()] = struct{}{}
		}
	}

	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        false,
	}
	st := stack.New(opts)
	ep := channel.New(1024, uint32(mtu), "")

	sack := tcpip.TCPSACKEnabled(true)
	_ = st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	if err := st.CreateNIC(bridgeNICID, ep); err != nil {
		st.Close()
		return nil, fmt.Errorf("bridge CreateNIC: %v", err)
	}
	if err := st.SetPromiscuousMode(bridgeNICID, true); err != nil {
		st.Close()
		return nil, fmt.Errorf("bridge SetPromiscuousMode: %v", err)
	}
	if err := st.SetSpoofing(bridgeNICID, true); err != nil {
		st.Close()
		return nil, fmt.Errorf("bridge SetSpoofing: %v", err)
	}
	st.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: bridgeNICID})
	st.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: bridgeNICID})

	ctx, cancel := context.WithCancel(context.Background())
	initMode := IngressModeBuiltin
	if !enabled {
		initMode = IngressModeOff
	}
	b := &localServiceBridge{
		base:             base,
		mtu:              mtu,
		ingressMode:      initMode,
		localIPs:         ipMap,
		fwdEP:            ep,
		fwdStack:         st,
		tcpFlows:         make(map[flowKey]flowTarget),
		udpFlows:         make(map[flowKey]flowTarget),
		nsOutUDPPorts:    make(map[uint16]time.Time),
		reservedTCPPorts: make(map[uint16]struct{}),
		reservedUDPPorts: make(map[uint16]struct{}),
		activeConns:      make(map[io.Closer]struct{}),
		outCh:            make(chan []byte, 1024),
		ctx:              ctx,
		cancel:           cancel,
	}
	b.enabled.Store(enabled)

	tcpFwd := tcp.NewForwarder(st, 0, bridgeMaxTCPFlows, b.handleTCPForward)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(st, b.handleUDPForward)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	b.pumpWG.Add(2)
	go b.pumpBase()
	go b.pumpFwd()
	return b, nil
}

func (b *localServiceBridge) trackActiveConn(c io.Closer) {
	if b == nil || c == nil {
		return
	}
	b.connMu.Lock()
	b.activeConns[c] = struct{}{}
	b.connMu.Unlock()
}

func (b *localServiceBridge) untrackActiveConn(c io.Closer) {
	if b == nil || c == nil {
		return
	}
	b.connMu.Lock()
	delete(b.activeConns, c)
	b.connMu.Unlock()
}

func (b *localServiceBridge) closeAllActiveConns() {
	if b == nil {
		return
	}
	b.connMu.Lock()
	conns := make([]io.Closer, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	clear(b.activeConns)
	b.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// SetEnabled dynamically toggles whether inbound mesh connections are bridged to host loopback.
func (b *localServiceBridge) SetEnabled(enabled bool) {
	if b == nil {
		return
	}
	b.policyMu.Lock()
	if enabled {
		if b.ingressMode == "" || b.ingressMode == IngressModeOff {
			b.ingressMode = IngressModeBuiltin
		}
	} else {
		b.ingressMode = IngressModeOff
	}
	b.policyMu.Unlock()
	b.enabled.Store(enabled)
	if !enabled {
		b.closeAllActiveConns()
	}
}

// SetPolicy atomically updates the userspace inbound exposure mode and custom port/forward rules.
func (b *localServiceBridge) SetPolicy(mode string, rulesSpec string) error {
	if b == nil {
		return nil
	}
	norm := NormalizeIngressMode(mode, nil)
	var parsed []IngressRule
	if strings.TrimSpace(rulesSpec) != "" {
		var err error
		parsed, err = ParseIngressRules(rulesSpec)
		if err != nil {
			return err
		}
	}
	b.policyMu.Lock()
	prevMode := b.ingressMode
	b.ingressMode = norm
	b.ingressRules = parsed
	b.policyMu.Unlock()

	b.enabled.Store(norm != IngressModeOff)

	b.flowMu.Lock()
	clear(b.tcpFlows)
	clear(b.udpFlows)
	b.flowMu.Unlock()

	// Terminate active bridged connections when tightening policy so revoked ports disconnect immediately.
	if norm == IngressModeOff || norm != prevMode || norm == IngressModeCustom {
		b.closeAllActiveConns()
	}
	return nil
}

// resolveForwardTarget checks the active IngressMode policy and returns (dialAddr, true) if allowed.
func (b *localServiceBridge) resolveForwardTarget(packetProto string, dstIP netip.Addr, dstPort uint16) (string, bool) {
	b.policyMu.RLock()
	mode := b.ingressMode
	rules := b.ingressRules
	b.policyMu.RUnlock()

	switch mode {
	case IngressModeOff:
		return "", false
	case IngressModeBuiltin:
		if IsBuiltinServicePortAllowed(packetProto, dstPort) {
			return loopbackAddrForPort(dstIP, dstPort), true
		}
		return "", false
	case IngressModeCustom:
		includeBuiltin := false
		for _, r := range rules {
			if r.IncludeBuiltin {
				includeBuiltin = true
				continue
			}
			if r.ListenPort == dstPort && protoMatches(r.Proto, packetProto) {
				return r.ResolveRuleTarget(dstIP), true
			}
		}
		if includeBuiltin && IsBuiltinServicePortAllowed(packetProto, dstPort) {
			return loopbackAddrForPort(dstIP, dstPort), true
		}
		return "", false
	default:
		// IngressModeAllLocal
		return loopbackAddrForPort(dstIP, dstPort), true
	}
}

// ReservePort marks a TCP or UDP port as owned by the wrapped base netstack (so explicit listeners bypass loopback bridging).
func (b *localServiceBridge) ReservePort(network string, port uint16) {
	if b == nil || port == 0 {
		return
	}
	b.flowMu.Lock()
	switch network {
	case "tcp", "tcp4", "tcp6":
		b.reservedTCPPorts[port] = struct{}{}
	case "udp", "udp4", "udp6":
		b.reservedUDPPorts[port] = struct{}{}
	}
	b.flowMu.Unlock()
}

func (b *localServiceBridge) isLocalIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	b.localIPMu.RLock()
	_, ok := b.localIPs[u]
	b.localIPMu.RUnlock()
	return ok
}

func (b *localServiceBridge) recordOutboundUDPPort(srcPort uint16) {
	if srcPort == 0 {
		return
	}
	now := time.Now()
	b.flowMu.Lock()
	if len(b.nsOutUDPPorts) >= bridgeMaxOutUDPPorts {
		for p, ts := range b.nsOutUDPPorts {
			if now.Sub(ts) >= 2*time.Minute {
				delete(b.nsOutUDPPorts, p)
			}
		}
		if len(b.nsOutUDPPorts) >= bridgeMaxOutUDPPorts {
			for p := range b.nsOutUDPPorts {
				delete(b.nsOutUDPPorts, p)
				break
			}
		}
	}
	b.nsOutUDPPorts[srcPort] = now
	b.flowMu.Unlock()
}

func (b *localServiceBridge) pumpBase() {
	defer b.pumpWG.Done()
	const bufOff = 16
	bufSize := b.mtu + bufOff + 64
	if bufSize < 2048+bufOff {
		bufSize = 2048 + bufOff
	}
	buf := make([]byte, bufSize)
	bufs := [][]byte{buf}
	sizes := []int{0}
	for {
		n, err := b.base.Read(bufs, sizes, bufOff)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 {
				continue
			}
			pkt := make([]byte, sz)
			copy(pkt, bufs[i][bufOff:bufOff+sz])
			// Record outbound UDP source ports emitted by base netstack so replies (e.g. DNS) route back to base.
			if info, ok := parseL3L4(pkt); ok && info.proto == uint8(header.UDPProtocolNumber) && info.srcPort != 0 {
				b.recordOutboundUDPPort(info.srcPort)
			}
			select {
			case b.outCh <- pkt:
			case <-b.ctx.Done():
				return
			}
		}
	}
}

func (b *localServiceBridge) pumpFwd() {
	defer b.pumpWG.Done()
	for {
		pkt := b.fwdEP.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 {
			cp := make([]byte, len(raw))
			copy(cp, raw)
			select {
			case b.outCh <- cp:
			case <-b.ctx.Done():
				view.Release()
				pkt.DecRef()
				return
			}
		}
		view.Release()
		pkt.DecRef()
	}
}

func (b *localServiceBridge) File() *os.File           { return b.base.File() }
func (b *localServiceBridge) Events() <-chan tun.Event { return b.base.Events() }
func (b *localServiceBridge) MTU() (int, error)        { return b.base.MTU() }
func (b *localServiceBridge) Name() (string, error)    { return b.base.Name() }
func (b *localServiceBridge) BatchSize() int           { return 1 }

func (b *localServiceBridge) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-b.outCh:
		if len(bufs) == 0 {
			return 0, nil
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-b.ctx.Done():
		return 0, os.ErrClosed
	}
}

func (b *localServiceBridge) Write(bufs [][]byte, offset int) (int, error) {
	b.closeMu.RLock()
	if b.closed {
		b.closeMu.RUnlock()
		return 0, os.ErrClosed
	}
	defer b.closeMu.RUnlock()

	for i, raw := range bufs {
		if len(raw) <= offset {
			continue
		}
		pkt := raw[offset:]
		if b.enabled.Load() && b.tryRouteInbound(pkt) {
			continue
		}
		if _, err := b.base.Write(bufs[i:i+1], offset); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

func (b *localServiceBridge) tryRouteInbound(pkt []byte) bool {
	info, ok := parseL3L4(pkt)
	if !ok || !b.isLocalIP(info.dstIP) {
		return false
	}

	fk := flowKey{
		proto:   info.proto,
		srcIP:   info.srcIP,
		dstIP:   info.dstIP,
		srcPort: info.srcPort,
		dstPort: info.dstPort,
	}

	switch info.proto {
	case uint8(header.TCPProtocolNumber):
		target := b.classifyTCP(fk, info.tcpFlags)
		if target != flowTargetForward {
			return false
		}
		b.injectForward(info.ipVersion, pkt)
		return true

	case uint8(header.UDPProtocolNumber):
		target := b.classifyUDP(fk)
		if target != flowTargetForward {
			return false
		}
		b.injectForward(info.ipVersion, pkt)
		return true

	default:
		// ICMP/ICMPv6 and other protocols go straight to base netstack.
		return false
	}
}

// classifyTCP makes a zero-blocking fast-path routing decision on the packet-processing goroutine.
// Target TCP dialing runs asynchronously inside handleTCPForward so slow or unreachable targets
// never block tunnel packet forwarding (head-of-line blocking eliminated).
func (b *localServiceBridge) classifyTCP(fk flowKey, flags uint8) flowTarget {
	const (
		tcpFIN = 0x01
		tcpSYN = 0x02
		tcpRST = 0x04
		tcpACK = 0x10
	)
	b.flowMu.Lock()
	if cur, ok := b.tcpFlows[fk]; ok {
		if flags&(tcpRST|tcpFIN) != 0 && cur == flowTargetBase {
			delete(b.tcpFlows, fk)
		}
		b.flowMu.Unlock()
		return cur
	}
	if _, reserved := b.reservedTCPPorts[fk.dstPort]; reserved {
		b.flowMu.Unlock()
		return flowTargetBase
	}
	b.flowMu.Unlock()

	if flags&tcpSYN == 0 || flags&tcpACK != 0 {
		return flowTargetBase
	}
	if b.activeTCPCount.Load() >= bridgeMaxTCPFlows {
		return flowTargetBase
	}
	if _, allowed := b.resolveForwardTarget("tcp", fk.dstIP, fk.dstPort); !allowed {
		return flowTargetBase
	}

	b.flowMu.Lock()
	if len(b.tcpFlows) >= bridgeMaxTCPFlows*2 {
		clear(b.tcpFlows)
	}
	b.tcpFlows[fk] = flowTargetForward
	b.flowMu.Unlock()
	return flowTargetForward
}

func (b *localServiceBridge) classifyUDP(fk flowKey) flowTarget {
	b.flowMu.Lock()
	if cur, ok := b.udpFlows[fk]; ok {
		b.flowMu.Unlock()
		return cur
	}
	if _, reserved := b.reservedUDPPorts[fk.dstPort]; reserved {
		b.flowMu.Unlock()
		return flowTargetBase
	}
	if ts, isReply := b.nsOutUDPPorts[fk.dstPort]; isReply {
		if time.Since(ts) < 2*time.Minute {
			b.flowMu.Unlock()
			return flowTargetBase
		}
		delete(b.nsOutUDPPorts, fk.dstPort)
	}
	b.flowMu.Unlock()

	if b.activeUDPCount.Load() >= bridgeMaxUDPFlows {
		return flowTargetBase
	}
	if _, allowed := b.resolveForwardTarget("udp", fk.dstIP, fk.dstPort); !allowed {
		return flowTargetBase
	}

	b.flowMu.Lock()
	if len(b.udpFlows) >= bridgeMaxUDPFlows*2 {
		clear(b.udpFlows)
	}
	b.udpFlows[fk] = flowTargetForward
	b.flowMu.Unlock()
	return flowTargetForward
}

func (b *localServiceBridge) injectForward(ipVersion uint8, pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	defer pkb.DecRef()
	if ipVersion == 6 {
		b.fwdEP.InjectInbound(ipv6.ProtocolNumber, pkb)
	} else {
		b.fwdEP.InjectInbound(ipv4.ProtocolNumber, pkb)
	}
}

func (b *localServiceBridge) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	fk := flowKey{
		proto:   uint8(header.TCPProtocolNumber),
		srcIP:   srcIP,
		dstIP:   dstIP,
		srcPort: id.RemotePort,
		dstPort: id.LocalPort,
	}

	if b.activeTCPCount.Add(1) > bridgeMaxTCPFlows {
		b.activeTCPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.tcpFlows, fk)
		b.flowMu.Unlock()
		r.Complete(true)
		return
	}

	// Dial target asynchronously so gVisor stack packet dispatch never stalls on slow connect().
	go func() {
		releaseSlot := true
		defer func() {
			if releaseSlot {
				b.activeTCPCount.Add(-1)
				b.flowMu.Lock()
				delete(b.tcpFlows, fk)
				b.flowMu.Unlock()
			}
		}()

		targetAddr, allowed := b.resolveForwardTarget("tcp", dstIP, id.LocalPort)
		if !allowed {
			r.Complete(true)
			return
		}
		dialTimeout := 250 * time.Millisecond
		if !strings.HasPrefix(targetAddr, "127.0.0.1:") && !strings.HasPrefix(targetAddr, "[::1]:") {
			dialTimeout = bridgeTCPDialDelay
		}
		hostConn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(b.ctx, "tcp", targetAddr)
		if err != nil {
			r.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, cErr := r.CreateEndpoint(&wq)
		if cErr != nil {
			_ = hostConn.Close()
			r.Complete(true)
			return
		}
		r.Complete(false)

		wgConn := gonet.NewTCPConn(&wq, ep)
		b.trackActiveConn(wgConn)
		b.trackActiveConn(hostConn)
		releaseSlot = false
		defer func() {
			b.untrackActiveConn(wgConn)
			b.untrackActiveConn(hostConn)
			b.activeTCPCount.Add(-1)
			b.flowMu.Lock()
			delete(b.tcpFlows, fk)
			b.flowMu.Unlock()
		}()
		bridgeBidirectional(b.ctx, wgConn, hostConn)
	}()
}

func (b *localServiceBridge) handleUDPForward(r *udp.ForwarderRequest) {
	id := r.ID()
	srcIP := tcpipAddrToNetip(id.RemoteAddress)
	dstIP := tcpipAddrToNetip(id.LocalAddress)
	fk := flowKey{
		proto:   uint8(header.UDPProtocolNumber),
		srcIP:   srcIP,
		dstIP:   dstIP,
		srcPort: id.RemotePort,
		dstPort: id.LocalPort,
	}

	if b.activeUDPCount.Add(1) > bridgeMaxUDPFlows {
		b.activeUDPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.udpFlows, fk)
		b.flowMu.Unlock()
		return
	}

	targetAddr, allowed := b.resolveForwardTarget("udp", dstIP, id.LocalPort)
	if !allowed {
		b.activeUDPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.udpFlows, fk)
		b.flowMu.Unlock()
		return
	}

	uAddr, uErr := net.ResolveUDPAddr("udp", targetAddr)
	if uErr != nil {
		b.activeUDPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.udpFlows, fk)
		b.flowMu.Unlock()
		return
	}
	network := "udp4"
	if uAddr.IP != nil && uAddr.IP.To4() == nil {
		network = "udp6"
	}
	hostConn, err := net.DialUDP(network, nil, uAddr)
	if err != nil {
		b.activeUDPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.udpFlows, fk)
		b.flowMu.Unlock()
		return
	}

	var wq waiter.Queue
	ep, tcErr := r.CreateEndpoint(&wq)
	if tcErr != nil {
		_ = hostConn.Close()
		b.activeUDPCount.Add(-1)
		b.flowMu.Lock()
		delete(b.udpFlows, fk)
		b.flowMu.Unlock()
		return
	}

	go func() {
		wgConn := gonet.NewUDPConn(&wq, ep)
		b.trackActiveConn(wgConn)
		b.trackActiveConn(hostConn)
		defer func() {
			b.untrackActiveConn(wgConn)
			b.untrackActiveConn(hostConn)
			b.activeUDPCount.Add(-1)
			b.flowMu.Lock()
			delete(b.udpFlows, fk)
			b.flowMu.Unlock()
		}()
		bridgeUDP(b.ctx, wgConn, hostConn)
	}()
}

func bridgeBidirectional(ctx context.Context, a, b net.Conn) {
	defer a.Close()
	defer b.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func bridgeUDP(ctx context.Context, wgConn net.Conn, hostConn *net.UDPConn) {
	defer wgConn.Close()
	defer hostConn.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = wgConn.Close()
			_ = hostConn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bufPtr := udpBridgeBufPool.Get().(*[]byte)
		defer udpBridgeBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = wgConn.SetReadDeadline(time.Now().Add(bridgeUDPIdleTTL))
			n, err := wgConn.Read(buf)
			if err != nil {
				return
			}
			if _, wErr := hostConn.Write(buf[:n]); wErr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		bufPtr := udpBridgeBufPool.Get().(*[]byte)
		defer udpBridgeBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			_ = hostConn.SetReadDeadline(time.Now().Add(bridgeUDPIdleTTL))
			n, err := hostConn.Read(buf)
			if err != nil {
				return
			}
			if _, wErr := wgConn.Write(buf[:n]); wErr != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func (b *localServiceBridge) Close() error {
	var err error
	b.once.Do(func() {
		b.cancel()
		b.closeMu.Lock()
		b.closed = true
		b.closeMu.Unlock()

		b.closeAllActiveConns()
		b.fwdEP.Close()
		b.fwdStack.Close()
		err = b.base.Close()
		b.pumpWG.Wait()
	})
	return err
}

func loopbackAddrForPort(dstIP netip.Addr, port uint16) string {
	if dstIP.Is6() && !dstIP.Is4In6() {
		return net.JoinHostPort("::1", fmt.Sprintf("%d", port))
	}
	return net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port))
}

func tcpipAddrToNetip(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

type l3l4Info struct {
	ipVersion uint8
	proto     uint8
	srcIP     netip.Addr
	dstIP     netip.Addr
	srcPort   uint16
	dstPort   uint16
	tcpFlags  uint8
}

// skipIPv6ExtHeaders walks RFC 8200 IPv6 extension headers (Hop-by-Hop=0, Routing=43,
// initial Fragment=44, ESP/AH=51, Destination Options=60) up to 8 headers deep.
// Non-initial fragments (fragment offset != 0) carry no L4 port header and return ok=false.
func skipIPv6ExtHeaders(pkt []byte) (proto uint8, l4Off int, ok bool) {
	if len(pkt) < 40 {
		return 0, 0, false
	}
	next := pkt[6]
	off := 40
	for depth := 0; depth < 8; depth++ {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(pkt) < off+8 {
				return 0, 0, false
			}
			hdrLen := (int(pkt[off+1]) + 1) * 8
			if len(pkt) < off+hdrLen {
				return 0, 0, false
			}
			next = pkt[off]
			off += hdrLen
		case 44: // Fragment Header (fixed 8 bytes)
			if len(pkt) < off+8 {
				return 0, 0, false
			}
			fragOff := binary.BigEndian.Uint16(pkt[off+2:off+4]) & 0xfff8
			if fragOff != 0 {
				return 0, 0, false
			}
			next = pkt[off]
			off += 8
		case 51: // Authentication Header (AH): length in 32-bit words minus 2
			if len(pkt) < off+8 {
				return 0, 0, false
			}
			hdrLen := (int(pkt[off+1]) + 2) * 4
			if hdrLen < 8 || len(pkt) < off+hdrLen {
				return 0, 0, false
			}
			next = pkt[off]
			off += hdrLen
		default:
			return next, off, true
		}
	}
	return 0, 0, false
}

func parseL3L4(pkt []byte) (l3l4Info, bool) {
	if len(pkt) < 20 {
		return l3l4Info{}, false
	}
	ver := pkt[0] >> 4
	var info l3l4Info
	info.ipVersion = ver
	var l4Off int
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return l3l4Info{}, false
		}
		info.proto = pkt[9]
		info.srcIP = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
		info.dstIP = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
		l4Off = ihl
	case 6:
		proto, off, ok := skipIPv6ExtHeaders(pkt)
		if !ok {
			return l3l4Info{}, false
		}
		info.proto = proto
		var src, dst [16]byte
		copy(src[:], pkt[8:24])
		copy(dst[:], pkt[24:40])
		info.srcIP = netip.AddrFrom16(src)
		info.dstIP = netip.AddrFrom16(dst)
		l4Off = off
	default:
		return l3l4Info{}, false
	}

	switch info.proto {
	case uint8(header.TCPProtocolNumber):
		if len(pkt) < l4Off+14 {
			return l3l4Info{}, false
		}
		info.srcPort = binary.BigEndian.Uint16(pkt[l4Off : l4Off+2])
		info.dstPort = binary.BigEndian.Uint16(pkt[l4Off+2 : l4Off+4])
		info.tcpFlags = pkt[l4Off+13]
	case uint8(header.UDPProtocolNumber):
		if len(pkt) < l4Off+4 {
			return l3l4Info{}, false
		}
		info.srcPort = binary.BigEndian.Uint16(pkt[l4Off : l4Off+2])
		info.dstPort = binary.BigEndian.Uint16(pkt[l4Off+2 : l4Off+4])
	}
	return info, true
}

// buildICMPv4EchoReply constructs an RFC 792 ICMPv4 Echo Reply for an inbound IPv4 Echo Request packet.
func buildICMPv4EchoReply(pkt []byte) ([]byte, bool) {
	if len(pkt) < 28 || (pkt[0]>>4) != 4 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 1 {
		return nil, false
	}
	if pkt[ihl] != 8 || pkt[ihl+1] != 0 { // Type 8 Code 0 = Echo Request
		return nil, false
	}
	reply := make([]byte, len(pkt))
	copy(reply, pkt)
	// Swap src and dst IPv4 addresses.
	copy(reply[12:16], pkt[16:20])
	copy(reply[16:20], pkt[12:16])
	// Reset TTL and recompute IPv4 header checksum.
	reply[8] = 64
	reply[10] = 0
	reply[11] = 0
	ipSum := internetChecksum(reply[:ihl])
	binary.BigEndian.PutUint16(reply[10:12], ipSum)
	// Change ICMP type to Echo Reply (0) and recompute ICMP checksum.
	reply[ihl] = 0
	reply[ihl+2] = 0
	reply[ihl+3] = 0
	icmpSum := internetChecksum(reply[ihl:])
	binary.BigEndian.PutUint16(reply[ihl+2:ihl+4], icmpSum)
	return reply, true
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
