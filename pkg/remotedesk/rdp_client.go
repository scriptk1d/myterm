/**
 * @file rdp_client.go
 * @brief Zero-CGO MS-RDPBCGR graphical RDP client & test server supporting NLA/CredSSP (NTLMv2), TLS (PROTOCOL_SSL),
 *        and Standard RDP Security (RSA/RC4), ASN.1 BER/PER MCS handshake, strict Windows 10/11/Server 16-set
 *        ConfirmActivePDU capability activation, multi-update/fragmented Fast-Path & Slow-Path streams,
 *        Interleaved RLE (8/15/16/24-bit), RDP 6.0 Planar (32-bit), and live step-by-step protocol logging.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

const (
	tpktVersion byte = 0x03

	x224ConnectionRequest byte = 0xE0
	x224ConnectionConfirm byte = 0xD0
	x224DataTPDU          byte = 0xF0

	rdpNegReqType     byte   = 0x01
	rdpNegRespType    byte   = 0x02
	rdpNegFailureType byte   = 0x03
	rdpProtoRDP       uint32 = 0x00000000
	rdpProtoSSL       uint32 = 0x00000001
	rdpProtoHybrid    uint32 = 0x00000002

	// RDP_NEG_FAILURE failureCodes
	rdpFailSSLRequired             uint32 = 0x00000001
	rdpFailSSLNotAllowed           uint32 = 0x00000002
	rdpFailSSLCertNotOnServer      uint32 = 0x00000003
	rdpFailInconsistentFlags       uint32 = 0x00000004
	rdpFailHybridRequired          uint32 = 0x00000005
	rdpFailSSLWithUserAuthRequired uint32 = 0x00000006

	// Slow-Path ShareControl PDU types (with TS_PROTOCOL_VERSION 0x0010)
	pduTypeDemandActive  uint16 = 0x0011
	pduTypeConfirmActive uint16 = 0x0013
	pduTypeDeactivateAll uint16 = 0x0016
	pduTypeData          uint16 = 0x0017

	// ShareDataHeader pduType2 values
	pduDataTypeUpdate      uint8 = 0x02 // PDUTYPE2_UPDATE
	pduDataTypeControl     uint8 = 0x14 // PDUTYPE2_CONTROL (20)
	pduDataTypeInput       uint8 = 0x1C // PDUTYPE2_INPUT (28)
	pduDataTypeSynchronize uint8 = 0x1F // PDUTYPE2_SYNCHRONIZE (31)
	pduDataTypeFontList    uint8 = 0x27 // PDUTYPE2_FONTLIST (39)
	pduDataTypeErrorInfo   uint8 = 0x2F // PDUTYPE2_SET_ERROR_INFO_PDU (47)

	pduUpdateOrders  uint16 = 0x0000
	pduUpdateBitmap  uint16 = 0x0001
	pduUpdatePalette uint16 = 0x0002

	// Input message types (MS-RDPBCGR 2.2.8.1.1.3.1.1)
	rdpInputSynchronize uint16 = 0x0000
	rdpInputScancode    uint16 = 0x0004
	rdpInputMouse       uint16 = 0x8001
)

// RDPConfig configures a zero-CGO RDP graphical remote desktop session.
type RDPConfig struct {
	SessionID          string
	URI                string
	Host               string
	Port               int
	Domain             string
	User               string
	Password           string
	SharedDir          string
	Width              int
	Height             int
	ColorDepth         int
	UseTLS             bool
	EnableNLA          bool
	InsecureSkipVerify bool
	CertSHA256         string
	AllowLegacyCredSSP bool
	ViewOnly           bool
	Dial               func(ctx context.Context, network, addr string) (net.Conn, error)
	OnLog              func(line string)
}

// RDPSession implements DesktopSession over MS-RDPBCGR (NLA/TLS/Standard Security + Fast-Path/Slow-Path RLE & Planar Bitmaps).
type RDPSession struct {
	id            string
	uri           string
	cfg           RDPConfig
	conn          net.Conn
	viewOnly      bool
	userID        uint16
	serverUserID  uint16
	ioChannel     uint16
	shareID       uint32
	colorDepth    int
	selectedProto uint32
	stdSec        *rdpStandardCipher
	plog          *ProtoLogBuffer

	// [MS-RDPECLIP] ("cliprdr") & [MS-RDPEFS] ("rdpdr" \\tsclient\myterm) static virtual channels
	cliprdrChID uint16
	rdpdrChID   uint16
	vcReasm     *vcReassembler
	clip        rdpCliprdrState
	drive       rdpdrDriveState

	writeMu sync.Mutex
	fbMu    sync.RWMutex
	fb      *image.RGBA
	width   int
	height  int
	palette [256][3]byte
	title   string
	seq     atomic.Uint64

	firstFrameLogged atomic.Bool

	// Fast-Path multi-fragment bitmap reassembly buffer
	fpFragCode uint8
	fpFragBuf  bytes.Buffer

	rxBytes     atomic.Uint64
	txBytes     atomic.Uint64
	rxPkts      atomic.Uint64
	txPkts      atomic.Uint64
	started     time.Time
	lastMouseX  atomic.Int32
	lastMouseY  atomic.Int32
	prevButtons atomic.Uint32

	stateMu   sync.RWMutex
	state     protocol.SessionState
	lastErr   error
	listeners []func(protocol.SessionState, error)

	psMu              sync.Mutex
	psBootstrapHook   func(psvtRoot string) error
	psLastBootAt      time.Time
	psSeq             atomic.Uint64
	disableAutoSSH    bool
	remoteSFTPVFS     protocol.VFSSession
	remoteSFTPChecked bool

	closeCh   chan struct{}
	closeOnce sync.Once
}

var _ DesktopSession = (*RDPSession)(nil)

func normalizeRDPEndpoint(rawHost string, rawPort int) (string, int) {
	host, port := protocol.SplitInlineHostPort(rawHost, rawPort)
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 3389
	}
	return host, port
}

func rdpProtoName(p uint32) string {
	switch p {
	case rdpProtoHybrid:
		return "PROTOCOL_HYBRID (TLS + CredSSP/NLA)"
	case rdpProtoSSL:
		return "PROTOCOL_SSL (TLS)"
	default:
		return "PROTOCOL_RDP (Standard Security)"
	}
}

func formatRDPNegFailure(code uint32) string {
	switch code {
	case rdpFailSSLRequired:
		return "SSL_REQUIRED_BY_SERVER"
	case rdpFailSSLNotAllowed:
		return "SSL_NOT_ALLOWED_BY_SERVER"
	case rdpFailSSLCertNotOnServer:
		return "SSL_CERT_NOT_ON_SERVER"
	case rdpFailInconsistentFlags:
		return "INCONSISTENT_FLAGS"
	case rdpFailHybridRequired:
		return "HYBRID_REQUIRED_BY_SERVER (NLA/CredSSP required)"
	case rdpFailSSLWithUserAuthRequired:
		return "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"
	default:
		return "UNKNOWN_NEG_FAILURE"
	}
}

func formatRDPErrorInfo(code uint32) string {
	switch code {
	case 0x00000001:
		return "ERRINFO_RPC_INITIATED_DISCONNECT (remote RPC/admin session disconnect)"
	case 0x00000002:
		return "ERRINFO_RPC_INITIATED_LOGOFF (remote session logged off)"
	case 0x00000003:
		return "ERRINFO_IDLE_TIMEOUT"
	case 0x00000004:
		return "ERRINFO_LOGON_TIMEOUT"
	case 0x00000005:
		return "ERRINFO_DISCONNECTED_BY_OTHERCONNECTION (another user took over this Windows session)"
	case 0x00000006:
		return "ERRINFO_OUT_OF_MEMORY"
	case 0x00000007:
		return "ERRINFO_SERVER_DENIED_CONNECTION"
	case 0x00000009:
		return "ERRINFO_SECURITY_INSUFFICIENT_PRIVILEGES (user lacks Remote Desktop Users permission)"
	case 0x0000000A:
		return "ERRINFO_SECURITY_FRESH_CREDENTIALS_REQUIRED"
	case 0x0000000B:
		return "ERRINFO_RPC_INITIATED_DISCONNECT_BYUSER"
	case 0x0000000C:
		return "ERRINFO_LOGOFF_BY_USER"
	case 0x00000102:
		return "ERRINFO_LICENSE_NO_LICENSE_SERVER"
	case 0x00000103:
		return "ERRINFO_LICENSE_NO_LICENSE"
	case 0x000010D1:
		return "ERRINFO_CONFIRMACTIVEPDU_TOO_SHORT"
	case 0x000010DA:
		return "ERRINFO_INVALID_CAPABILITY"
	default:
		return fmt.Sprintf("MS-RDPBCGR ErrorInfo 0x%08X", code)
	}
}

// DialRDP establishes an MS-RDPBCGR graphical session with automatic NLA/CredSSP -> TLS -> Standard RDP negotiation,
// standards-compliant ASN.1 BER/PER MCS & 16-capability Windows activation, and RLE/Planar Fast-Path bitmap decoding.
func DialRDP(ctx context.Context, cfg RDPConfig) (*RDPSession, error) {
	host, port := normalizeRDPEndpoint(cfg.Host, cfg.Port)
	cfg.Host = host
	cfg.Port = port
	if cfg.Width <= 0 {
		cfg.Width = 1280
	}
	if cfg.Height <= 0 {
		cfg.Height = 720
	}
	// RDP bitmap widths must be multiples of 4
	cfg.Width = (cfg.Width + 3) &^ 3
	if cfg.ColorDepth != 15 && cfg.ColorDepth != 16 && cfg.ColorDepth != 24 && cfg.ColorDepth != 32 {
		cfg.ColorDepth = 32
	}

	// Support "DOMAIN\user" pasted directly into Username
	if cfg.Domain == "" && strings.Contains(cfg.User, `\`) {
		parts := strings.SplitN(cfg.User, `\`, 2)
		cfg.Domain = parts[0]
		cfg.User = parts[1]
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	logKey := cfg.URI
	if logKey == "" {
		if cfg.User != "" {
			logKey = fmt.Sprintf("rdp://%s@%s", cfg.User, addr)
		} else {
			logKey = "rdp://" + addr
		}
	}
	plog := NewProtoLogBuffer(logKey, cfg.OnLog)
	plog.Logf("RDP: dialing %s (user=%q domain=%q %dx%d @ %dbpp tls=%v nla=%v)",
		addr, cfg.User, cfg.Domain, cfg.Width, cfg.Height, cfg.ColorDepth, cfg.UseTLS, cfg.EnableNLA)

	dialFn := cfg.Dial
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}

	// Determine initial security protocol bitmask
	reqProtos := rdpProtoRDP
	if cfg.UseTLS {
		if (cfg.EnableNLA || cfg.Password != "") && cfg.User != "" {
			reqProtos = rdpProtoHybrid | rdpProtoSSL | rdpProtoRDP
		} else {
			reqProtos = rdpProtoSSL | rdpProtoRDP
		}
	}

	conn, selectedProto, err := dialAndNegotiateX224(ctx, dialFn, addr, cfg, reqProtos, plog)
	if err != nil {
		plog.Logf("RDP ERROR: X.224 / security handshake failed: %v", err)
		return nil, err
	}

	// 3. MCS Connect-Initial (BER 0x7F 0x65 + T.124 PER GCC) -> MCS Connect-Response (0x7F 0x66)
	mcsCI := buildMCSConnectInitial(cfg.Width, cfg.Height, cfg.ColorDepth, selectedProto)
	plog.Logf("MCS: sending Connect-Initial (%d bytes, selectedProto=0x%X)", len(mcsCI), selectedProto)
	if _, err := conn.Write(wrapTPKT(wrapX224Data(mcsCI))); err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS Connect-Initial write failed: %v", err)
		return nil, fmt.Errorf("rdp mcs connect-initial write: %w", err)
	}
	mcsCR, _, err := readTPKT(conn, nil)
	if err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS Connect-Response read failed: %v", err)
		return nil, fmt.Errorf("rdp mcs connect-response read: %w", err)
	}
	secInfo, err := parseMCSConnectResponse(mcsCR)
	if err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS Connect-Response parse failed: %v", err)
		return nil, err
	}
	plog.Logf("MCS: received Connect-Response (ioChannel=%d encMethod=0x%X extraChannels=%v)",
		secInfo.ioChannel, secInfo.encMethod, secInfo.extraChannels)

	// 4. MCS ErectDomainRequest (0x04) & AttachUserRequest (0x28) -> AttachUserConfirm (0x2E)
	if _, err := conn.Write(wrapTPKT(wrapX224Data([]byte{0x04, 0x01, 0x00, 0x01, 0x00}))); err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS ErectDomainRequest failed: %v", err)
		return nil, err
	}
	if _, err := conn.Write(wrapTPKT(wrapX224Data([]byte{0x28}))); err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS AttachUserRequest failed: %v", err)
		return nil, err
	}
	aucPkt, _, err := readTPKT(conn, nil)
	if err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: MCS AttachUserConfirm read failed: %v", err)
		return nil, fmt.Errorf("rdp mcs attach-user-confirm: %w", err)
	}
	userID := parseAttachUserConfirm(aucPkt)
	ioChannel := secInfo.ioChannel

	// Join user channel, I/O global channel, and any SC_NET channels returned by the server
	var joinChannels []uint16
	seenCh := make(map[uint16]bool)
	for _, candidate := range append([]uint16{userID, ioChannel}, secInfo.extraChannels...) {
		if candidate > 0 && !seenCh[candidate] {
			seenCh[candidate] = true
			joinChannels = append(joinChannels, candidate)
		}
	}
	for _, chID := range joinChannels {
		var cj [5]byte
		cj[0] = 0x38 // ChannelJoinRequest
		binary.BigEndian.PutUint16(cj[1:3], userID-1001)
		binary.BigEndian.PutUint16(cj[3:5], chID)
		if _, err := conn.Write(wrapTPKT(wrapX224Data(cj[:]))); err != nil {
			_ = conn.Close()
			plog.Logf("RDP ERROR: ChannelJoinRequest(%d) write failed: %v", chID, err)
			return nil, err
		}
		if _, _, err := readTPKT(conn, nil); err != nil {
			_ = conn.Close()
			plog.Logf("RDP ERROR: ChannelJoinConfirm(%d) read failed: %v", chID, err)
			return nil, fmt.Errorf("rdp channel join %d confirm: %w", chID, err)
		}
	}
	plog.Logf("MCS: AttachUserConfirm userID=%d, joined channels %v", userID, joinChannels)

	// 5. Optional Standard RDP Security Exchange PDU (RSA clientRandom -> RC4 keys) when selectedProto == PROTOCOL_RDP
	var stdCipher *rdpStandardCipher
	if selectedProto == rdpProtoRDP && secInfo.encMethod != 0 {
		var secExch []byte
		stdCipher, secExch, err = setupRDPStandardSecurity(secInfo)
		if err != nil {
			_ = conn.Close()
			plog.Logf("RDP ERROR: Standard RSA/RC4 security setup failed: %v", err)
			return nil, fmt.Errorf("rdp standard security setup: %w", err)
		}
		if len(secExch) > 0 {
			if _, err := conn.Write(wrapTPKT(wrapX224Data(wrapMCSSendData(userID, ioChannel, secExch)))); err != nil {
				_ = conn.Close()
				plog.Logf("RDP ERROR: Security Exchange PDU write failed: %v", err)
				return nil, fmt.Errorf("rdp security exchange write: %w", err)
			}
			plog.Logf("Security: sent Standard RDP RSA/RC4 Security Exchange PDU (%d bytes)", len(secExch))
		}
	}

	// 6. Send Client Info PDU (TS_INFO_PACKET with Domain/User/Password & TS_EXTENDED_INFO_PACKET)
	rawInfoBody := buildRDPClientInfoBody(cfg.Domain, cfg.User, cfg.Password, cfg.ColorDepth)
	var framedInfo []byte
	if stdCipher != nil {
		framedInfo = stdCipher.WrapPDU(rdpSecInfoPkt, rawInfoBody)
	} else {
		framedInfo = make([]byte, 4+len(rawInfoBody))
		binary.LittleEndian.PutUint32(framedInfo[0:4], rdpSecInfoPkt)
		copy(framedInfo[4:], rawInfoBody)
	}
	if _, err := conn.Write(wrapTPKT(wrapX224Data(wrapMCSSendData(userID, ioChannel, framedInfo)))); err != nil {
		_ = conn.Close()
		plog.Logf("RDP ERROR: Client Info PDU write failed: %v", err)
		return nil, fmt.Errorf("rdp client info write: %w", err)
	}
	plog.Logf("RDP: sent Client Info PDU (%d bytes, autoLogon=%v), awaiting Licensing & DemandActivePDU...",
		len(framedInfo), cfg.Password != "")

	_ = conn.SetDeadline(time.Time{})

	protoTag := "RDP"
	switch selectedProto {
	case rdpProtoHybrid:
		protoTag = "RDP/NLA"
	case rdpProtoSSL:
		protoTag = "RDP/TLS"
	}
	title := fmt.Sprintf("%s %s:%d", protoTag, host, port)
	if cfg.User != "" {
		title = fmt.Sprintf("%s %s@%s:%d", protoTag, cfg.User, host, port)
	}

	sess := &RDPSession{
		id:            cfg.SessionID,
		uri:           cfg.URI,
		cfg:           cfg,
		conn:          conn,
		viewOnly:      cfg.ViewOnly,
		userID:        userID,
		serverUserID:  0x03EA,
		ioChannel:     ioChannel,
		shareID:       0x000103EA,
		colorDepth:    cfg.ColorDepth,
		selectedProto: selectedProto,
		stdSec:        stdCipher,
		plog:          plog,
		fb:            image.NewRGBA(image.Rect(0, 0, cfg.Width, cfg.Height)),
		width:         cfg.Width,
		height:        cfg.Height,
		title:         title,
		started:       time.Now(),
		state:         protocol.StateConnected,
		closeCh:       make(chan struct{}),
	}
	var clipCh, rdpdrCh uint16
	if len(secInfo.rawChannelIDs) >= 1 && secInfo.rawChannelIDs[0] >= 1001 {
		clipCh = secInfo.rawChannelIDs[0]
	}
	if len(secInfo.rawChannelIDs) >= 2 && secInfo.rawChannelIDs[1] >= 1001 {
		rdpdrCh = secInfo.rawChannelIDs[1]
	}
	sess.initVirtualChannels(host, cfg.SharedDir, clipCh, rdpdrCh)
	if clipCh != 0 || rdpdrCh != 0 {
		plog.Logf("MCS: bound virtual channels cliprdr=%d rdpdr=%d sharedDir=%q", clipCh, rdpdrCh, sess.SharedDriveDir())
	}
	go sess.readLoop()
	return sess, nil
}

func dialAndNegotiateX224(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	addr string,
	cfg RDPConfig,
	reqProtos uint32,
	plog *ProtoLogBuffer,
) (net.Conn, uint32, error) {
	tryOnce := func(protos uint32, includeNeg bool) (net.Conn, uint32, uint32, error) {
		rawConn, err := dialFn(ctx, "tcp", addr)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("rdp dial %s: %w", addr, err)
		}
		plog.Logf("TCP: connected to %s -> sending X.224 Connection Request (reqProtos=0x%X neg=%v)", addr, protos, includeNeg)
		if dl, ok := ctx.Deadline(); ok {
			_ = rawConn.SetDeadline(dl)
		} else {
			_ = rawConn.SetDeadline(time.Now().Add(15 * time.Second))
		}

		x224Req := buildX224ConnectionRequest(cfg.User, protos, includeNeg)
		if _, err := rawConn.Write(wrapTPKT(x224Req)); err != nil {
			_ = rawConn.Close()
			return nil, 0, 0, fmt.Errorf("rdp x224 request write: %w", err)
		}

		ccPayload, _, err := readTPKTInitialX224(rawConn)
		if err != nil {
			_ = rawConn.Close()
			return nil, 0, 0, fmt.Errorf("rdp x224 confirm read from %s: %w", addr, err)
		}
		if len(ccPayload) < 7 || (ccPayload[1]&0xF0) != x224ConnectionConfirm {
			_ = rawConn.Close()
			return nil, 0, 0, fmt.Errorf("rdp invalid x224 connection confirm")
		}
		var selectedProto uint32
		if len(ccPayload) >= 15 {
			switch ccPayload[7] {
			case rdpNegRespType:
				selectedProto = binary.LittleEndian.Uint32(ccPayload[11:15])
			case rdpNegFailureType:
				failCode := binary.LittleEndian.Uint32(ccPayload[11:15])
				_ = rawConn.Close()
				return nil, 0, failCode, nil
			}
		}
		return rawConn, selectedProto, 0, nil
	}

	rawConn, selectedProto, failCode, err := tryOnce(reqProtos, reqProtos != rdpProtoRDP)
	if err != nil {
		return nil, 0, err
	}
	if failCode != 0 {
		plog.Logf("X.224: server returned RDP_NEG_FAILURE (code=0x%08X), retrying fallback protocol...", failCode)
		switch failCode {
		case rdpFailSSLNotAllowed, rdpFailSSLCertNotOnServer, rdpFailInconsistentFlags:
			rawConn, selectedProto, failCode, err = tryOnce(rdpProtoRDP, false)
		case rdpFailSSLRequired, rdpFailSSLWithUserAuthRequired:
			rawConn, selectedProto, failCode, err = tryOnce(rdpProtoSSL, true)
		case rdpFailHybridRequired:
			if (reqProtos&rdpProtoHybrid) == 0 && cfg.User != "" {
				rawConn, selectedProto, failCode, err = tryOnce(rdpProtoHybrid|rdpProtoSSL, true)
			} else {
				return nil, 0, fmt.Errorf("rdp server %s requires Network Level Authentication (NLA/CredSSP): please provide valid username and password", addr)
			}
		}
		if err != nil {
			return nil, 0, err
		}
		if failCode != 0 {
			return nil, 0, fmt.Errorf("rdp server %s rejected security negotiation (RDP_NEG_FAILURE 0x%08X: %s)", addr, failCode, formatRDPNegFailure(failCode))
		}
	}
	plog.Logf("X.224: Connection Confirm selected %s", rdpProtoName(selectedProto))

	conn := rawConn
	if selectedProto == rdpProtoSSL || selectedProto == rdpProtoHybrid {
		serverName := cfg.Host
		if h, _, splitErr := net.SplitHostPort(serverName); splitErr == nil && h != "" {
			serverName = h
		}
		pinnedHex := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(cfg.CertSHA256), ":", ""))
		tlsCfg := &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: cfg.InsecureSkipVerify || pinnedHex != "",
			MinVersion:         tls.VersionTLS12,
		}
		if pinnedHex != "" {
			wantPin, decErr := hex.DecodeString(pinnedHex)
			if decErr != nil || len(wantPin) != sha256.Size {
				_ = rawConn.Close()
				return nil, 0, fmt.Errorf("rdp invalid cert_sha256 fingerprint %q", cfg.CertSHA256)
			}
			tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("rdp peer presented no TLS certificate")
				}
				got := sha256.Sum256(rawCerts[0])
				if subtle.ConstantTimeCompare(got[:], wantPin) != 1 {
					return fmt.Errorf("rdp peer certificate SHA-256 fingerprint %x does not match pinned %x", got, wantPin)
				}
				return nil
			}
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, 0, fmt.Errorf("rdp TLS handshake with %s: %w", addr, err)
		}
		st := tlsConn.ConnectionState()
		certCN := ""
		if len(st.PeerCertificates) > 0 {
			certCN = st.PeerCertificates[0].Subject.CommonName
		}
		plog.Logf("TLS: handshake established (version=0x%04X cipher=0x%04X certCN=%q)", st.Version, st.CipherSuite, certCN)
		if selectedProto == rdpProtoHybrid {
			if err := performCredSSPWithPolicy(tlsConn, cfg.Domain, cfg.User, cfg.Password, cfg.AllowLegacyCredSSP, plog); err != nil {
				_ = tlsConn.Close()
				return nil, 0, err
			}
		}
		conn = tlsConn
	}
	return conn, selectedProto, nil
}

func parseAttachUserConfirm(pkt []byte) uint16 {
	mcs := pkt
	if len(mcs) >= 3 && mcs[1] == x224DataTPDU {
		mcs = mcs[3:]
	}
	// PER AttachUserConfirm: [0x2E, result(0), initiatorHi, initiatorLo]
	if len(mcs) >= 4 && (mcs[0]>>2) == 11 { // 0x2E >> 2 == 11
		return 1001 + binary.BigEndian.Uint16(mcs[2:4])
	}
	if len(pkt) >= 7 {
		return 1001 + binary.BigEndian.Uint16(pkt[len(pkt)-2:])
	}
	return 1007
}

func wrapTPKT(payload []byte) []byte {
	total := 4 + len(payload)
	out := make([]byte, total)
	out[0] = tpktVersion
	out[1] = 0x00
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	copy(out[4:], payload)
	return out
}

func wrapX224Data(payload []byte) []byte {
	out := make([]byte, 3+len(payload))
	out[0] = 0x02
	out[1] = x224DataTPDU
	out[2] = 0x80 // EOT
	copy(out[3:], payload)
	return out
}

func wrapMCSSendData(initiator, channelID uint16, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x64) // SendDataRequest
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], initiator-1001)
	binary.BigEndian.PutUint16(hdr[2:4], channelID)
	buf.Write(hdr[:])
	buf.WriteByte(0x70) // dataPriority high + segmentation begin|end
	if len(payload) < 128 {
		buf.WriteByte(byte(len(payload)))
	} else {
		l := uint16(len(payload)) | 0x8000
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], l)
		buf.Write(lb[:])
	}
	buf.Write(payload)
	return buf.Bytes()
}

func readTPKTInitialX224(r io.Reader) (payload []byte, rawLen int, err error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, 0, err
	}
	if first[0] == 'H' {
		var peek [7]byte
		_, _ = io.ReadFull(r, peek[:])
		if strings.HasPrefix("H"+string(peek[:]), "HTTP/") {
			return nil, 0, fmt.Errorf("rdp received HTTP response instead of TPKT handshake (port blocked or intercepted by HTTP proxy)")
		}
		return nil, 0, fmt.Errorf("rdp unexpected initial byte 0x%02X", first[0])
	}
	if first[0] != tpktVersion {
		return nil, 0, fmt.Errorf("rdp expected TPKT version 3, got 0x%02X", first[0])
	}
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	if totalLen < 4 || totalLen > 16*1024*1024 {
		return nil, 0, fmt.Errorf("rdp invalid tpkt length %d", totalLen)
	}
	body := make([]byte, totalLen-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, 0, err
	}
	return body, totalLen, nil
}

func readTPKT(r io.Reader, stdSec *rdpStandardCipher) (payload []byte, rawLen int, err error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, 0, err
	}
	if first[0] == tpktVersion {
		var hdr [3]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, 0, err
		}
		totalLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		if totalLen < 4 || totalLen > 16*1024*1024 {
			return nil, 0, fmt.Errorf("rdp invalid tpkt length %d", totalLen)
		}
		body := make([]byte, totalLen-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, 0, err
		}
		return body, totalLen, nil
	}

	// Fast-Path Output Header (MS-RDPBCGR §2.2.9.1.2.1): action == (first[0] & 0x03) == 0x00
	fpFlags := (first[0] >> 6) & 0x03
	var b2 [1]byte
	if _, err := io.ReadFull(r, b2[:]); err != nil {
		return nil, 0, err
	}
	fpLen := int(b2[0])
	hdrBytes := 2
	if fpLen&0x80 != 0 {
		var b3 [1]byte
		if _, err := io.ReadFull(r, b3[:]); err != nil {
			return nil, 0, err
		}
		fpLen = ((fpLen & 0x7F) << 8) | int(b3[0])
		hdrBytes = 3
	}
	if fpLen < hdrBytes || fpLen > 16*1024*1024 {
		return nil, 0, fmt.Errorf("rdp invalid fastpath length %d", fpLen)
	}
	rest := make([]byte, fpLen-hdrBytes)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, 0, err
	}
	// Decrypt Fast-Path payload if FASTPATH_OUTPUT_ENCRYPTED (0x2) is set under Standard RDP Security
	if (fpFlags&0x02) != 0 && len(rest) >= 8 {
		cipherBody := rest[8:]
		if stdSec != nil && stdSec.decRC4 != nil {
			if stdSec.decCount == 4096 {
				stdSec.curDecKey, stdSec.decRC4 = stdSec.rotateKey(stdSec.initDecKey, stdSec.curDecKey)
				stdSec.decCount = 0
			}
			plain := make([]byte, len(cipherBody))
			stdSec.decRC4.XORKeyStream(plain, cipherBody)
			stdSec.decCount++
			rest = plain
		} else {
			rest = cipherBody
		}
	}
	// Prefix with sentinel 0xFF so readLoop dispatches Fast-Path Update stream
	out := make([]byte, 2+len(rest))
	out[0] = 0xFF
	out[1] = first[0]
	copy(out[2:], rest)
	return out, fpLen, nil
}

func buildX224ConnectionRequest(user string, reqProtocols uint32, includeNeg bool) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00}) // DST-REF, SRC-REF, CLASS 0
	if u := strings.TrimSpace(user); u != "" {
		// Strip domain prefix in mstshash cookie and cap to 9 ASCII chars per MS-RDPBCGR §2.2.1.1
		if bs := strings.LastIndex(u, `\`); bs >= 0 {
			u = u[bs+1:]
		}
		if len(u) > 9 {
			u = u[:9]
		}
		body.WriteString("Cookie: mstshash=" + u + "\r\n")
	}
	if includeNeg {
		var neg [8]byte
		neg[0] = rdpNegReqType
		neg[1] = 0x00
		binary.LittleEndian.PutUint16(neg[2:4], 8)
		binary.LittleEndian.PutUint32(neg[4:8], reqProtocols)
		body.Write(neg[:])
	}

	out := make([]byte, 2+body.Len())
	out[0] = byte(1 + body.Len()) // LI
	out[1] = x224ConnectionRequest
	copy(out[2:], body.Bytes())
	return out
}

func encodeBERLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n <= 0xFF {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func encodeBERInt(v int) []byte {
	var val []byte
	switch {
	case v >= 0 && v <= 0x7F:
		val = []byte{byte(v)}
	case v >= 0x80 && v <= 0xFF:
		val = []byte{0x00, byte(v)}
	case v >= 0x100 && v <= 0x7FFF:
		val = []byte{byte(v >> 8), byte(v)}
	default:
		val = []byte{0x00, byte(v >> 8), byte(v)}
	}
	out := make([]byte, 2+len(val))
	out[0] = 0x02 // INTEGER
	out[1] = byte(len(val))
	copy(out[2:], val)
	return out
}

func encodeMCSDomainParams(maxCh, maxUsers, maxTokens, numPrio, minThru, maxHgt, maxPDUSize, protoVer int) []byte {
	var seq bytes.Buffer
	seq.Write(encodeBERInt(maxCh))
	seq.Write(encodeBERInt(maxUsers))
	seq.Write(encodeBERInt(maxTokens))
	seq.Write(encodeBERInt(numPrio))
	seq.Write(encodeBERInt(minThru))
	seq.Write(encodeBERInt(maxHgt))
	seq.Write(encodeBERInt(maxPDUSize))
	seq.Write(encodeBERInt(protoVer))

	var out bytes.Buffer
	out.WriteByte(0x30) // SEQUENCE
	out.Write(encodeBERLen(seq.Len()))
	out.Write(seq.Bytes())
	return out.Bytes()
}

func encodePERLen16(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(n)|0x8000)
	return b[:]
}

// buildMCSConnectInitial constructs a standards-compliant ASN.1 BER Connect-Initial (0x7F 0x65)
// wrapping an ITU-T T.124 PER GCC ConferenceCreateRequest + MS-RDPBCGR §2.2.1.3 CS_CORE, CS_SECURITY, CS_NET, and CS_CLUSTER.
func buildMCSConnectInitial(width, height, depth int, selectedProto uint32) []byte {
	if depth <= 0 {
		depth = 32
	}
	var gccBlocks bytes.Buffer

	// 1. CS_CORE (0xC001, 216 bytes — exact MS-RDPBCGR §2.2.1.3.2 layout)
	var core [216]byte
	binary.LittleEndian.PutUint16(core[0:2], 0xC001)
	binary.LittleEndian.PutUint16(core[2:4], uint16(len(core)))
	binary.LittleEndian.PutUint32(core[4:8], 0x00080004) // RDP 5.0–8.1+
	binary.LittleEndian.PutUint16(core[8:10], uint16(width))
	binary.LittleEndian.PutUint16(core[10:12], uint16(height))
	binary.LittleEndian.PutUint16(core[12:14], 0xCA01)      // RNS_UD_COLOR_8BPP
	binary.LittleEndian.PutUint16(core[14:16], 0xAA03)      // RNS_UD_SAS_DEL
	binary.LittleEndian.PutUint32(core[16:20], 0x00000409)  // US English keyboard
	binary.LittleEndian.PutUint32(core[20:24], 3790)        // clientBuild
	copy(core[24:56], utf16LEFixed("MYTERM", 32))           // clientName (32 bytes)
	binary.LittleEndian.PutUint32(core[56:60], 4)           // keyboardType: IBM 101/102
	binary.LittleEndian.PutUint32(core[60:64], 0)           // keyboardSubType
	binary.LittleEndian.PutUint32(core[64:68], 12)          // keyboardFunctionKey
	// core[68:132] = imeFileName (64 zero bytes)
	binary.LittleEndian.PutUint16(core[132:134], 0xCA01) // postBeta2ColorDepth
	binary.LittleEndian.PutUint16(core[134:136], 1)      // clientProductId
	binary.LittleEndian.PutUint32(core[136:140], 0)      // serialNumber

	highColor := uint16(0x0018) // HIGH_COLOR_24BPP (max valid value in highColorDepth!)
	if depth == 16 {
		highColor = 0x0010
	} else if depth == 15 {
		highColor = 0x000F
	}
	binary.LittleEndian.PutUint16(core[140:142], highColor)
	binary.LittleEndian.PutUint16(core[142:144], 0x000F) // supportedColorDepths: 24|16|15|32 bpp

	earlyFlags := uint16(0x0001 | 0x0020) // SUPPORT_ERRINFO_PDU | VALID_CONNECTION_TYPE
	if depth >= 32 {
		earlyFlags |= 0x0002 // RNS_UD_CS_WANT_32BPP_SESSION
	}
	binary.LittleEndian.PutUint16(core[144:146], earlyFlags)
	// core[146:210] = clientDigProductId (64 zero bytes)
	core[210] = 0x06 // CONNECTION_TYPE_LAN
	core[211] = 0x00
	binary.LittleEndian.PutUint32(core[212:216], selectedProto) // serverSelectedProtocol (MUST match RDP_NEG_RSP!)
	gccBlocks.Write(core[:])

	// 2. CS_SECURITY (0xC002, 12 bytes)
	var sec [12]byte
	binary.LittleEndian.PutUint16(sec[0:2], 0xC002)
	binary.LittleEndian.PutUint16(sec[2:4], 12)
	binary.LittleEndian.PutUint32(sec[4:8], 0x00000003) // 40BIT | 128BIT encryption supported
	gccBlocks.Write(sec[:])

	// 3. CS_NET (0xC003, 32 bytes: 2 static virtual channels -> "cliprdr" [MS-RDPECLIP] & "rdpdr" [MS-RDPEFS])
	var netBlk [32]byte
	binary.LittleEndian.PutUint16(netBlk[0:2], 0xC003)
	binary.LittleEndian.PutUint16(netBlk[2:4], uint16(len(netBlk)))
	binary.LittleEndian.PutUint32(netBlk[4:8], 2) // channelCount = 2
	copy(netBlk[8:16], "cliprdr\x00")
	binary.LittleEndian.PutUint32(netBlk[16:20], vcOptInitialized|vcOptEncryptRDP|vcOptCompressRDP|vcOptShowProtocol)
	copy(netBlk[20:28], "rdpdr\x00\x00\x00")
	binary.LittleEndian.PutUint32(netBlk[28:32], vcOptInitialized|vcOptCompressRDP)
	gccBlocks.Write(netBlk[:])

	// 4. CS_CLUSTER (0xC004, 12 bytes)
	var cluster [12]byte
	binary.LittleEndian.PutUint16(cluster[0:2], 0xC004)
	binary.LittleEndian.PutUint16(cluster[2:4], 12)
	binary.LittleEndian.PutUint32(cluster[4:8], 0x0000000D)
	gccBlocks.Write(cluster[:])

	// Wrap gccBlocks in ITU-T T.124 PER ConnectData + ConferenceCreateRequest ("Duca")
	blocksLenBytes := encodePERLen16(gccBlocks.Len())
	var connectPDU bytes.Buffer
	connectPDU.Write([]byte{0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xC0, 0x00})
	connectPDU.WriteString("Duca")
	connectPDU.Write(blocksLenBytes)
	connectPDU.Write(gccBlocks.Bytes())

	var gccUserData bytes.Buffer
	gccUserData.Write([]byte{0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01}) // T.124 OID 0.0.20.124.0.1
	gccUserData.Write(encodePERLen16(connectPDU.Len()))
	gccUserData.Write(connectPDU.Bytes())

	// Assemble ASN.1 BER Connect-Initial (APPLICATION 101 = 0x7F 0x65)
	var ciBody bytes.Buffer
	ciBody.Write([]byte{0x04, 0x01, 0x01}) // callingDomainSelector = 1
	ciBody.Write([]byte{0x04, 0x01, 0x01}) // calledDomainSelector = 1
	ciBody.Write([]byte{0x01, 0x01, 0xFF}) // upwardFlag = TRUE
	ciBody.Write(encodeMCSDomainParams(34, 2, 0, 1, 0, 1, 0xFFFF, 2))
	ciBody.Write(encodeMCSDomainParams(1, 1, 1, 1, 0, 1, 0x0420, 2))
	ciBody.Write(encodeMCSDomainParams(0xFFFF, 0xFC17, 0xFFFF, 1, 0, 1, 0xFFFF, 2))
	ciBody.WriteByte(0x04) // OCTET STRING userData
	ciBody.Write(encodeBERLen(gccUserData.Len()))
	ciBody.Write(gccUserData.Bytes())

	var ber bytes.Buffer
	ber.Write([]byte{0x7F, 0x65})
	ber.Write(encodeBERLen(ciBody.Len()))
	ber.Write(ciBody.Bytes())
	return ber.Bytes()
}

func utf16LEFixed(s string, byteLen int) []byte {
	out := make([]byte, byteLen)
	u := utf16LEBytes(s)
	if len(u) > byteLen-2 {
		u = u[:byteLen-2]
	}
	copy(out, u)
	return out
}

func utf16LEBytes(s string) []byte {
	var buf bytes.Buffer
	for _, r := range s {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(r))
		buf.Write(b[:])
	}
	return buf.Bytes()
}

// buildRDPClientInfoBody builds TS_INFO_PACKET + TS_EXTENDED_INFO_PACKET (without the 4-byte Basic Security Header)
// strictly conforming to MS-RDPBCGR §2.2.1.11.1.1 & §2.2.1.11.1.1.1.
func buildRDPClientInfoBody(domain, user, pass string, colorDepth int) []byte {
	domU := utf16LEBytes(domain)
	usrU := utf16LEBytes(user)
	pwdU := utf16LEBytes(pass)

	// Flags: INFO_MOUSE(0x01) | INFO_DISABLECTRLALTDEL(0x02) | INFO_UNICODE(0x10) |
	//        INFO_MAXIMIZESHELL(0x20) | INFO_LOGONNOTIFY(0x40) | INFO_ENABLEWINDOWSKEY(0x100) | INFO_LOGONERRORS(0x010000)
	flags := uint32(0x00010173)
	if pass != "" {
		flags |= 0x00000008 // INFO_AUTOLOGON
	}

	var pkt bytes.Buffer
	var meta [18]byte
	binary.LittleEndian.PutUint32(meta[0:4], 0) // CodePage
	binary.LittleEndian.PutUint32(meta[4:8], flags)
	binary.LittleEndian.PutUint16(meta[8:10], uint16(len(domU)))
	binary.LittleEndian.PutUint16(meta[10:12], uint16(len(usrU)))
	binary.LittleEndian.PutUint16(meta[12:14], uint16(len(pwdU)))
	binary.LittleEndian.PutUint16(meta[14:16], 0) // cbAlternateShell
	binary.LittleEndian.PutUint16(meta[16:18], 0) // cbWorkingDir
	pkt.Write(meta[:])
	pkt.Write(domU)
	pkt.Write([]byte{0, 0})
	pkt.Write(usrU)
	pkt.Write([]byte{0, 0})
	pkt.Write(pwdU)
	pkt.Write([]byte{0, 0})
	pkt.Write([]byte{0, 0}) // AlternateShell null
	pkt.Write([]byte{0, 0}) // WorkingDir null

	// TS_EXTENDED_INFO_PACKET (MS-RDPBCGR §2.2.1.11.1.1.1)
	addrU := append(utf16LEBytes("127.0.0.1"), 0, 0)
	// Canonical 60-byte mstscax.dll path required by Windows RDS/TermService parsers
	dirU := append(utf16LEBytes(`C:\WINNT\System32\mstscax.dll`), 0, 0)
	var extHdr [4]byte
	binary.LittleEndian.PutUint16(extHdr[0:2], 0x0002) // AF_INET
	binary.LittleEndian.PutUint16(extHdr[2:4], uint16(len(addrU)))
	pkt.Write(extHdr[:])
	pkt.Write(addrU)
	var dirLen [2]byte
	binary.LittleEndian.PutUint16(dirLen[:], uint16(len(dirU)))
	pkt.Write(dirLen[:])
	pkt.Write(dirU)

	// clientTimeZone (172 bytes) + clientSessionId (4 bytes) + performanceFlags (4 bytes) + cbAutoReconnectCookie (2 bytes)
	var tzAndPerf [182]byte
	copy(tzAndPerf[4:68], utf16LEFixed("UTC", 64))    // StandardName
	copy(tzAndPerf[88:152], utf16LEFixed("UTC", 64))  // DaylightName
	perfFlags := uint32(0x00000001 | 0x00000080)      // PERF_DISABLE_WALLPAPER | PERF_ENABLE_FONT_SMOOTHING
	_ = colorDepth
	binary.LittleEndian.PutUint32(tzAndPerf[176:180], perfFlags)
	// tzAndPerf[180:182] = cbAutoReconnectCookie = 0
	pkt.Write(tzAndPerf[:])

	return pkt.Bytes()
}

func (s *RDPSession) writeChannelPayload(channelID uint16, extraSecFlags uint32, plain []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	wrapped := plain
	if s.stdSec != nil {
		wrapped = s.stdSec.WrapPDU(extraSecFlags, plain)
	} else if extraSecFlags != 0 {
		wrapped = make([]byte, 4+len(plain))
		binary.LittleEndian.PutUint32(wrapped[0:4], extraSecFlags)
		copy(wrapped[4:], plain)
	}
	wire := wrapTPKT(wrapX224Data(wrapMCSSendData(s.userID, channelID, wrapped)))
	n, err := s.conn.Write(wire)
	if n > 0 {
		s.txBytes.Add(uint64(n))
		s.txPkts.Add(1)
	}
	return err
}

func (s *RDPSession) writeMCSPayload(pdu []byte) error {
	return s.writeChannelPayload(s.ioChannel, 0, pdu)
}

func (s *RDPSession) markFrameUpdated() {
	seq := s.seq.Add(1)
	if seq == 1 || s.firstFrameLogged.CompareAndSwap(false, true) {
		s.fbMu.RLock()
		w, h, bpp := s.width, s.height, s.colorDepth
		s.fbMu.RUnlock()
		s.plog.Logf("Framebuffer: first graphical frame decoded (%dx%d @ %dbpp)", w, h, bpp)
	}
}

func (s *RDPSession) readLoop() {
	var loopErr error
	defer func() { s.closeWithError(loopErr) }()
	for {
		pkt, n, err := readTPKT(s.conn, s.stdSec)
		if err != nil {
			if err != io.EOF {
				loopErr = err
			}
			return
		}
		s.rxBytes.Add(uint64(n))
		s.rxPkts.Add(1)

		// Check Fast-Path sentinel (0xFF)
		if len(pkt) >= 3 && pkt[0] == 0xFF {
			s.handleFastPathStream(pkt[2:])
			continue
		}

		// Strip X.224 Data header (3 bytes) + MCS PDU
		if len(pkt) < 4 || pkt[1] != x224DataTPDU {
			continue
		}
		mcs := pkt[3:]
		if len(mcs) == 0 {
			continue
		}
		// DisconnectProviderUltimatum (0x20 | reason -> mcs[0]>>2 == 8)
		if (mcs[0] >> 2) == 8 {
			s.stateMu.RLock()
			priorErr := s.lastErr
			s.stateMu.RUnlock()
			if priorErr != nil {
				loopErr = priorErr
			} else {
				loopErr = fmt.Errorf("rdp server sent MCS DisconnectProviderUltimatum (0x%02X, rxPkts=%d)", mcs[0], s.rxPkts.Load())
			}
			return
		}
		// SendDataIndication = 26 (0x68 >> 2)
		if len(mcs) < 7 || (mcs[0]>>2) != 26 {
			continue
		}
		mcsChannelID := binary.BigEndian.Uint16(mcs[3:5])
		off := 6
		if mcs[off]&0x80 != 0 {
			off += 2
		} else {
			off++
		}
		if off >= len(mcs) {
			continue
		}
		// Static Virtual Channels (cliprdr / rdpdr) NEVER carry MS-RDPELE Licensing PDUs!
		// Under TLS / NLA (s.stdSec == nil), MCS payload IS the raw CHANNEL_PDU_HEADER ([length(4)][flags(4)][data]);
		// checking rdpSecLicensePkt (0x0080) on CHANNEL_PDU_HEADER.length would falsely hijack any VC packet whose totalLen has bit 0x80 set!
		if mcsChannelID != 0 && (mcsChannelID == s.cliprdrChID || mcsChannelID == s.rdpdrChID) && s.vcReasm != nil {
			vcPayload := mcs[off:]
			if s.stdSec != nil {
				_, vcPayload = s.stdSec.UnwrapServerPDU(vcPayload)
			}
			if fullVC, complete := s.vcReasm.feed(mcsChannelID, vcPayload); complete {
				if mcsChannelID == s.cliprdrChID {
					s.handleCliprdrChannelPDU(fullVC)
				} else {
					s.handleRdpdrChannelPDU(fullVC)
				}
			}
			continue
		}
		secFlags, pdu := s.stdSec.UnwrapServerPDU(mcs[off:])
		if mcsChannelID == s.ioChannel && (secFlags&rdpSecLicensePkt) != 0 {
			s.handleLicensingPDU(pdu)
			continue
		}
		s.handleSlowPathPDU(pdu)
	}
}

func (s *RDPSession) sendLicensePayload(licBody []byte) {
	_ = s.writeChannelPayload(s.ioChannel, rdpSecLicensePkt, licBody)
}

// handleLicensingPDU implements MS-RDPELE §2.2.2.2 CLIENT_NEW_LICENSE_REQUEST (0x13) and
// CLIENT_PLATFORM_CHALLENGE_RESPONSE (0x15) for Windows Server RDS, Windows 10/11, and Linux xrdp licensing handshakes.
func (s *RDPSession) handleLicensingPDU(pdu []byte) {
	if len(pdu) < 4 {
		return
	}
	msgType := pdu[0]
	verFlags := pdu[1] & 0x0F
	if verFlags == 0 {
		verFlags = 0x03
	}

	switch msgType {
	case 0x01: // SERVER_LICENSE_REQUEST
		s.plog.Logf("Licensing: received SERVER_LICENSE_REQUEST (0x01, %d bytes) -> sending NEW_LICENSE_REQUEST", len(pdu))
		if len(pdu) < 36 {
			return
		}
		serverRandom := pdu[4:36]
		pos := 36
		if pos+8 <= len(pdu) {
			pos += 4
			cbComp := uint64(binary.LittleEndian.Uint32(pdu[pos : pos+4]))
			pos += 4
			if cbComp > uint64(len(pdu)-pos) {
				return
			}
			pos += int(cbComp)
		}
		if pos+4 <= len(pdu) {
			cbProd := uint64(binary.LittleEndian.Uint32(pdu[pos : pos+4]))
			pos += 4
			if cbProd > uint64(len(pdu)-pos) {
				return
			}
			pos += int(cbProd)
		}
		if pos+4 <= len(pdu) {
			kLen := int(binary.LittleEndian.Uint16(pdu[pos+2 : pos+4]))
			pos += 4
			if kLen > len(pdu)-pos {
				return
			}
			pos += kLen
		}
		var certInfo rdpServerSecurityInfo
		if pos+4 <= len(pdu) {
			cLen := int(binary.LittleEndian.Uint16(pdu[pos+2 : pos+4]))
			pos += 4
			if cLen > 0 && pos+cLen <= len(pdu) {
				_ = parseRDPServerCertificate(pdu[pos:pos+cLen], &certInfo)
			}
		}

		var clientRandom [32]byte
		var preMaster [48]byte
		if _, err := rand.Read(clientRandom[:]); err != nil {
			s.plog.Logf("Licensing: CSPRNG failure for clientRandom: %v", err)
			return
		}
		if _, err := rand.Read(preMaster[:]); err != nil {
			s.plog.Logf("Licensing: CSPRNG failure for preMaster: %v", err)
			return
		}
		_ = serverRandom

		var encPreMaster []byte
		if len(certInfo.rsaModulusLE) > 0 && certInfo.rsaPubExp != 0 {
			encPreMaster = rsaEncryptLittleEndian(preMaster[:], &certInfo)
		} else {
			encPreMaster = make([]byte, 64)
		}

		userASCII := []byte("Administrator\x00")
		machASCII := []byte("MYTERM\x00")

		var body bytes.Buffer
		body.Write([]byte{0x13, verFlags, 0, 0}) // NEW_LICENSE_REQUEST (0x13)
		var hdr8 [8]byte
		binary.LittleEndian.PutUint32(hdr8[0:4], 0x00000001) // KEY_EXCHANGE_ALG_RSA
		binary.LittleEndian.PutUint32(hdr8[4:8], 0x04000100) // PlatformId
		body.Write(hdr8[:])
		body.Write(clientRandom[:])

		writeBlob := func(blobType uint16, data []byte) {
			var bh [4]byte
			binary.LittleEndian.PutUint16(bh[0:2], blobType)
			binary.LittleEndian.PutUint16(bh[2:4], uint16(len(data)))
			body.Write(bh[:])
			body.Write(data)
		}
		writeBlob(0x0002, encPreMaster) // BB_RANDOM_BLOB
		writeBlob(0x000F, userASCII)    // BB_CLIENT_USER_NAME_BLOB
		writeBlob(0x0010, machASCII)    // BB_CLIENT_MACHINE_NAME_BLOB

		out := body.Bytes()
		binary.LittleEndian.PutUint16(out[2:4], uint16(len(out)))
		s.sendLicensePayload(out)

	case 0x02: // SERVER_PLATFORM_CHALLENGE
		s.plog.Logf("Licensing: received SERVER_PLATFORM_CHALLENGE (0x02) -> sending PLATFORM_CHALLENGE_RESPONSE")
		var resp bytes.Buffer
		resp.Write([]byte{0x15, verFlags, 0, 0}) // PLATFORM_CHALLENGE_RESPONSE
		var bHdr [4]byte
		resp.Write(bHdr[:])
		resp.Write(bHdr[:])
		var mac16 [16]byte
		resp.Write(mac16[:])
		out := resp.Bytes()
		binary.LittleEndian.PutUint16(out[2:4], uint16(len(out)))
		s.sendLicensePayload(out)

	case 0x03, 0x04: // SERVER_NEW_LICENSE / SERVER_UPGRADE_LICENSE
		s.plog.Logf("Licensing: received license grant PDU (type=0x%02X)", msgType)

	case 0xFF: // ERROR_ALERT (typically STATUS_VALID_CLIENT = 0x00000007, ST_NO_TRANSITION = 0x00000002)
		if len(pdu) >= 12 {
			errCode := binary.LittleEndian.Uint32(pdu[4:8])
			trans := binary.LittleEndian.Uint32(pdu[8:12])
			s.plog.Logf("Licensing: received ERROR_ALERT (status=0x%08X transition=0x%08X)", errCode, trans)
		} else {
			s.plog.Logf("Licensing: received ERROR_ALERT (0xFF)")
		}
	}
}

func (s *RDPSession) handleSlowPathPDU(pdu []byte) {
	if len(pdu) < 6 {
		return
	}
	pduType := binary.LittleEndian.Uint16(pdu[2:4])
	switch pduType & 0x000F {
	case pduTypeDemandActive & 0x000F:
		s.serverUserID = binary.LittleEndian.Uint16(pdu[4:6])
		if s.serverUserID == 0 {
			s.serverUserID = 0x03EA
		}
		if len(pdu) >= 10 {
			s.shareID = binary.LittleEndian.Uint32(pdu[6:10])
		}
		s.syncServerDesktopCaps(pdu)
		s.fbMu.RLock()
		w, h, bpp := s.width, s.height, s.colorDepth
		s.fbMu.RUnlock()
		s.plog.Logf("SlowPath: received DemandActivePDU (shareID=0x%08X originator=0x%04X desktop=%dx%d@%dbpp)",
			s.shareID, s.serverUserID, w, h, bpp)
		s.sendConfirmActiveSequence()

	case pduTypeDeactivateAll & 0x000F:
		s.plog.Logf("SlowPath: received DeactivateAllPDU (awaiting re-activation DemandActivePDU)")

	case pduTypeData & 0x000F:
		if len(pdu) < 18 {
			return
		}
		pduType2 := pdu[14]
		switch pduType2 {
		case pduDataTypeUpdate:
			if len(pdu) < 20 {
				return
			}
			updType := binary.LittleEndian.Uint16(pdu[18:20])
			switch updType {
			case pduUpdateBitmap:
				if len(pdu) >= 22 {
					s.decodeBitmapRectangles(pdu[20:])
				}
			case pduUpdatePalette:
				if len(pdu) >= 24 {
					s.decodePaletteUpdate(pdu[20:])
				}
			}
		case pduDataTypeErrorInfo:
			if len(pdu) >= 22 {
				errInfo := binary.LittleEndian.Uint32(pdu[18:22])
				if errInfo != 0 {
					desc := formatRDPErrorInfo(errInfo)
					s.plog.Logf("SlowPath: server sent SetErrorInfoPDU: %s", desc)
					s.stateMu.Lock()
					s.lastErr = fmt.Errorf("rdp server disconnect: %s", desc)
					s.stateMu.Unlock()
				}
			}
		}
	}
}

// syncServerDesktopCaps inspects CAPSTYPE_BITMAP (0x0002) inside DemandActivePDU so if the server overrides
// desktop dimensions or bpp, our RGBA framebuffer matches seamlessly.
func (s *RDPSession) syncServerDesktopCaps(pdu []byte) {
	if len(pdu) < 18 {
		return
	}
	srcDescLen := int(binary.LittleEndian.Uint16(pdu[10:12]))
	pos := 14 + srcDescLen
	if pos+4 > len(pdu) {
		return
	}
	numCaps := int(binary.LittleEndian.Uint16(pdu[pos : pos+2]))
	pos += 4
	for i := 0; i < numCaps && pos+4 <= len(pdu); i++ {
		capType := binary.LittleEndian.Uint16(pdu[pos : pos+2])
		capLen := int(binary.LittleEndian.Uint16(pdu[pos+2 : pos+4]))
		if capLen < 4 || pos+capLen > len(pdu) {
			break
		}
		capBody := pdu[pos : pos+capLen]
		pos += capLen
		if capType == 0x0002 && len(capBody) >= 16 { // CAPSTYPE_BITMAP
			srvBpp := int(binary.LittleEndian.Uint16(capBody[4:6]))
			srvW := int(binary.LittleEndian.Uint16(capBody[12:14]))
			srvH := int(binary.LittleEndian.Uint16(capBody[14:16]))
			s.fbMu.Lock()
			if srvBpp == 8 || srvBpp == 15 || srvBpp == 16 || srvBpp == 24 || srvBpp == 32 {
				s.colorDepth = srvBpp
			}
			if srvW >= 64 && srvW <= 16384 && srvH >= 64 && srvH <= 16384 && (srvW != s.width || srvH != s.height) {
				s.width = srvW
				s.height = srvH
				s.fb = image.NewRGBA(image.Rect(0, 0, srvW, srvH))
			}
			s.fbMu.Unlock()
		}
	}
}

// handleFastPathStream iterates over all TS_FP_UPDATE entries packed inside a Fast-Path Update packet,
// reassembling multi-fragment updates (FIRST/NEXT/LAST) per MS-RDPBCGR §2.2.9.1.2.1.
func (s *RDPSession) handleFastPathStream(fp []byte) {
	pos := 0
	for pos < len(fp) {
		updateHdr := fp[pos]
		pos++
		updCode := updateHdr & 0x0F
		frag := (updateHdr >> 4) & 0x03
		comp := (updateHdr >> 6) & 0x03

		var compFlags byte
		if comp == 0x02 { // FASTPATH_OUTPUT_COMPRESSION_USED
			if pos >= len(fp) {
				return
			}
			compFlags = fp[pos]
			pos++
		}

		if pos+2 > len(fp) {
			return
		}
		size := int(binary.LittleEndian.Uint16(fp[pos : pos+2]))
		pos += 2
		if pos+size > len(fp) {
			return
		}
		chunk := fp[pos : pos+size]
		pos += size
		if (compFlags & 0x20) != 0 {
			continue
		}

		switch frag {
		case 0x00: // FASTPATH_FRAGMENT_SINGLE
			s.dispatchFastPathUpdate(updCode, chunk)
		case 0x02: // FASTPATH_FRAGMENT_FIRST
			s.fpFragCode = updCode
			s.fpFragBuf.Reset()
			s.fpFragBuf.Write(chunk)
		case 0x03: // FASTPATH_FRAGMENT_NEXT
			if s.fpFragBuf.Len()+len(chunk) <= 32*1024*1024 {
				s.fpFragBuf.Write(chunk)
			}
		case 0x01: // FASTPATH_FRAGMENT_LAST
			if s.fpFragBuf.Len()+len(chunk) <= 32*1024*1024 {
				s.fpFragBuf.Write(chunk)
				s.dispatchFastPathUpdate(s.fpFragCode, s.fpFragBuf.Bytes())
			}
			s.fpFragBuf.Reset()
		}
	}
}

func (s *RDPSession) dispatchFastPathUpdate(updCode uint8, data []byte) {
	switch updCode {
	case 0x01: // FASTPATH_UPDATETYPE_BITMAP: updateType(2)=0x0001 + numberRectangles(2) + rectangles...
		if len(data) >= 4 {
			s.decodeBitmapRectangles(data[2:])
		}
	case 0x02: // FASTPATH_UPDATETYPE_PALETTE: updateType(2)=0x0002 + pad(2) + numberColors(4) + entries
		if len(data) >= 6 {
			s.decodePaletteUpdate(data[2:])
		}
	case 0x04: // FASTPATH_UPDATETYPE_SURFCMDS (TS_SURFCMD_SET_SURF_BITS)
		s.decodeSurfaceCommands(data)
	}
}

func (s *RDPSession) decodePaletteUpdate(buf []byte) {
	if len(buf) < 6 {
		return
	}
	numColors := int(binary.LittleEndian.Uint32(buf[2:6]))
	pos := 6
	s.fbMu.Lock()
	for i := 0; i < numColors && i < 256 && pos+3 <= len(buf); i++ {
		s.palette[i] = [3]byte{buf[pos], buf[pos+1], buf[pos+2]}
		pos += 3
	}
	s.fbMu.Unlock()
}

func (s *RDPSession) decodeSurfaceCommands(buf []byte) {
	pos := 0
	updated := false
	for pos+2 <= len(buf) {
		cmdType := binary.LittleEndian.Uint16(buf[pos : pos+2])
		pos += 2
		switch cmdType {
		case 0x0001, 0x0006: // CMDTYPE_SET_SURFACE_BITS / CMDTYPE_STREAM_SURFACE_BITS
			if pos+20 > len(buf) {
				return
			}
			destLeft := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
			destTop := int(binary.LittleEndian.Uint16(buf[pos+2 : pos+4]))
			destRight := int(binary.LittleEndian.Uint16(buf[pos+4 : pos+6]))
			destBottom := int(binary.LittleEndian.Uint16(buf[pos+6 : pos+8]))
			bpp := int(buf[pos+8])
			codecID := buf[pos+11]
			bmpW := int(binary.LittleEndian.Uint16(buf[pos+12 : pos+14]))
			bmpH := int(binary.LittleEndian.Uint16(buf[pos+14 : pos+16]))
			bmpLen64 := uint64(binary.LittleEndian.Uint32(buf[pos+16 : pos+20]))
			pos += 20
			if bmpLen64 > uint64(len(buf)-pos) {
				return
			}
			bmpLen := int(bmpLen64)
			pixData := buf[pos : pos+bmpLen]
			pos += bmpLen
			if validateRDPBitmapDims(bmpW, bmpH) != nil {
				continue
			}
			drawW := min(bmpW, destRight-destLeft)
			drawH := min(bmpH, destBottom-destTop)
			if codecID == 0 && bpp >= 16 && drawW > 0 && drawH > 0 {
				s.blitUncompressedBottomUp(destLeft, destTop, drawW, drawH, bmpW, bmpH, bpp, pixData)
				updated = true
			} else if codecID == 1 && bpp == 32 && drawW > 0 && drawH > 0 {
				if rgba, err := decompressRDP6Planar32(pixData, bmpW, bmpH); err == nil {
					s.blitTopDownRGBA(destLeft, destTop, drawW, drawH, bmpW, rgba)
					updated = true
				}
			}
		case 0x0004: // CMDTYPE_FRAME_MARKER
			if pos+6 > len(buf) {
				return
			}
			pos += 6
		default:
			return
		}
	}
	if updated {
		s.markFrameUpdated()
	}
}

func (s *RDPSession) decodeBitmapRectangles(buf []byte) {
	if len(buf) < 2 {
		return
	}
	numRects := int(binary.LittleEndian.Uint16(buf[0:2]))
	pos := 2
	updated := false

	for i := 0; i < numRects && pos+18 <= len(buf); i++ {
		destLeft := int(binary.LittleEndian.Uint16(buf[pos : pos+2]))
		destTop := int(binary.LittleEndian.Uint16(buf[pos+2 : pos+4]))
		destRight := int(binary.LittleEndian.Uint16(buf[pos+4 : pos+6]))
		destBottom := int(binary.LittleEndian.Uint16(buf[pos+6 : pos+8]))
		bmpW := int(binary.LittleEndian.Uint16(buf[pos+8 : pos+10]))
		bmpH := int(binary.LittleEndian.Uint16(buf[pos+10 : pos+12]))
		bpp := int(binary.LittleEndian.Uint16(buf[pos+12 : pos+14]))
		flags := binary.LittleEndian.Uint16(buf[pos+14 : pos+16])
		dataLen := int(binary.LittleEndian.Uint16(buf[pos+16 : pos+18]))
		pos += 18
		if pos+dataLen > len(buf) {
			break
		}
		pixData := buf[pos : pos+dataLen]
		pos += dataLen

		drawW := min(bmpW, destRight-destLeft+1)
		drawH := min(bmpH, destBottom-destTop+1)
		if drawW <= 0 || drawH <= 0 || validateRDPBitmapDims(bmpW, bmpH) != nil {
			continue
		}

		compressed := (flags & 0x0001) != 0
		if !compressed {
			s.blitUncompressedBottomUp(destLeft, destTop, drawW, drawH, bmpW, bmpH, bpp, pixData)
			updated = true
		} else {
			s.fbMu.RLock()
			palCopy := s.palette
			s.fbMu.RUnlock()
			if rgba, err := decompressRDPBitmap(pixData, bmpW, bmpH, bpp, flags, &palCopy); err == nil {
				s.blitTopDownRGBA(destLeft, destTop, drawW, drawH, bmpW, rgba)
				updated = true
			}
		}
	}
	if updated {
		s.markFrameUpdated()
	}
}

func (s *RDPSession) blitUncompressedBottomUp(destLeft, destTop, drawW, drawH, bmpW, bmpH, bpp int, pixData []byte) {
	if validateRDPBitmapDims(bmpW, bmpH) != nil {
		return
	}
	bytesPerPx := max(1, (bpp+7)/8)
	if bytesPerPx > 4 {
		return
	}
	rowStride := bmpW * bytesPerPx
	s.fbMu.Lock()
	defer s.fbMu.Unlock()
	for row := 0; row < drawH; row++ {
		srcRowIdx := bmpH - 1 - row
		if srcRowIdx < 0 || (srcRowIdx+1)*rowStride > len(pixData) {
			continue
		}
		py := destTop + row
		if py < 0 || py >= s.height {
			continue
		}
		srcRow := pixData[srcRowIdx*rowStride:]
		for col := 0; col < drawW; col++ {
			px := destLeft + col
			if px < 0 || px >= s.width {
				continue
			}
			var r, g, b byte
			if bpp == 8 {
				idx := srcRow[col]
				r, g, b = s.palette[idx][0], s.palette[idx][1], s.palette[idx][2]
			} else {
				r, g, b = decodeRDPPixel(srcRow[col*bytesPerPx:], bpp)
			}
			off := py*s.fb.Stride + px*4
			s.fb.Pix[off+0] = r
			s.fb.Pix[off+1] = g
			s.fb.Pix[off+2] = b
			s.fb.Pix[off+3] = 0xFF
		}
	}
}

func (s *RDPSession) blitTopDownRGBA(destLeft, destTop, drawW, drawH, bmpW int, rgba []byte) {
	s.fbMu.Lock()
	defer s.fbMu.Unlock()
	for row := 0; row < drawH; row++ {
		py := destTop + row
		if py < 0 || py >= s.height {
			continue
		}
		for col := 0; col < drawW; col++ {
			px := destLeft + col
			if px < 0 || px >= s.width {
				continue
			}
			srcOff := (row*bmpW + col) * 4
			if srcOff+3 >= len(rgba) {
				break
			}
			dstOff := py*s.fb.Stride + px*4
			s.fb.Pix[dstOff+0] = rgba[srcOff+0]
			s.fb.Pix[dstOff+1] = rgba[srcOff+1]
			s.fb.Pix[dstOff+2] = rgba[srcOff+2]
			s.fb.Pix[dstOff+3] = 0xFF
		}
	}
}

func decodeRDPPixel(p []byte, bpp int) (r, g, b byte) {
	switch bpp {
	case 32, 24:
		if len(p) >= 3 {
			return p[2], p[1], p[0]
		}
	case 16:
		if len(p) >= 2 {
			v := binary.LittleEndian.Uint16(p[:2])
			r = byte(((v >> 11) & 0x1F) * 255 / 31)
			g = byte(((v >> 5) & 0x3F) * 255 / 63)
			b = byte((v & 0x1F) * 255 / 31)
			return r, g, b
		}
	case 15:
		if len(p) >= 2 {
			v := binary.LittleEndian.Uint16(p[:2])
			r = byte(((v >> 10) & 0x1F) * 255 / 31)
			g = byte(((v >> 5) & 0x1F) * 255 / 31)
			b = byte((v & 0x1F) * 255 / 31)
			return r, g, b
		}
	}
	return 0, 0, 0
}

// buildConfirmActivePDU constructs the exact MS-RDPBCGR §2.2.1.13.2.1 ConfirmActivePDU with all 16 mandatory
// Windows 10/11 & Windows Server capability sets aligned byte-for-byte.
func buildConfirmActivePDU(userID, originatorID uint16, shareID uint32, w, h, bpp int) ([]byte, uint16) {
	if originatorID == 0 {
		originatorID = 0x03EA
	}
	var caps bytes.Buffer
	numCaps := uint16(0)
	addCap := func(capType uint16, body []byte) {
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], capType)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(4+len(body)))
		caps.Write(hdr[:])
		caps.Write(body)
		numCaps++
	}

	// 1. CAPSTYPE_GENERAL (0x0001, 24 bytes total -> 20-byte body, MS-RDPBCGR §2.2.7.1.1)
	var capGen [20]byte
	binary.LittleEndian.PutUint16(capGen[0:2], 0x0001)   // OSMAJORTYPE_WINDOWS
	binary.LittleEndian.PutUint16(capGen[2:4], 0x0003)   // OSMINORTYPE_WINDOWS_NT
	binary.LittleEndian.PutUint16(capGen[4:6], 0x0200)   // TS_CAPS_PROTOCOLVERSION
	binary.LittleEndian.PutUint16(capGen[10:12], 0x040D) // FASTPATH_OUTPUT(1) | LONG_CREDS(4) | AUTORECONNECT(8) | NO_BITMAP_COMP_HDR(0x0400)
	capGen[18] = 1                                       // refreshRectSupport = TRUE
	capGen[19] = 1                                       // suppressOutputSupport = TRUE
	addCap(0x0001, capGen[:])

	// 2. CAPSTYPE_BITMAP (0x0002, 28 bytes total -> 24-byte body, MS-RDPBCGR §2.2.7.1.2)
	var capBmp [24]byte
	binary.LittleEndian.PutUint16(capBmp[0:2], uint16(bpp))
	binary.LittleEndian.PutUint16(capBmp[2:4], 1) // receive1BitPerPixel
	binary.LittleEndian.PutUint16(capBmp[4:6], 1) // receive4BitsPerPixel
	binary.LittleEndian.PutUint16(capBmp[6:8], 1) // receive8BitsPerPixel
	binary.LittleEndian.PutUint16(capBmp[8:10], uint16(w))
	binary.LittleEndian.PutUint16(capBmp[10:12], uint16(h))
	binary.LittleEndian.PutUint16(capBmp[14:16], 1) // desktopResizeFlag = TRUE
	binary.LittleEndian.PutUint16(capBmp[16:18], 1) // bitmapCompressionFlag = TRUE
	capBmp[19] = 0x08                               // DRAW_ALLOW_DYNAMIC_COLOR_FIDELITY
	binary.LittleEndian.PutUint16(capBmp[20:22], 1) // multipleRectangleSupport = TRUE
	addCap(0x0002, capBmp[:])

	// 3. CAPSTYPE_ORDER (0x0003, 88 bytes total -> 84-byte body, MS-RDPBCGR §2.2.7.1.3)
	// Note: body offset k corresponds to struct offset (4 + k)!
	// Struct [24:26]=capOrd[20:22] desktopSaveXGranularity=1
	// Struct [26:28]=capOrd[22:24] desktopSaveYGranularity=20
	// Struct [30:32]=capOrd[26:28] maximumOrderLevel=1 (ORD_LEVEL_1_ORDERS)
	// Struct [34:36]=capOrd[30:32] orderFlags=0x002A (NEGOTIATEORDERSUPPORT=0x0002 | ZEROBOUNDSDELTAS=0x0008 | COLORINDEX=0x0020)
	// Struct [76:80]=capOrd[72:76] desktopSaveSize=230400 (480*480)
	var capOrd [84]byte
	binary.LittleEndian.PutUint16(capOrd[20:22], 1)
	binary.LittleEndian.PutUint16(capOrd[22:24], 20)
	binary.LittleEndian.PutUint16(capOrd[26:28], 1)
	binary.LittleEndian.PutUint16(capOrd[30:32], 0x002A)
	binary.LittleEndian.PutUint32(capOrd[72:76], 230400)
	addCap(0x0003, capOrd[:])

	// 4. CAPSTYPE_BITMAPCACHE (0x0004, 40 bytes total -> 36-byte body, MS-RDPBCGR §2.2.7.1.4.1)
	var capCache [36]byte
	binary.LittleEndian.PutUint16(capCache[24:26], 600)
	binary.LittleEndian.PutUint16(capCache[26:28], 256)
	binary.LittleEndian.PutUint16(capCache[28:30], 300)
	binary.LittleEndian.PutUint16(capCache[30:32], 1024)
	binary.LittleEndian.PutUint16(capCache[32:34], 262)
	binary.LittleEndian.PutUint16(capCache[34:36], 4096)
	addCap(0x0004, capCache[:])

	// 5. CAPSTYPE_CONTROL (0x0005, 12 bytes total -> 8-byte body, MS-RDPBCGR §2.2.7.2.2)
	var capCtrl [8]byte
	binary.LittleEndian.PutUint16(capCtrl[4:6], 2) // CONTROLPRIORITY_NEVER
	binary.LittleEndian.PutUint16(capCtrl[6:8], 2) // CONTROLPRIORITY_NEVER
	addCap(0x0005, capCtrl[:])

	// 6. CAPSTYPE_ACTIVATION (0x0007, 12 bytes total -> 8-byte body, MS-RDPBCGR §2.2.7.2.3)
	var capAct [8]byte
	addCap(0x0007, capAct[:])

	// 7. CAPSTYPE_POINTER (0x0008, 10 bytes total -> 6-byte body, MS-RDPBCGR §2.2.7.1.5)
	var capPtr [6]byte
	binary.LittleEndian.PutUint16(capPtr[0:2], 1)  // colorPointerFlag
	binary.LittleEndian.PutUint16(capPtr[2:4], 20) // colorPointerCacheSize
	binary.LittleEndian.PutUint16(capPtr[4:6], 20) // pointerCacheSize
	addCap(0x0008, capPtr[:])

	// 8. CAPSTYPE_SHARE (0x0009, 8 bytes total -> 4-byte body, MS-RDPBCGR §2.2.7.2.4)
	var capShare [4]byte
	addCap(0x0009, capShare[:])

	// 9. CAPSTYPE_COLORCACHE (0x000A, 8 bytes total -> 4-byte body, MS-RDPEGDI §2.2.1.1)
	var capCol [4]byte
	binary.LittleEndian.PutUint16(capCol[0:2], 6) // colorTableCacheSize = 6
	addCap(0x000A, capCol[:])

	// 10. CAPSTYPE_SOUND (0x000C, 8 bytes total -> 4-byte body, MS-RDPBCGR §2.2.7.1.11)
	var capSnd [4]byte
	addCap(0x000C, capSnd[:])

	// 11. CAPSTYPE_INPUT (0x000D, 88 bytes total -> 84-byte body, MS-RDPBCGR §2.2.7.1.6)
	var capInp [84]byte
	binary.LittleEndian.PutUint16(capInp[0:2], 0x0025) // SCANCODES(0x01) | MOUSEX(0x04) | UNICODE(0x20)
	binary.LittleEndian.PutUint32(capInp[4:8], 0x00000409)
	binary.LittleEndian.PutUint32(capInp[8:12], 4)
	binary.LittleEndian.PutUint32(capInp[16:20], 12)
	addCap(0x000D, capInp[:])

	// 12. CAPSTYPE_FONT (0x000E, 8 bytes total -> 4-byte body, MS-RDPBCGR §2.2.7.2.5)
	var capFont [4]byte
	binary.LittleEndian.PutUint16(capFont[0:2], 0x0001) // FONTSUPPORT_FONTLIST
	addCap(0x000E, capFont[:])

	// 13. CAPSTYPE_BRUSH (0x000F, 8 bytes total -> 4-byte body, MS-RDPBCGR §2.2.7.1.7)
	var capBrush [4]byte
	addCap(0x000F, capBrush[:])

	// 14. CAPSTYPE_GLYPHCACHE (0x0010, 52 bytes total -> 48-byte body, MS-RDPBCGR §2.2.7.1.8)
	var capGlyph [48]byte
	glyphCells := [10][2]uint16{
		{254, 4}, {254, 4}, {254, 8}, {254, 8}, {254, 16},
		{254, 32}, {254, 64}, {254, 128}, {254, 256}, {64, 256},
	}
	for i, c := range glyphCells {
		binary.LittleEndian.PutUint16(capGlyph[i*4:i*4+2], c[0])
		binary.LittleEndian.PutUint16(capGlyph[i*4+2:i*4+4], c[1])
	}
	binary.LittleEndian.PutUint16(capGlyph[40:42], 256) // FragCache.CacheEntries
	binary.LittleEndian.PutUint16(capGlyph[42:44], 256) // FragCache.CacheMaximumCellSize
	binary.LittleEndian.PutUint16(capGlyph[44:46], 0)   // GlyphSupportLevel = GLYPH_SUPPORT_NONE
	addCap(0x0010, capGlyph[:])

	// 15. CAPSTYPE_OFFSCREENCACHE (0x0011, 12 bytes total -> 8-byte body, MS-RDPBCGR §2.2.7.1.9)
	var capOff [8]byte
	addCap(0x0011, capOff[:])

	// 16. CAPSTYPE_VIRTUALCHANNEL (0x0014, 8 bytes total -> 4-byte body, MS-RDPBCGR §2.2.7.1.10)
	var capVC [4]byte
	addCap(0x0014, capVC[:])

	srcDesc := []byte("MSTSC\x00")
	combinedLen := 4 + caps.Len() // numberCapabilities(2) + pad2Octets(2) + capabilitySets
	caLen := 6 + 4 + 2 + 2 + 2 + len(srcDesc) + combinedLen
	ca := make([]byte, caLen)
	binary.LittleEndian.PutUint16(ca[0:2], uint16(caLen))
	binary.LittleEndian.PutUint16(ca[2:4], pduTypeConfirmActive)
	binary.LittleEndian.PutUint16(ca[4:6], userID)
	binary.LittleEndian.PutUint32(ca[6:10], shareID)
	binary.LittleEndian.PutUint16(ca[10:12], originatorID)
	binary.LittleEndian.PutUint16(ca[12:14], uint16(len(srcDesc)))
	binary.LittleEndian.PutUint16(ca[14:16], uint16(combinedLen))
	copy(ca[16:22], srcDesc)
	binary.LittleEndian.PutUint16(ca[22:24], numCaps)
	copy(ca[26:], caps.Bytes())
	return ca, numCaps
}

// sendConfirmActiveSequence transmits the mandatory 5-PDU MS-RDPBCGR §1.3.1.1 Capability Exchange & Connection Finalization:
// 1. ConfirmActivePDU (with full 16 Capability Sets), 2. Synchronize, 3. Control(Cooperate), 4. Control(RequestControl), 5. FontList.
func (s *RDPSession) sendConfirmActiveSequence() {
	s.fbMu.RLock()
	w, h, bpp := s.width, s.height, s.colorDepth
	s.fbMu.RUnlock()

	ca, numCaps := buildConfirmActivePDU(s.userID, s.serverUserID, s.shareID, w, h, bpp)
	_ = s.writeMCSPayload(ca)

	// Helper for ShareDataHeader PDUs (18-byte ShareDataHeader + body)
	sendShareDataPDU := func(pduType2 uint8, body []byte) {
		total := 18 + len(body)
		p := make([]byte, total)
		binary.LittleEndian.PutUint16(p[0:2], uint16(total))
		binary.LittleEndian.PutUint16(p[2:4], pduTypeData)
		binary.LittleEndian.PutUint16(p[4:6], s.userID)
		binary.LittleEndian.PutUint32(p[6:10], s.shareID)
		p[11] = 1                                                    // streamId = STREAM_LOW
		binary.LittleEndian.PutUint16(p[12:14], uint16(4+len(body))) // uncompressedLength
		p[14] = pduType2
		p[15] = 0                                  // compressedType = 0
		binary.LittleEndian.PutUint16(p[16:18], 0) // compressedLength = 0
		copy(p[18:], body)
		_ = s.writeMCSPayload(p)
	}

	// 2. Client Synchronize PDU (messageType=1, targetUser=s.userID)
	var syncBody [4]byte
	binary.LittleEndian.PutUint16(syncBody[0:2], 1)
	binary.LittleEndian.PutUint16(syncBody[2:4], s.userID)
	sendShareDataPDU(pduDataTypeSynchronize, syncBody[:])

	// 3. Client Control PDU — Cooperate (action=4, grantId=0, controlId=0)
	var coopBody [8]byte
	binary.LittleEndian.PutUint16(coopBody[0:2], 0x0004) // CTRLACTION_COOPERATE
	sendShareDataPDU(pduDataTypeControl, coopBody[:])

	// 4. Client Control PDU — Request Control (action=1, grantId=0, controlId=0)
	var reqCtrlBody [8]byte
	binary.LittleEndian.PutUint16(reqCtrlBody[0:2], 0x0001) // CTRLACTION_REQUEST_CONTROL
	sendShareDataPDU(pduDataTypeControl, reqCtrlBody[:])

	// 5. Client Font List PDU (numberFonts=0, totalNumFonts=0, listFlags=0x0003 FONTLIST_FIRST|LAST, entrySize=0x0032)
	var fontBody [8]byte
	binary.LittleEndian.PutUint16(fontBody[4:6], 0x0003)
	binary.LittleEndian.PutUint16(fontBody[6:8], 0x0032)
	sendShareDataPDU(pduDataTypeFontList, fontBody[:])

	s.plog.Logf("SlowPath: sent ConfirmActivePDU (%d capability sets, %d bytes) + Synchronize + Cooperate + RequestControl + FontList",
		numCaps, len(ca))
}

func (s *RDPSession) sendInputEvent(msgType, flags, p1, p2 uint16) error {
	if s.viewOnly {
		return nil
	}
	var pdu [34]byte
	binary.LittleEndian.PutUint16(pdu[0:2], uint16(len(pdu)))
	binary.LittleEndian.PutUint16(pdu[2:4], pduTypeData)
	binary.LittleEndian.PutUint16(pdu[4:6], s.userID)
	binary.LittleEndian.PutUint32(pdu[6:10], s.shareID)
	pdu[11] = 1                                   // streamId = STREAM_LOW
	binary.LittleEndian.PutUint16(pdu[12:14], 20) // uncompressedLength = 4 + 16
	pdu[14] = pduDataTypeInput
	pdu[15] = 0 // compressedType = 0
	binary.LittleEndian.PutUint16(pdu[16:18], 0)
	binary.LittleEndian.PutUint16(pdu[18:20], 1) // numEvents = 1
	binary.LittleEndian.PutUint16(pdu[26:28], msgType)
	binary.LittleEndian.PutUint16(pdu[28:30], flags)
	binary.LittleEndian.PutUint16(pdu[30:32], p1)
	binary.LittleEndian.PutUint16(pdu[32:34], p2)
	return s.writeMCSPayload(pdu[:])
}

// --- DesktopSession & protocol.Session Implementation ---

func (s *RDPSession) ID() string       { return s.id }
func (s *RDPSession) Protocol() string { return "rdp" }
func (s *RDPSession) URI() string      { return s.uri }
func (s *RDPSession) DesktopProtocol() string {
	switch s.selectedProto {
	case rdpProtoHybrid:
		return "RDP (NLA/CredSSP)"
	case rdpProtoSSL:
		return "RDP (TLS)"
	default:
		return "RDP (X.224/MCS)"
	}
}
func (s *RDPSession) DesktopTitle() string   { return s.title }
func (s *RDPSession) FrameSeq() uint64       { return s.seq.Load() }
func (s *RDPSession) ProtocolLogs() []string { return s.plog.Lines() }

func (s *RDPSession) Resolution() (int, int) {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	return s.width, s.height
}

func (s *RDPSession) SnapshotRGBA() *image.RGBA {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	cp := image.NewRGBA(s.fb.Bounds())
	copy(cp.Pix, s.fb.Pix)
	return cp
}

func (s *RDPSession) SendPointer(x, y int, buttonMask uint8) error {
	if s.viewOnly {
		return nil
	}
	s.fbMu.RLock()
	w, h := s.width, s.height
	s.fbMu.RUnlock()
	ux := uint16(max(0, min(max(0, w-1), x)))
	uy := uint16(max(0, min(max(0, h-1), y)))

	prev := uint8(s.prevButtons.Swap(uint32(buttonMask)))
	if int32(ux) != s.lastMouseX.Swap(int32(ux)) || int32(uy) != s.lastMouseY.Swap(int32(uy)) {
		_ = s.sendInputEvent(rdpInputMouse, 0x0800, ux, uy) // PTRFLAGS_MOVE
	}
	changed := prev ^ buttonMask
	if changed&ButtonLeft != 0 {
		fl := uint16(0x1000) // PTRFLAGS_BUTTON1
		if buttonMask&ButtonLeft != 0 {
			fl |= 0x8000 // PTRFLAGS_DOWN
		}
		return s.sendInputEvent(rdpInputMouse, fl, ux, uy)
	}
	if changed&ButtonRight != 0 {
		fl := uint16(0x2000) // PTRFLAGS_BUTTON2
		if buttonMask&ButtonRight != 0 {
			fl |= 0x8000
		}
		return s.sendInputEvent(rdpInputMouse, fl, ux, uy)
	}
	if changed&ButtonMiddle != 0 {
		fl := uint16(0x4000) // PTRFLAGS_BUTTON3
		if buttonMask&ButtonMiddle != 0 {
			fl |= 0x8000
		}
		return s.sendInputEvent(rdpInputMouse, fl, ux, uy)
	}
	if buttonMask&ButtonWheelUp != 0 {
		return s.sendInputEvent(rdpInputMouse, 0x0200|0x0078, ux, uy)
	}
	if buttonMask&ButtonWheelDown != 0 {
		return s.sendInputEvent(rdpInputMouse, 0x0200|0x0100|0x0088, ux, uy)
	}
	return nil
}

func (s *RDPSession) SendKey(keysym uint32, scancode uint16, down bool) error {
	if s.viewOnly {
		return nil
	}
	var sc uint8
	var ext bool
	if scancode > 0 {
		sc = uint8(scancode & 0x7F)
		ext = (scancode & 0xE000) != 0
	} else {
		sc, ext = KeysymToXTScancode(keysym)
	}
	if sc == 0 {
		return nil
	}
	var flags uint16
	if !down {
		flags |= 0x8000 // KBDFLAGS_RELEASE
	}
	if ext {
		flags |= 0x0100 // KBDFLAGS_EXTENDED
	}
	return s.sendInputEvent(rdpInputScancode, flags, uint16(sc), 0)
}


func (s *RDPSession) SendSpecialCombo(combo string) error {
	if s.viewOnly {
		return nil
	}
	var keys []uint32
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(combo)), "+", "-") {
	case "ctrl-alt-del", "ctrl-alt-delete":
		keys = []uint32{KeysymControlL, KeysymAltL, KeysymDelete}
	case "ctrl-shift-esc", "ctrl-shift-escape":
		keys = []uint32{KeysymControlL, KeysymShiftL, KeysymEscape}
	case "alt-tab":
		keys = []uint32{KeysymAltL, KeysymTab}
	case "alt-f4":
		keys = []uint32{KeysymAltL, KeysymF4}
	case "win", "super", "meta":
		keys = []uint32{KeysymSuperL}
	default:
		return nil
	}
	for _, k := range keys {
		if err := s.SendKey(k, 0, true); err != nil {
			return err
		}
	}
	for i := len(keys) - 1; i >= 0; i-- {
		_ = s.SendKey(keys[i], 0, false)
	}
	return nil
}

func (s *RDPSession) State() protocol.SessionState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.state
}

func (s *RDPSession) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:   s.rxBytes.Load(),
		TXBytes:   s.txBytes.Load(),
		RXFrames:  s.rxPkts.Load(),
		TXFrames:  s.txPkts.Load(),
		StartedAt: s.started,
	}
}

func (s *RDPSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.stateMu.Lock()
	s.listeners = append(s.listeners, fn)
	curState := s.state
	curErr := s.lastErr
	s.stateMu.Unlock()
	if curState == protocol.StateClosed {
		fn(protocol.StateClosed, curErr)
	}
	return func() {}
}

func (s *RDPSession) Tap(func(protocol.Frame)) func() { return func() {} }

func (s *RDPSession) closeWithError(closeErr error) {
	s.closeOnce.Do(func() {
		close(s.closeCh)
		_ = s.conn.Close()
		s.closeDriveHandles()
		s.psMu.Lock()
		rvfs := s.remoteSFTPVFS
		s.remoteSFTPVFS = nil
		s.psMu.Unlock()
		if rvfs != nil {
			_ = rvfs.Close()
		}
		s.stateMu.Lock()
		if s.lastErr != nil {
			if closeErr != nil && !strings.Contains(s.lastErr.Error(), closeErr.Error()) {
				closeErr = fmt.Errorf("%w (%v)", s.lastErr, closeErr)
			} else {
				closeErr = s.lastErr
			}
		}
		s.lastErr = closeErr
		s.state = protocol.StateClosed
		ls := append([]func(protocol.SessionState, error){}, s.listeners...)
		s.stateMu.Unlock()
		if closeErr != nil {
			s.plog.Logf("RDP DISCONNECTED: %v (rxPkts=%d txPkts=%d frames=%d)",
				closeErr, s.rxPkts.Load(), s.txPkts.Load(), s.seq.Load())
		} else {
			s.plog.Logf("RDP session closed cleanly (rxPkts=%d txPkts=%d frames=%d)",
				s.rxPkts.Load(), s.txPkts.Load(), s.seq.Load())
		}
		for _, fn := range ls {
			fn(protocol.StateClosed, closeErr)
		}
	})
}

func (s *RDPSession) Close() error {
	s.closeWithError(nil)
	return nil
}

// StartEmbeddedRDPTestServer starts a lightweight MS-RDPBCGR TPKT/X.224/MCS server streaming a live 32-bit
// desktop bitmap and recording client scancode/mouse events (for deterministic E2E testing & loopback demos).
func StartEmbeddedRDPTestServer(bindAddr string, frame *image.RGBA, onInput func(msgType, flags, p1, p2 uint16)) (net.Listener, error) {
	if frame == nil {
		frame = DefaultWorkbenchBannerFrame()
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRDPConn(c, frame, onInput)
		}
	}()
	return ln, nil
}

func serveRDPConn(c net.Conn, frame *image.RGBA, onInput func(msgType, flags, p1, p2 uint16)) {
	defer c.Close()
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}
	cc := []byte{
		0x0E, x224ConnectionConfirm, 0x00, 0x00, 0x12, 0x34, 0x00,
		rdpNegRespType, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	if _, err := c.Write(wrapTPKT(cc)); err != nil {
		return
	}
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}
	if _, err := c.Write(wrapTPKT(wrapX224Data([]byte{0x7F, 0x66, 0x03, 0x0A, 0x01, 0x00}))); err != nil {
		return
	}
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}
	if _, err := c.Write(wrapTPKT(wrapX224Data([]byte{0x2E, 0x00, 0x00, 0x06}))); err != nil {
		return
	}
	for i := 0; i < 2; i++ {
		if _, _, err := readTPKT(c, nil); err != nil {
			return
		}
		if _, err := c.Write(wrapTPKT(wrapX224Data([]byte{0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB}))); err != nil {
			return
		}
	}
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}
	var da [16]byte
	binary.LittleEndian.PutUint16(da[0:2], 16)
	binary.LittleEndian.PutUint16(da[2:4], pduTypeDemandActive)
	binary.LittleEndian.PutUint16(da[4:6], 1002)
	binary.LittleEndian.PutUint32(da[6:10], 0x000103EA)
	if _, err := c.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, 1003, da[:])))); err != nil {
		return
	}
	if _, _, err := readTPKT(c, nil); err != nil {
		return
	}

	w, h := frame.Bounds().Dx(), frame.Bounds().Dy()
	const tileH = 16
	for ty := 0; ty < h; ty += tileH {
		th := min(tileH, h-ty)
		for tx := 0; tx < w; tx += 256 {
			tw := min(256, w-tx)
			rawBytes := make([]byte, tw*th*4)
			for row := 0; row < th; row++ {
				srcY := ty + (th - 1 - row)
				for col := 0; col < tw; col++ {
					cRGBA := frame.RGBAAt(tx+col, srcY)
					off := (row*tw + col) * 4
					rawBytes[off+0] = cRGBA.B
					rawBytes[off+1] = cRGBA.G
					rawBytes[off+2] = cRGBA.R
					rawBytes[off+3] = 0xFF
				}
			}
			pdu := make([]byte, 22+18+len(rawBytes))
			binary.LittleEndian.PutUint16(pdu[0:2], uint16(len(pdu)))
			binary.LittleEndian.PutUint16(pdu[2:4], pduTypeData)
			binary.LittleEndian.PutUint16(pdu[4:6], 1002)
			binary.LittleEndian.PutUint32(pdu[6:10], 0x000103EA)
			pdu[11] = 1
			binary.LittleEndian.PutUint16(pdu[12:14], uint16(len(pdu)-14))
			pdu[14] = pduDataTypeUpdate
			binary.LittleEndian.PutUint16(pdu[18:20], pduUpdateBitmap)
			binary.LittleEndian.PutUint16(pdu[20:22], 1)
			binary.LittleEndian.PutUint16(pdu[22:24], uint16(tx))
			binary.LittleEndian.PutUint16(pdu[24:26], uint16(ty))
			binary.LittleEndian.PutUint16(pdu[26:28], uint16(tx+tw-1))
			binary.LittleEndian.PutUint16(pdu[28:30], uint16(ty+th-1))
			binary.LittleEndian.PutUint16(pdu[30:32], uint16(tw))
			binary.LittleEndian.PutUint16(pdu[32:34], uint16(th))
			binary.LittleEndian.PutUint16(pdu[34:36], 32)
			binary.LittleEndian.PutUint16(pdu[36:38], 0)
			binary.LittleEndian.PutUint16(pdu[38:40], uint16(len(rawBytes)))
			copy(pdu[40:], rawBytes)
			if _, err := c.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, 1003, pdu)))); err != nil {
				return
			}
		}
	}

	for {
		pkt, _, err := readTPKT(c, nil)
		if err != nil {
			return
		}
		if len(pkt) < 11 || pkt[1] != x224DataTPDU {
			continue
		}
		mcs := pkt[3:]
		off := 6
		if off < len(mcs) && mcs[off]&0x80 != 0 {
			off += 2
		} else {
			off++
		}
		if off >= len(mcs) {
			continue
		}
		pdu := mcs[off:]
		if len(pdu) >= 34 && binary.LittleEndian.Uint16(pdu[2:4]) == pduTypeData && pdu[14] == pduDataTypeInput {
			mt := binary.LittleEndian.Uint16(pdu[26:28])
			fl := binary.LittleEndian.Uint16(pdu[28:30])
			p1 := binary.LittleEndian.Uint16(pdu[30:32])
			p2 := binary.LittleEndian.Uint16(pdu[32:34])
			if onInput != nil {
				onInput(mt, fl, p1, p2)
			}
		}
	}
}

func wrapMCSSendDataServer(initiator, channelID uint16, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x68) // SendDataIndication (26 << 2)
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], initiator-1001)
	binary.BigEndian.PutUint16(hdr[2:4], channelID)
	buf.Write(hdr[:])
	buf.WriteByte(0x70)
	if len(payload) < 128 {
		buf.WriteByte(byte(len(payload)))
	} else {
		l := uint16(len(payload)) | 0x8000
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], l)
		buf.Write(lb[:])
	}
	buf.Write(payload)
	return buf.Bytes()
}
