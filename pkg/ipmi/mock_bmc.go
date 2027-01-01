// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mock_bmc.go
 * @brief Authentic dual-stack in-memory Bare-Metal Server BMC speaking BOTH:
 *          1. UDP IPMI v2.0 RMCP+ Cipher Suite 3 (RAKP-HMAC-SHA1 + HMAC-SHA1-96 +
 *             AES-CBC-128) with GetChassisStatus, ChassisControl, ActivatePayload(SOL),
 *             interactive BIOS/Linux ttyS0 SOL console, and hardware Break SysRq detection;
 *          2. HTTPS TLS 1.3 DMTF Redfish v1 (/redfish/v1) with SessionService X-Auth-Token,
 *             ComputerSystem.Reset, BootSourceOverride, Thermal/Fan/Power sensors,
 *             VirtualMedia CD1 ISO mount/eject, and System Event Log (SEL).
 * @ingroup ipmi
 */
package ipmi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type mockRMCPPeer struct {
	addr       *net.UDPAddr
	consoleSID uint32
	bmcSID     uint32
	rm         [16]byte
	rc         [16]byte
	guid       [16]byte
	user       string
	role       byte
	k1         []byte
	k2         []byte
	outSeq     uint32
	solSeq     byte
	solLine    bytes.Buffer
}

// MockBMCServer simulates a bare-metal server BMC over both UDP IPMI v2.0 RMCP+ and HTTPS Redfish v1.
type MockBMCServer struct {
	ValidUser string
	ValidPass string

	mu           sync.Mutex
	powerState   string // "On" or "Off"
	indicatorLED string // "Off", "Lit", "Blinking"
	bootTarget   string // "None", "Pxe", "Hdd", "BiosSetup", "Cd"
	bootEnabled  string // "Disabled", "Once", "Continuous"
	isoInserted  bool
	isoImageURL  string
	selEntries   []SELEntry
	tokens       map[string]bool
	peers        map[string]*mockRMCPPeer
	breakCount   int

	udpConn *net.UDPConn
	tlsLn   net.Listener
	httpSrv *http.Server
	closed  atomic.Bool
}

// NewMockBMCServer starts an ephemeral dual-stack UDP IPMI v2.0 RMCP+ and HTTPS Redfish v1 BMC on 127.0.0.1.
func NewMockBMCServer() (*MockBMCServer, error) {
	uAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	uConn, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		return nil, err
	}
	tlsCert, err := genSelfSignedBMCCert()
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})

	nowStr := time.Now().UTC().Format(time.RFC3339)
	m := &MockBMCServer{
		ValidUser:    "ADMIN",
		ValidPass:    "bmc-secret-2027",
		powerState:   "On",
		indicatorLED: "Off",
		bootTarget:   "None",
		bootEnabled:  "Disabled",
		tokens:       make(map[string]bool),
		peers:        make(map[string]*mockRMCPPeer),
		udpConn:      uConn,
		tlsLn:        tlsLn,
		selEntries: []SELEntry{
			{ID: "1", Created: nowStr, Severity: "OK", Message: "System ACPI S0 Power-On completed"},
			{ID: "2", Created: nowStr, Severity: "Warning", Message: "PSU-2 AC input redundancy check transient"},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handleRedfishHTTP)
	m.httpSrv = &http.Server{Handler: mux}

	go m.serveRMCPUDP()
	go func() { _ = m.httpSrv.Serve(tlsLn) }()
	return m, nil
}

func (m *MockBMCServer) Host() string { return "127.0.0.1" }
func (m *MockBMCServer) IPMIPort() int {
	return m.udpConn.LocalAddr().(*net.UDPAddr).Port
}
func (m *MockBMCServer) RedfishPort() int {
	_, pStr, _ := net.SplitHostPort(m.tlsLn.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return p
}
func (m *MockBMCServer) BreakCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.breakCount
}

func (m *MockBMCServer) MountedISO() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.isoInserted, m.isoImageURL
}

func (m *MockBMCServer) appendSELLocked(sev, msg string) {
	id := strconv.Itoa(len(m.selEntries) + 1)
	m.selEntries = append(m.selEntries, SELEntry{
		ID:       id,
		Created:  time.Now().UTC().Format(time.RFC3339),
		Severity: sev,
		Message:  msg,
	})
}

func (m *MockBMCServer) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	_ = m.httpSrv.Close()
	_ = m.tlsLn.Close()
	return m.udpConn.Close()
}

// --- 1. UDP IPMI v2.0 RMCP+ & SOL Engine ---

func (m *MockBMCServer) serveRMCPUDP() {
	buf := make([]byte, 4096)
	for {
		n, rAddr, err := m.udpConn.ReadFromUDP(buf)
		if err != nil {
			if m.closed.Load() {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		m.handleRMCPPacket(rAddr, pkt)
	}
}

func (m *MockBMCServer) handleRMCPPacket(rAddr *net.UDPAddr, pkt []byte) {
	if len(pkt) < 16 || pkt[0] != rmcpVersion1 || pkt[3] != rmcpClassIPMI || pkt[4] != ipmiAuthTypeRMCPPlus {
		return
	}
	ptFlags := pkt[5]
	pt := ptFlags & 0x3f
	isEnc := (ptFlags & payloadFlagEncrypted) != 0

	m.mu.Lock()
	peer := m.peers[rAddr.String()]
	if peer == nil {
		peer = &mockRMCPPeer{
			addr:   rAddr,
			bmcSID: 0x99887766,
		}
		_, _ = rand.Read(peer.guid[:])
		m.peers[rAddr.String()] = peer
	}
	m.mu.Unlock()

	if !isEnc {
		_, payload, err := unwrapRMCPPacket(pkt, nil, nil)
		if err != nil {
			return
		}
		switch pt {
		case payloadOpenSessReq:
			if len(payload) < 8 {
				return
			}
			peer.consoleSID = binary.LittleEndian.Uint32(payload[4:8])
			var resp [36]byte
			resp[0] = payload[0]
			resp[1] = 0x00 // OK
			resp[2] = privLevelAdmin
			binary.LittleEndian.PutUint32(resp[4:8], peer.consoleSID)
			binary.LittleEndian.PutUint32(resp[8:12], peer.bmcSID)
			resp[12], resp[15], resp[16] = 0x00, 0x08, 0x01
			resp[20], resp[23], resp[24] = 0x01, 0x08, 0x01
			resp[28], resp[31], resp[32] = 0x02, 0x08, 0x01
			m.sendRMCPUnencrypted(rAddr, payloadOpenSessResp, 0, resp[:])

		case payloadRAKP1:
			if len(payload) < 28 {
				return
			}
			copy(peer.rm[:], payload[8:24])
			peer.role = payload[24]
			uLen := int(payload[27])
			if 28+uLen > len(payload) {
				return
			}
			peer.user = string(payload[28 : 28+uLen])
			if peer.user != m.ValidUser {
				// Status 0x0d = invalid name
				resp := [8]byte{payload[0], 0x0d, 0, 0}
				binary.LittleEndian.PutUint32(resp[4:8], peer.consoleSID)
				m.sendRMCPUnencrypted(rAddr, payloadRAKP2, 0, resp[:])
				return
			}
			_, _ = rand.Read(peer.rc[:])

			var in2 bytes.Buffer
			_ = binary.Write(&in2, binary.LittleEndian, peer.consoleSID)
			_ = binary.Write(&in2, binary.LittleEndian, peer.bmcSID)
			in2.Write(peer.rm[:])
			in2.Write(peer.rc[:])
			in2.Write(peer.guid[:])
			in2.WriteByte(peer.role)
			in2.WriteByte(byte(len(peer.user)))
			in2.WriteString(peer.user)

			mac2 := hmac.New(sha1.New, []byte(m.ValidPass))
			mac2.Write(in2.Bytes())

			resp := make([]byte, 40+20)
			resp[0] = payload[0]
			resp[1] = 0x00
			binary.LittleEndian.PutUint32(resp[4:8], peer.consoleSID)
			copy(resp[8:24], peer.rc[:])
			copy(resp[24:40], peer.guid[:])
			copy(resp[40:60], mac2.Sum(nil))
			m.sendRMCPUnencrypted(rAddr, payloadRAKP2, 0, resp)

		case payloadRAKP3:
			if len(payload) < 28 || payload[1] != 0x00 {
				return
			}
			var in3 bytes.Buffer
			in3.Write(peer.rc[:])
			_ = binary.Write(&in3, binary.LittleEndian, peer.consoleSID)
			in3.WriteByte(peer.role)
			in3.WriteByte(byte(len(peer.user)))
			in3.WriteString(peer.user)

			mac3 := hmac.New(sha1.New, []byte(m.ValidPass))
			mac3.Write(in3.Bytes())
			if !hmac.Equal(payload[8:28], mac3.Sum(nil)) {
				resp := [8]byte{payload[0], 0x0f, 0, 0}
				binary.LittleEndian.PutUint32(resp[4:8], peer.consoleSID)
				m.sendRMCPUnencrypted(rAddr, payloadRAKP4, 0, resp[:])
				return
			}

			// Derive Sik, K1, K2
			var sikIn bytes.Buffer
			sikIn.Write(peer.rm[:])
			sikIn.Write(peer.rc[:])
			sikIn.WriteByte(peer.role)
			sikIn.WriteByte(byte(len(peer.user)))
			sikIn.WriteString(peer.user)
			sikH := hmac.New(sha1.New, []byte(m.ValidPass))
			sikH.Write(sikIn.Bytes())
			sik := sikH.Sum(nil)

			k1H := hmac.New(sha1.New, sik)
			k1H.Write(bytes.Repeat([]byte{0x01}, 20))
			peer.k1 = k1H.Sum(nil)

			k2H := hmac.New(sha1.New, sik)
			k2H.Write(bytes.Repeat([]byte{0x02}, 20))
			peer.k2 = k2H.Sum(nil)[:16]

			var in4 bytes.Buffer
			in4.Write(peer.rm[:])
			_ = binary.Write(&in4, binary.LittleEndian, peer.bmcSID)
			in4.Write(peer.guid[:])
			mac4 := hmac.New(sha1.New, sik)
			mac4.Write(in4.Bytes())

			resp := make([]byte, 8+12)
			resp[0] = payload[0]
			resp[1] = 0x00
			binary.LittleEndian.PutUint32(resp[4:8], peer.consoleSID)
			copy(resp[8:20], mac4.Sum(nil)[:12])
			m.sendRMCPUnencrypted(rAddr, payloadRAKP4, 0, resp)
		}
		return
	}

	// Encrypted post-RAKP IPMI or SOL packet
	_, plain, err := unwrapRMCPPacket(pkt, peer.k1, peer.k2)
	if err != nil {
		return
	}

	switch pt {
	case payloadIPMI:
		if len(plain) < 7 {
			return
		}
		netFn := plain[1] >> 2
		rqSeq := plain[4]
		cmd := plain[5]
		reqData := plain[6 : len(plain)-1]

		cc := byte(0x00)
		var respData []byte

		switch {
		case netFn == 0x06 && cmd == 0x48: // Activate Payload (SOL)
			respData = []byte{0, 0, 0, 0, 0x00, 0x01, 0x00, 0x01, 0x6f, 0x02, 0x00, 0x00}
			m.sendRMCPEncrypted(peer, payloadIPMI, buildIPMBResp(netFn+1, rqSeq, cmd, cc, respData))
			// Immediately emit authentic BIOS/Linux ttyS0 SOL banner!
			m.sendSOLText(peer, "\r\n[IPMI v2.0 SOL Active · ttyS0 115200n8]\r\nbaremetal-node01 login: root\r\nroot@baremetal-node01:~# ")
			return

		case netFn == 0x00 && cmd == 0x01: // Get Chassis Status
			m.mu.Lock()
			pwrBit := byte(0x00)
			if m.powerState == "On" {
				pwrBit = 0x01
			}
			m.mu.Unlock()
			respData = []byte{pwrBit, 0x00, 0x00}

		case netFn == 0x00 && cmd == 0x02 && len(reqData) >= 1: // Chassis Control
			m.mu.Lock()
			switch reqData[0] {
			case ChassisPowerDown, ChassisSoftOff:
				m.powerState = "Off"
				m.appendSELLocked("OK", "IPMI Chassis Power Off executed")
			case ChassisPowerUp, ChassisPowerCycle, ChassisHardReset:
				m.powerState = "On"
				m.appendSELLocked("OK", "IPMI Chassis Power On/Cycle executed")
			}
			m.mu.Unlock()
		}

		m.sendRMCPEncrypted(peer, payloadIPMI, buildIPMBResp(netFn+1, rqSeq, cmd, cc, respData))

	case payloadSOL:
		if len(plain) < 4 {
			return
		}
		seqNum := plain[0] & 0x0f
		opStatus := plain[3]
		chars := plain[4:]
		if seqNum == 0 {
			// Pure ACK from client
			return
		}
		// Send SOL ACK
		ack := [4]byte{0x00, seqNum, byte(len(chars)), 0x00}
		m.sendRMCPEncrypted(peer, payloadSOL, ack[:])

		if (opStatus & 0x10) != 0 {
			m.mu.Lock()
			m.breakCount++
			m.appendSELLocked("OK", "SOL Hardware Serial Break (SysRq) asserted")
			m.mu.Unlock()
			m.sendSOLText(peer, "\r\n[SysRq : HELP : loglevel(0-9) reboot(b) crash(c) sync(s)]\r\nroot@baremetal-node01:~# ")
			return
		}

		for _, b := range chars {
			if b == '\r' || b == '\n' {
				cmdLine := strings.TrimSpace(peer.solLine.String())
				peer.solLine.Reset()
				m.sendSOLText(peer, "\r\n")
				if strings.HasPrefix(cmdLine, "echo ") {
					m.sendSOLText(peer, strings.TrimPrefix(cmdLine, "echo ")+"\r\n")
				} else if cmdLine == "uname -a" {
					m.sendSOLText(peer, "Linux baremetal-node01 6.12.6-amd64 #1 SMP x86_64 GNU/Linux\r\n")
				} else if cmdLine != "" {
					m.sendSOLText(peer, "sol-exec: "+cmdLine+"\r\n")
				}
				m.sendSOLText(peer, "root@baremetal-node01:~# ")
			} else {
				peer.solLine.WriteByte(b)
				m.sendSOLText(peer, string([]byte{b}))
			}
		}
	}
}

func buildIPMBResp(netFnResp, rqSeq, cmd, cc byte, data []byte) []byte {
	msg := make([]byte, 7+len(data)+1)
	msg[0] = 0x81
	msg[1] = (netFnResp & 0x3f) << 2
	msg[2] = ipmbChecksum(msg[0:2])
	msg[3] = 0x20
	msg[4] = rqSeq
	msg[5] = cmd
	msg[6] = cc
	copy(msg[7:], data)
	msg[len(msg)-1] = ipmbChecksum(msg[3 : len(msg)-1])
	return msg
}

func (m *MockBMCServer) sendSOLText(peer *mockRMCPPeer, txt string) {
	peer.solSeq = (peer.solSeq % 15) + 1
	frame := make([]byte, 4+len(txt))
	frame[0] = peer.solSeq
	copy(frame[4:], []byte(txt))
	m.sendRMCPEncrypted(peer, payloadSOL, frame)
}

func (m *MockBMCServer) sendRMCPUnencrypted(rAddr *net.UDPAddr, pt byte, sid uint32, payload []byte) {
	pkt := make([]byte, 16+len(payload))
	pkt[0], pkt[1], pkt[2], pkt[3] = rmcpVersion1, 0x00, 0xff, rmcpClassIPMI
	pkt[4], pkt[5] = ipmiAuthTypeRMCPPlus, pt&0x3f
	binary.LittleEndian.PutUint32(pkt[6:10], sid)
	binary.LittleEndian.PutUint16(pkt[14:16], uint16(len(payload)))
	copy(pkt[16:], payload)
	_, _ = m.udpConn.WriteToUDP(pkt, rAddr)
}

func (m *MockBMCServer) sendRMCPEncrypted(peer *mockRMCPPeer, pt byte, plain []byte) {
	enc, err := encryptAESCBC128IPMI(peer.k2, plain)
	if err != nil {
		return
	}
	peer.outSeq++
	var hdr [12]byte
	hdr[0] = ipmiAuthTypeRMCPPlus
	hdr[1] = (pt & 0x3f) | payloadFlagEncrypted | payloadFlagAuthenticated
	binary.LittleEndian.PutUint32(hdr[2:6], peer.consoleSID)
	binary.LittleEndian.PutUint32(hdr[6:10], peer.outSeq)
	binary.LittleEndian.PutUint16(hdr[10:12], uint16(len(enc)))

	padLen := (4 - ((12 + len(enc) + 2) % 4)) % 4
	var authBuf bytes.Buffer
	authBuf.Write(hdr[:])
	authBuf.Write(enc)
	for i := 0; i < padLen; i++ {
		authBuf.WriteByte(0xff)
	}
	authBuf.WriteByte(byte(padLen))
	authBuf.WriteByte(0x07)

	mac := hmac.New(sha1.New, peer.k1)
	mac.Write(authBuf.Bytes())

	pkt := make([]byte, 4+authBuf.Len()+12)
	pkt[0], pkt[1], pkt[2], pkt[3] = rmcpVersion1, 0x00, 0xff, rmcpClassIPMI
	copy(pkt[4:], authBuf.Bytes())
	copy(pkt[4+authBuf.Len():], mac.Sum(nil)[:12])
	_, _ = m.udpConn.WriteToUDP(pkt, peer.addr)
}

// --- 2. HTTPS DMTF Redfish v1 Engine ---

func (m *MockBMCServer) checkRedfishAuth(w http.ResponseWriter, r *http.Request) bool {
	tok := strings.TrimSpace(r.Header.Get("X-Auth-Token"))
	if tok != "" {
		m.mu.Lock()
		ok := m.tokens[tok]
		m.mu.Unlock()
		if ok {
			return true
		}
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Basic ") {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic ")); err == nil {
			if string(dec) == m.ValidUser+":"+m.ValidPass {
				return true
			}
		}
	}
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":{"message":"Unauthorized BMC access"}}`))
	return false
}

func (m *MockBMCServer) handleRedfishHTTP(w http.ResponseWriter, r *http.Request) {
	up := r.URL.Path
	if up == "/redfish/v1/SessionService/Sessions" && r.Method == http.MethodPost {
		var creds struct {
			UserName string `json:"UserName"`
			Password string `json:"Password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&creds)
		if creds.UserName != m.ValidUser || creds.Password != m.ValidPass {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid UserName or Password"}}`))
			return
		}
		tok := fmt.Sprintf("rf-tok-%d", time.Now().UnixNano())
		m.mu.Lock()
		m.tokens[tok] = true
		m.mu.Unlock()
		w.Header().Set("X-Auth-Token", tok)
		w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"1","UserName":"ADMIN"}`))
		return
	}

	if !m.checkRedfishAuth(w, r) {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch {
	case up == "/redfish/v1/Systems":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Members": []map[string]string{{"@odata.id": "/redfish/v1/Systems/1"}},
		})

	case up == "/redfish/v1/Chassis":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Members": []map[string]string{{"@odata.id": "/redfish/v1/Chassis/1"}},
		})

	case up == "/redfish/v1/Managers":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/BMC"}},
		})

	case up == "/redfish/v1/Systems/1" && r.Method == http.MethodGet:
		m.mu.Lock()
		resp := map[string]any{
			"Manufacturer": "OpenCompute Enterprise",
			"Model":        "RS720-E11-RS24U",
			"SerialNumber": "SGH4490X8A",
			"BiosVersion":  "2.14.0 (2026-10)",
			"HostName":     "baremetal-node01.dc1.internal",
			"PowerState":   m.powerState,
			"IndicatorLED": m.indicatorLED,
			"Status":       map[string]string{"Health": "OK", "HealthRollup": "OK"},
			"ProcessorSummary": map[string]any{
				"Count": 2,
				"Model": "AMD EPYC 9654 96-Core",
			},
			"MemorySummary": map[string]any{
				"TotalSystemMemoryGiB": 512,
			},
			"Boot": map[string]string{
				"BootSourceOverrideTarget":  m.bootTarget,
				"BootSourceOverrideEnabled": m.bootEnabled,
			},
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)

	case up == "/redfish/v1/Systems/1" && r.Method == http.MethodPatch:
		var patch struct {
			IndicatorLED string `json:"IndicatorLED"`
			Boot         *struct {
				BootSourceOverrideTarget  string `json:"BootSourceOverrideTarget"`
				BootSourceOverrideEnabled string `json:"BootSourceOverrideEnabled"`
			} `json:"Boot"`
		}
		_ = json.NewDecoder(r.Body).Decode(&patch)
		m.mu.Lock()
		if patch.IndicatorLED != "" {
			m.indicatorLED = patch.IndicatorLED
		}
		if patch.Boot != nil {
			m.bootTarget = patch.Boot.BootSourceOverrideTarget
			m.bootEnabled = patch.Boot.BootSourceOverrideEnabled
			m.appendSELLocked("OK", "Next-Boot override set to "+m.bootTarget+" ("+m.bootEnabled+")")
		}
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"OK"}`))

	case up == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset" && r.Method == http.MethodPost:
		var req struct {
			ResetType string `json:"ResetType"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		switch req.ResetType {
		case "ForceOff", "GracefulShutdown":
			m.powerState = "Off"
		default:
			m.powerState = "On"
		}
		m.appendSELLocked("OK", "Redfish ComputerSystem.Reset: "+req.ResetType)
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"ResetAccepted"}`))

	case up == "/redfish/v1/Managers/BMC":
		_ = json.NewEncoder(w).Encode(map[string]string{
			"FirmwareVersion": "OpenBMC-2.16.4",
		})

	case up == "/redfish/v1/Chassis/1/Thermal":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Temperatures": []map[string]any{
				{"Name": "Inlet Ambient", "ReadingCelsius": 22.5, "UpperThresholdCritical": 42.0, "Status": map[string]string{"Health": "OK"}},
				{"Name": "CPU1 Package", "ReadingCelsius": 48.0, "UpperThresholdCritical": 95.0, "Status": map[string]string{"Health": "OK"}},
				{"Name": "CPU2 Package", "ReadingCelsius": 50.5, "UpperThresholdCritical": 95.0, "Status": map[string]string{"Health": "OK"}},
				{"Name": "Exhaust Rear", "ReadingCelsius": 36.0, "UpperThresholdCritical": 65.0, "Status": map[string]string{"Health": "OK"}},
			},
			"Fans": []map[string]any{
				{"Name": "Chassis Fan 1A", "Reading": 6400, "Status": map[string]string{"Health": "OK"}},
				{"Name": "Chassis Fan 2A", "Reading": 6350, "Status": map[string]string{"Health": "OK"}},
				{"Name": "Chassis Fan 3A", "Reading": 6500, "Status": map[string]string{"Health": "OK"}},
				{"Name": "Chassis Fan 4A", "Reading": 6420, "Status": map[string]string{"Health": "OK"}},
			},
		})

	case up == "/redfish/v1/Chassis/1/Power":
		m.mu.Lock()
		watts := 385
		if m.powerState == "Off" {
			watts = 28
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"PowerControl": []map[string]int{
				{"PowerConsumedWatts": watts, "PowerCapacityWatts": 1600},
			},
		})

	case up == "/redfish/v1/Managers/BMC/VirtualMedia":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Members": []map[string]string{{"@odata.id": "/redfish/v1/Managers/BMC/VirtualMedia/CD1"}},
		})

	case up == "/redfish/v1/Managers/BMC/VirtualMedia/CD1":
		m.mu.Lock()
		ins, img := m.isoInserted, m.isoImageURL
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":       "CD1",
			"Inserted": ins,
			"Image":    img,
		})

	case up == "/redfish/v1/Managers/BMC/VirtualMedia/CD1/Actions/VirtualMedia.InsertMedia" && r.Method == http.MethodPost:
		var req struct {
			Image string `json:"Image"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !strings.HasPrefix(req.Image, "http://") && !strings.HasPrefix(req.Image, "https://") && !strings.HasPrefix(req.Image, "nfs://") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid VirtualMedia Image URI scheme"}}`))
			return
		}
		m.mu.Lock()
		m.isoInserted = true
		m.isoImageURL = req.Image
		m.appendSELLocked("OK", "VirtualMedia CD1 mounted: "+req.Image)
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"Mounted"}`))

	case up == "/redfish/v1/Managers/BMC/VirtualMedia/CD1/Actions/VirtualMedia.EjectMedia" && r.Method == http.MethodPost:
		m.mu.Lock()
		m.isoInserted = false
		m.isoImageURL = ""
		m.appendSELLocked("OK", "VirtualMedia CD1 ejected")
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"Ejected"}`))

	case up == "/redfish/v1/Systems/1/LogServices/SEL/Entries":
		m.mu.Lock()
		cp := make([]map[string]string, len(m.selEntries))
		for i, e := range m.selEntries {
			cp[i] = map[string]string{
				"Id":       e.ID,
				"Created":  e.Created,
				"Severity": e.Severity,
				"Message":  e.Message,
			}
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"Members": cp})

	case up == "/redfish/v1/Systems/1/LogServices/SEL/Actions/LogService.ClearLog" && r.Method == http.MethodPost:
		m.mu.Lock()
		m.selEntries = nil
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"Cleared"}`))

	default:
		http.NotFound(w, r)
	}
}

func genSelfSignedBMCCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20270102),
		Subject:      pkix.Name{CommonName: "openbmc-redfish"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}
