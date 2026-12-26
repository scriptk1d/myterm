/**
 * @file pathdiag.go
 * @brief Zero-CGO active network path `tcping` RTT/jitter analyzer, concurrent port reachability scanner,
 *        TLS X.509 certificate chain expiry inspector, and SSHv2 `SSH_MSG_KEXINIT` cryptographic security auditor.
 * @ingroup pathdiag
 */
package pathdiag

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/protocol"
)

// TCPingSample records the outcome and round-trip handshake duration of a single TCP probe.
type TCPingSample struct {
	Seq       int
	Connected bool
	RTT       time.Duration
	Error     string
}

// TCPingReport summarizes multi-probe TCP handshake latency, jitter, and packet-loss statistics.
type TCPingReport struct {
	Target   string
	Sent     int
	Received int
	LossPct  float64
	MinRTT   time.Duration
	AvgRTT   time.Duration
	MaxRTT   time.Duration
	P95RTT   time.Duration
	Jitter   time.Duration
	Samples  []TCPingSample
}

// PortProbeResult describes the reachability, handshake latency, and optional greeting banner of one TCP port.
type PortProbeResult struct {
	Port    int
	Service string
	Open    bool
	RTT     time.Duration
	Banner  string
	Error   string
}

// CertSummary captures X.509 certificate metadata and remaining validity days for UI expiry warnings.
type CertSummary struct {
	Subject            string
	Issuer             string
	SerialHex          string
	SignatureAlgorithm string
	PublicKeyAlgorithm string
	DNSNames           []string
	IPAddresses        []string
	NotBefore          time.Time
	NotAfter           time.Time
	DaysRemaining      int
	Expired            bool
	ExpiringSoon       bool // <= 30 days remaining
	IsCA               bool
	SHA256Fingerprint  string
}

// TLSReport summarizes TLS protocol negotiation and full X.509 certificate chain health.
type TLSReport struct {
	Target        string
	ServerName    string
	HandshakeRTT  time.Duration
	TLSVersion    string
	CipherSuite   string
	ALPN          string
	VerifiedChain bool
	VerifyWarning string
	Certificates  []CertSummary
}

// SSHCryptoReport summarizes a server's SSHv2 banner, `SSH_MSG_KEXINIT` algorithm lists, and security grade.
type SSHCryptoReport struct {
	Target              string
	ServerBanner        string
	HandshakeRTT        time.Duration
	KexAlgorithms       []string
	HostKeyAlgorithms   []string
	CiphersClientServer []string
	CiphersServerClient []string
	MACsClientServer    []string
	MACsServerClient    []string
	Compression         []string
	Grade               string // "A+", "A", "B", "C"
	WeakAlgorithms      []string
	ModernHighlights    []string
}

func resolveDialer(d protocol.TransportDialer, timeout time.Duration) protocol.TransportDialer {
	if d != nil {
		return d
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return protocol.NewDirectTransport(protocol.DirectOptions{Timeout: timeout})
}

// RunTCPing executes `count` sequential TCP connect probes against `hostPort` and computes min/avg/max/p95/jitter/loss metrics.
func RunTCPing(
	ctx context.Context,
	dialer protocol.TransportDialer,
	hostPort string,
	count int,
	interval time.Duration,
	perProbeTimeout time.Duration,
	onSample func(TCPingSample),
) (TCPingReport, error) {
	target := strings.TrimSpace(hostPort)
	if target == "" {
		return TCPingReport{}, errors.New("pathdiag: target host:port is required")
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	if count <= 0 {
		count = 4
	}
	if count > 100 {
		count = 100
	}
	if perProbeTimeout <= 0 {
		perProbeTimeout = 3 * time.Second
	}
	tx := resolveDialer(dialer, perProbeTimeout)

	rep := TCPingReport{
		Target:  target,
		Samples: make([]TCPingSample, 0, count),
	}
	var rtts []time.Duration

	for i := 1; i <= count; i++ {
		if err := ctx.Err(); err != nil {
			break
		}
		rep.Sent++
		pCtx, cancel := context.WithTimeout(ctx, perProbeTimeout)
		start := time.Now()
		conn, err := tx.DialContext(pCtx, "tcp", target)
		elapsed := max(time.Since(start), time.Duration(0))
		cancel()

		var sample TCPingSample
		if err != nil {
			sample = TCPingSample{Seq: i, Connected: false, RTT: elapsed, Error: err.Error()}
		} else {
			_ = conn.Close()
			rep.Received++
			rtts = append(rtts, elapsed)
			sample = TCPingSample{Seq: i, Connected: true, RTT: elapsed}
		}
		rep.Samples = append(rep.Samples, sample)
		if onSample != nil {
			onSample(sample)
		}
		if i < count && interval > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	if rep.Sent > 0 {
		rep.LossPct = float64(rep.Sent-rep.Received) * 100.0 / float64(rep.Sent)
	}
	if len(rtts) > 0 {
		var sum time.Duration
		var jitterSum float64
		for idx, d := range rtts {
			sum += d
			if idx > 0 {
				jitterSum += math.Abs(float64(d - rtts[idx-1]))
			}
		}
		rep.AvgRTT = sum / time.Duration(len(rtts))
		if len(rtts) > 1 {
			rep.Jitter = time.Duration(jitterSum / float64(len(rtts)-1))
		}
		sorted := append([]time.Duration(nil), rtts...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		rep.MinRTT = sorted[0]
		rep.MaxRTT = sorted[len(sorted)-1]
		p95Idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
		p95Idx = max(0, min(p95Idx, len(sorted)-1))
		rep.P95RTT = sorted[p95Idx]
	}
	return rep, nil
}

// ParsePortsCSV parses a comma/range port list (e.g. "22,80,443,3306,8000-8005") capped at 256 ports.
func ParsePortsCSV(spec string) ([]int, error) {
	seen := make(map[int]bool)
	var out []int
	for _, rawTok := range strings.Split(spec, ",") {
		tok := strings.TrimSpace(rawTok)
		if tok == "" {
			continue
		}
		if dash := strings.IndexByte(tok, '-'); dash > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(tok[:dash]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(tok[dash+1:]))
			if err1 != nil || err2 != nil || lo <= 0 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("pathdiag: invalid port range %q", tok)
			}
			for p := lo; p <= hi && len(out) < 256; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("pathdiag: invalid port %q", tok)
		}
		if !seen[p] && len(out) < 256 {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

// ScanPorts probes multiple TCP ports on `host` concurrently (`<= 16` workers) and captures any immediate ASCII greeting banner.
func ScanPorts(
	ctx context.Context,
	dialer protocol.TransportDialer,
	host string,
	ports []int,
	timeout time.Duration,
) []PortProbeResult {
	rawHost := strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		rawHost = h
	}
	cleanHost := strings.Trim(rawHost, "[]")
	if len(ports) == 0 || cleanHost == "" {
		return nil
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	tx := resolveDialer(dialer, timeout)

	results := make([]PortProbeResult, len(ports))
	jobs := make(chan int, len(ports))
	for i := range ports {
		jobs <- i
	}
	close(jobs)

	workers := min(16, len(ports))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				port := ports[idx]
				addr := net.JoinHostPort(cleanHost, strconv.Itoa(port))
				pCtx, cancel := context.WithTimeout(ctx, timeout)
				start := time.Now()
				conn, err := tx.DialContext(pCtx, "tcp", addr)
				rtt := max(time.Since(start), time.Duration(0))
				cancel()

				res := PortProbeResult{
					Port:    port,
					Service: wellKnownServiceName(port),
					RTT:     rtt,
				}
				if err != nil {
					res.Open = false
					res.Error = err.Error()
				} else {
					res.Open = true
					_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
					buf := make([]byte, 96)
					if n, _ := conn.Read(buf); n > 0 {
						res.Banner = sanitizeBanner(buf[:n])
					}
					_ = conn.Close()
				}
				results[idx] = res
			}
		}()
	}
	wg.Wait()
	return results
}

func wellKnownServiceName(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080:
		return "http"
	case 443, 8443:
		return "https"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgres"
	case 5900:
		return "vnc"
	case 6379:
		return "redis"
	case 6443:
		return "k8s-api"
	case 9000:
		return "minio/s3"
	default:
		return "tcp"
	}
}

func sanitizeBanner(b []byte) string {
	var out strings.Builder
	for _, c := range b {
		if c == '\r' || c == '\n' {
			break
		}
		if c >= 0x20 && c <= 0x7e {
			out.WriteByte(c)
		}
	}
	return strings.TrimSpace(out.String())
}

// InspectTLS performs a TLS handshake against `hostPort` and inspects negotiated TLS parameters, trust status, and certificate expiry.
func InspectTLS(
	ctx context.Context,
	dialer protocol.TransportDialer,
	hostPort string,
	serverNameOverride string,
) (TLSReport, error) {
	target := strings.TrimSpace(hostPort)
	if target == "" {
		return TLSReport{}, errors.New("pathdiag: target host:port is required")
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = strings.Trim(target, "[]")
		target = net.JoinHostPort(host, "443")
	}
	sni := strings.TrimSpace(serverNameOverride)
	if sni == "" {
		sni = host
	}

	tx := resolveDialer(dialer, 6*time.Second)
	start := time.Now()
	rawConn, err := tx.DialContext(ctx, "tcp", target)
	if err != nil {
		return TLSReport{}, err
	}
	defer rawConn.Close()

	// Use InsecureSkipVerify during inspection so expired/self-signed chains can still be decoded,
	// then run explicit x509.Certificate.Verify to report authentic system trust status!
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return TLSReport{}, fmt.Errorf("tls handshake %s: %w", target, err)
	}
	rtt := max(time.Since(start), time.Duration(0))
	st := tlsConn.ConnectionState()

	now := time.Now()
	rep := TLSReport{
		Target:       target,
		ServerName:   sni,
		HandshakeRTT: rtt,
		TLSVersion:   tlsVersionLabel(st.Version),
		CipherSuite:  tls.CipherSuiteName(st.CipherSuite),
		ALPN:         st.NegotiatedProtocol,
	}

	if len(st.PeerCertificates) > 0 {
		interPool := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			interPool.AddCert(ic)
		}
		if _, vErr := st.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       sni,
			Intermediates: interPool,
			CurrentTime:   now,
		}); vErr == nil {
			rep.VerifiedChain = true
		} else {
			rep.VerifiedChain = false
			rep.VerifyWarning = vErr.Error()
		}
	}

	for _, cert := range st.PeerCertificates {
		sum := sha256.Sum256(cert.Raw)
		fp := strings.ToUpper(hex.EncodeToString(sum[:]))
		days := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24.0))
		ips := make([]string, 0, len(cert.IPAddresses))
		for _, ip := range cert.IPAddresses {
			ips = append(ips, ip.String())
		}
		serialHex := ""
		if cert.SerialNumber != nil {
			serialHex = strings.ToUpper(cert.SerialNumber.Text(16))
		}
		rep.Certificates = append(rep.Certificates, CertSummary{
			Subject:            cert.Subject.String(),
			Issuer:             cert.Issuer.String(),
			SerialHex:          serialHex,
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
			PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
			DNSNames:           append([]string(nil), cert.DNSNames...),
			IPAddresses:        ips,
			NotBefore:          cert.NotBefore,
			NotAfter:           cert.NotAfter,
			DaysRemaining:      days,
			Expired:            now.After(cert.NotAfter),
			ExpiringSoon:       !now.After(cert.NotAfter) && days <= 30,
			IsCA:               cert.IsCA,
			SHA256Fingerprint:  fp,
		})
	}
	return rep, nil
}

func tlsVersionLabel(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// AuditSSHCrypto inspects a remote SSHv2 server's `SSH_MSG_KEXINIT` (RFC 4253 Section 7.1) advertisement
// in pure Go without completing authentication, grading KEX, HostKey, Cipher, and MAC strength.
func AuditSSHCrypto(
	ctx context.Context,
	dialer protocol.TransportDialer,
	hostPort string,
) (SSHCryptoReport, error) {
	target := strings.TrimSpace(hostPort)
	if target == "" {
		return SSHCryptoReport{}, errors.New("pathdiag: target SSH host:port is required")
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "22")
	}

	tx := resolveDialer(dialer, 6*time.Second)
	start := time.Now()
	conn, err := tx.DialContext(ctx, "tcp", target)
	if err != nil {
		return SSHCryptoReport{}, err
	}
	defer conn.Close()

	deadline := time.Now().Add(6 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// Cap total SSH pre-KEXINIT identification bytes + KEXINIT packet to 128 KiB (4 KiB max per banner line)
	br := bufio.NewReaderSize(io.LimitReader(conn, 128*1024), 8192)
	readBoundedLine := func(maxLine int) (string, error) {
		var lineBuf []byte
		for {
			frag, isPrefix, rErr := br.ReadLine()
			if len(frag) > 0 {
				if len(lineBuf)+len(frag) > maxLine {
					return "", fmt.Errorf("ssh banner line exceeds %d-byte RFC 4253 safety cap", maxLine)
				}
				lineBuf = append(lineBuf, frag...)
			}
			if rErr != nil {
				return "", rErr
			}
			if !isPrefix {
				return string(lineBuf), nil
			}
		}
	}
	var banner string
	for lineNo := 0; lineNo < 16; lineNo++ {
		line, lErr := readBoundedLine(4096)
		if lErr != nil {
			return SSHCryptoReport{}, fmt.Errorf("ssh read banner: %w", lErr)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trimmed, "SSH-") {
			banner = trimmed
			break
		}
	}
	if banner == "" {
		return SSHCryptoReport{}, errors.New("ssh audit: did not receive SSH-2.0 server identification banner")
	}

	// Send RFC 4253 compliant client identification string so the server emits SSH_MSG_KEXINIT (msg 20)
	if _, err := conn.Write([]byte("SSH-2.0-myterm_crypto_audit\r\n")); err != nil {
		return SSHCryptoReport{}, fmt.Errorf("ssh send client banner: %w", err)
	}

	// Read RFC 4253 Section 6 Binary Packet Protocol header: uint32 packet_length + byte padding_length
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return SSHCryptoReport{}, fmt.Errorf("ssh read kexinit header: %w", err)
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	padLen := uint32(hdr[4])
	if pktLen < 22 || pktLen > 65536 || padLen >= pktLen {
		return SSHCryptoReport{}, fmt.Errorf("ssh invalid binary packet length %d (pad %d)", pktLen, padLen)
	}
	rem := make([]byte, pktLen-1)
	if _, err := io.ReadFull(br, rem); err != nil {
		return SSHCryptoReport{}, fmt.Errorf("ssh read kexinit body: %w", err)
	}
	rtt := max(time.Since(start), time.Duration(0))

	payload := rem[:uint32(len(rem))-padLen]
	if len(payload) < 17 || payload[0] != 20 { // 20 == SSH_MSG_KEXINIT
		return SSHCryptoReport{}, fmt.Errorf("ssh expected SSH_MSG_KEXINIT (20), got message type %d", payload[0])
	}

	// Skip 1 byte msg type + 16 bytes random cookie, then decode 10 RFC 4253 name-lists
	pos := 17
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		if pos+4 > len(payload) {
			return SSHCryptoReport{}, errors.New("ssh truncated SSH_MSG_KEXINIT name-list")
		}
		sLen := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if sLen < 0 || pos+sLen > len(payload) {
			return SSHCryptoReport{}, errors.New("ssh malformed SSH_MSG_KEXINIT name-list length")
		}
		rawNames := string(payload[pos : pos+sLen])
		pos += sLen
		if rawNames == "" {
			lists = append(lists, nil)
		} else {
			lists = append(lists, strings.Split(rawNames, ","))
		}
	}

	rep := SSHCryptoReport{
		Target:              target,
		ServerBanner:        banner,
		HandshakeRTT:        rtt,
		KexAlgorithms:       lists[0],
		HostKeyAlgorithms:   lists[1],
		CiphersClientServer: lists[2],
		CiphersServerClient: lists[3],
		MACsClientServer:    lists[4],
		MACsServerClient:    lists[5],
		Compression:         lists[7],
	}
	gradeSSHCrypto(&rep)
	return rep, nil
}

func gradeSSHCrypto(rep *SSHCryptoReport) {
	seenWeak := make(map[string]bool)
	addWeak := func(category, algo string) {
		tag := category + ": " + algo
		if !seenWeak[tag] {
			seenWeak[tag] = true
			rep.WeakAlgorithms = append(rep.WeakAlgorithms, tag)
		}
	}

	hasModernKEX := false
	hasPQKEX := false
	for _, k := range rep.KexAlgorithms {
		kl := strings.ToLower(k)
		if strings.Contains(kl, "sntrup761") || strings.Contains(kl, "mlkem768") {
			hasPQKEX = true
			hasModernKEX = true
			rep.ModernHighlights = append(rep.ModernHighlights, "Post-Quantum Hybrid KEX ("+k+")")
		} else if strings.HasPrefix(kl, "curve25519-sha256") {
			hasModernKEX = true
			rep.ModernHighlights = append(rep.ModernHighlights, "Curve25519 KEX ("+k+")")
		}
		if strings.HasSuffix(kl, "-sha1") || strings.Contains(kl, "group1-") || strings.Contains(kl, "group-exchange-sha1") {
			addWeak("Weak SHA-1 KEX", k)
		}
	}

	hasEd25519 := false
	for _, hk := range rep.HostKeyAlgorithms {
		hl := strings.ToLower(hk)
		if strings.HasPrefix(hl, "ssh-ed25519") || strings.HasPrefix(hl, "sk-ssh-ed25519") {
			hasEd25519 = true
		}
		if hl == "ssh-dss" || hl == "ssh-rsa" {
			addWeak("Legacy SHA-1/DSA HostKey", hk)
		}
	}

	hasAEADCipherS2C := false
	for _, c := range rep.CiphersServerClient {
		cl := strings.ToLower(c)
		if strings.Contains(cl, "chacha20-poly1305") || strings.Contains(cl, "gcm") {
			hasAEADCipherS2C = true
		}
		if strings.HasSuffix(cl, "-cbc") || strings.Contains(cl, "arcfour") || strings.Contains(cl, "3des") {
			addWeak("Legacy Block/Stream Cipher", c)
		}
	}
	hasAEADCipherC2S := len(rep.CiphersClientServer) == 0
	for _, c := range rep.CiphersClientServer {
		cl := strings.ToLower(c)
		if strings.Contains(cl, "chacha20-poly1305") || strings.Contains(cl, "gcm") {
			hasAEADCipherC2S = true
		}
		if strings.HasSuffix(cl, "-cbc") || strings.Contains(cl, "arcfour") || strings.Contains(cl, "3des") {
			addWeak("Legacy Block/Stream Cipher", c)
		}
	}
	hasAEADCipher := hasAEADCipherS2C && hasAEADCipherC2S

	for _, macList := range [][]string{rep.MACsServerClient, rep.MACsClientServer} {
		for _, m := range macList {
			ml := strings.ToLower(m)
			if strings.Contains(ml, "md5") || ml == "hmac-sha1" || ml == "hmac-sha1-96" || strings.Contains(ml, "hmac-sha1-etm") {
				addWeak("Legacy MD5/SHA-1 MAC", m)
			}
		}
	}

	switch {
	case len(rep.WeakAlgorithms) == 0 && hasModernKEX && hasAEADCipher && (hasPQKEX || hasEd25519):
		rep.Grade = "A+"
	case len(rep.WeakAlgorithms) == 0 && hasModernKEX && hasAEADCipher:
		rep.Grade = "A"
	case len(rep.WeakAlgorithms) <= 2 && hasModernKEX:
		rep.Grade = "B"
	default:
		rep.Grade = "C"
	}
}
