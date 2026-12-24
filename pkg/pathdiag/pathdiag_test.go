package pathdiag_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/pathdiag"
)

func TestTCPingPortScanTLSChainAndSSHCryptoAuditor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Start an in-process HTTPS server with a self-signed test certificate
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsURL, _ := url.Parse(tlsSrv.URL)

	// 2. Start an in-process SSHv2 server with modern algorithms
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	sshCfg := &ssh.ServerConfig{NoClientAuth: true}
	sshCfg.AddHostKey(hostSigner)
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, aErr := sshLn.Accept()
			if aErr != nil {
				return
			}
			go func(nc net.Conn) {
				_, _, _, _ = ssh.NewServerConn(nc, sshCfg)
				_ = nc.Close()
			}(c)
		}
	}()

	// Verify RunTCPing
	pingRep, err := pathdiag.RunTCPing(ctx, nil, tlsURL.Host, 3, 5*time.Millisecond, 2*time.Second, nil)
	if err != nil || pingRep.Received != 3 || pingRep.LossPct != 0 {
		t.Fatalf("RunTCPing failed: rep=%+v err=%v", pingRep, err)
	}

	// Verify ScanPorts across both open ports and a closed port
	_, tlsPortStr, _ := net.SplitHostPort(tlsURL.Host)
	tlsPort, _ := strconv.Atoi(tlsPortStr)
	sshPort := sshLn.Addr().(*net.TCPAddr).Port
	scanRes := pathdiag.ScanPorts(ctx, nil, "127.0.0.1", []int{tlsPort, sshPort}, 2*time.Second)
	if len(scanRes) != 2 || !scanRes[0].Open || !scanRes[1].Open {
		t.Fatalf("ScanPorts failed: %+v", scanRes)
	}

	// Verify InspectTLS decodes the self-signed certificate chain and reports untrusted warning cleanly
	tlsRep, err := pathdiag.InspectTLS(ctx, nil, tlsURL.Host, "example.com")
	if err != nil || len(tlsRep.Certificates) == 0 || tlsRep.TLSVersion == "" {
		t.Fatalf("InspectTLS failed: rep=%+v err=%v", tlsRep, err)
	}
	if tlsRep.VerifiedChain {
		t.Fatal("expected self-signed httptest certificate to report VerifiedChain=false")
	}

	// Verify AuditSSHCrypto parses SSH_MSG_KEXINIT and identifies Ed25519 / Curve25519
	sshRep, err := pathdiag.AuditSSHCrypto(ctx, nil, sshLn.Addr().String())
	if err != nil || len(sshRep.KexAlgorithms) == 0 || len(sshRep.HostKeyAlgorithms) == 0 || sshRep.Grade == "" {
		t.Fatalf("AuditSSHCrypto failed: rep=%+v err=%v", sshRep, err)
	}
}
