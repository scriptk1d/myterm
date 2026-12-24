package batchrun_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/batchrun"
	"myterm/pkg/protocol"
)

func startMockClusterNode(t *testing.T, nodeName string, exitCode uint32, outLine string) (string, func()) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "ops" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(c, cfg)
				if sErr != nil {
					_ = c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, chReqs, aErr := newCh.Accept()
					if aErr != nil {
						continue
					}
					go func(sc ssh.Channel, in <-chan *ssh.Request) {
						defer sc.Close()
						for req := range in {
							if req.Type == "exec" {
								var cmd string
								if len(req.Payload) >= 4 {
									n := binary.BigEndian.Uint32(req.Payload[:4])
									if int(4+n) <= len(req.Payload) {
										cmd = string(req.Payload[4 : 4+n])
									}
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = fmt.Fprintf(sc, "%s [%s]\n", outLine, cmd)
								if exitCode != 0 {
									_, _ = fmt.Fprintf(sc.Stderr(), "%s failed\n", nodeName)
								}
								var statusBuf [4]byte
								binary.BigEndian.PutUint32(statusBuf[:], exitCode)
								_, _ = sc.SendRequest("exit-status", false, statusBuf[:])
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(ch, chReqs)
				}
			}(nc)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestParallelBatchRunnerOutlierSummaryAndCSVExport(t *testing.T) {
	addr1, stop1 := startMockClusterNode(t, "node-1", 0, "kernel=6.12.0")
	defer stop1()
	addr2, stop2 := startMockClusterNode(t, "node-2", 0, "kernel=6.12.0")
	defer stop2()
	addr3, stop3 := startMockClusterNode(t, "node-3", 2, "kernel=6.1.0-old")
	defer stop3()

	reg := protocol.NewDefaultRegistry()
	execFn := batchrun.NewSSHRegistryExecutor(reg)

	targets := []batchrun.TargetHost{
		{ID: "h1", Name: "prod-node-1", Folder: "Prod", URI: "ssh://ops:secret@" + addr1},
		{ID: "h2", Name: "prod-node-2", Folder: "Prod", URI: "ssh://ops:secret@" + addr2},
		{ID: "h3", Name: "prod-node-3", Folder: "Prod", URI: "ssh://ops:secret@" + addr3},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	results := batchrun.RunBatch(ctx, batchrun.BatchRequest{
		Targets:        targets,
		Command:        "uname -{{flag=r}}",
		Concurrency:    3,
		PerHostTimeout: 5 * time.Second,
	}, execFn, nil)

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	summary := batchrun.Summarize(results)
	if summary.Succeeded != 2 || summary.Failed != 1 || summary.DistinctOutputs != 2 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if results[2].ExitCode != 2 || !strings.Contains(results[2].Stderr, "node-3 failed") {
		t.Fatalf("unexpected failed node-3 result: %+v", results[2])
	}
	if !strings.Contains(results[0].Stdout, "[uname -r]") {
		t.Fatalf("expected template {{flag=r}} to expand to uname -r, got %q", results[0].Stdout)
	}

	csvBytes, err := batchrun.ExportCSV(results)
	if err != nil || !bytes.Contains(csvBytes, []byte("prod-node-1")) {
		t.Fatalf("ExportCSV failed: %v", err)
	}
	jsonBytes, err := batchrun.ExportJSON(results)
	if err != nil || !bytes.Contains(jsonBytes, []byte("kernel=6.12.0")) {
		t.Fatalf("ExportJSON failed: %v", err)
	}
}
