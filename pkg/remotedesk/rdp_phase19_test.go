/**
 * @file rdp_phase19_test.go
 * @brief End-to-end protocol tests verifying:
 *        1. Remote -> Local (Remote-to-Local) Windows Explorer file & folder copy when `FD_FILESIZE` (`0x40`) is omitted
 *           and `CB_CAN_LOCK_CLIPDATA` (`0x10`) `clipDataId` locking (`CB_LOCK_CLIPDATA` + 28-byte `CB_FILECONTENTS_REQUEST`
 *           with `FILECONTENTS_SIZE` -> `FILECONTENTS_RANGE` + `CB_UNLOCK_CLIPDATA`) is active, plus coalesced `CLIPRDR` PDUs;
 *        2. Interactive PowerShell VT (`OpenPowerShellVT` `protocol.StreamSession`) & `ExecPowerShellCommand` over RDP virtual channel.
 */
package remotedesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRDPCliprdrWindowsExplorerNoSizeFlagAndLockClipDataOutwardCopy(t *testing.T) {
	tmpRoot := t.TempDir()
	sharedDir := filepath.Join(tmpRoot, "shared-drive")
	_ = os.MkdirAll(sharedDir, 0o755)

	const (
		ioCh      uint16 = 1003
		cliprdrCh uint16 = 1004
		rdpdrCh   uint16 = 1005
	)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wantStandalonePDF := []byte("%PDF-1.7 REMOTE WINDOWS EXPLORER COPIED WITHOUT FD_FILESIZE FLAG!")
	wantNestedCode := []byte("package main\nfunc main() { println(\"copied inside folder from remote Windows!\") }\n")

	serverDone := make(chan error, 1)

	go func() {
		srv, aErr := ln.Accept()
		if aErr != nil {
			serverDone <- aErr
			return
		}
		defer srv.Close()

		// X.224 + MCS handshake
		_, _, _ = readTPKT(srv, nil)
		cc := []byte{0x0E, x224ConnectionConfirm, 0x00, 0x00, 0x12, 0x34, 0x00, rdpNegRespType, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = srv.Write(wrapTPKT(cc))
		_, _, _ = readTPKT(srv, nil)
		_, _ = srv.Write(buildMCSConnectResponseWithChannels(ioCh, []uint16{cliprdrCh, rdpdrCh}))
		_, _, _ = readTPKT(srv, nil)
		_, _, _ = readTPKT(srv, nil)
		_, _ = srv.Write(wrapTPKT(wrapX224Data([]byte{0x2E, 0x00, 0x00, 0x06})))
		for i := 0; i < 4; i++ {
			_, _, _ = readTPKT(srv, nil)
			_, _ = srv.Write(wrapTPKT(wrapX224Data([]byte{0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB})))
		}
		_, _, _ = readTPKT(srv, nil)

		var da [16]byte
		binary.LittleEndian.PutUint16(da[0:2], 16)
		binary.LittleEndian.PutUint16(da[2:4], pduTypeDemandActive)
		binary.LittleEndian.PutUint16(da[4:6], 1002)
		binary.LittleEndian.PutUint32(da[6:10], 0x000103EA)
		_, _ = srv.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, ioCh, da[:]))))

		// Coalesce CB_CLIP_CAPS (with CB_CAN_LOCK_CLIPDATA = 0x10!) + CB_MONITOR_READY into ONE single VC packet!
		var srvCaps [16]byte
		binary.LittleEndian.PutUint16(srvCaps[0:2], 1)
		binary.LittleEndian.PutUint16(srvCaps[4:6], cbCapsTypeGeneral)
		binary.LittleEndian.PutUint16(srvCaps[6:8], 12)
		binary.LittleEndian.PutUint32(srvCaps[8:12], cbCapsVersion2)
		binary.LittleEndian.PutUint32(srvCaps[12:16], cbUseLongFormatNames|cbStreamFileClipEnabled|cbCanLockClipData|cbHugeFileSupportEnabled)

		coalescedInit := append(
			buildCliprdrPDU(cbMsgClipCaps, 0, srvCaps[:]),
			buildCliprdrPDU(cbMsgMonitorReady, 0, nil)...,
		)
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, coalescedInit))

		// Client must respond to BOTH coalesced PDUs (CB_CLIP_CAPS + CB_FORMAT_LIST)
		_, p1 := readClientVCPacket(t, srv)
		_, p2 := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(p1[0:2]) != cbMsgClipCaps || binary.LittleEndian.Uint16(p2[0:2]) != cbMsgFormatList {
			t.Errorf("coalesced CLIPRDR init failed: p1=0x%X p2=0x%X", binary.LittleEndian.Uint16(p1[0:2]), binary.LittleEndian.Uint16(p2[0:2]))
		}

		// Simulate remote Windows Explorer Ctrl+C on 3 items:
		//   [0] standalone_doc.pdf  (FD_FILESIZE OMITTED! Size bytes = 0 in FILEDESCRIPTORW!)
		//   [1] ProjectX            (Directory)
		//   [2] ProjectX\main.go    (FD_FILESIZE OMITTED! Size bytes = 0 in FILEDESCRIPTORW!)
		var srvFmt bytes.Buffer
		var id4 [4]byte
		binary.LittleEndian.PutUint32(id4[:], 0xC201)
		srvFmt.Write(id4[:])
		srvFmt.Write(encodeUTF16LENullTerm("FileGroupDescriptorW"))
		binary.LittleEndian.PutUint32(id4[:], 0xC202)
		srvFmt.Write(id4[:])
		srvFmt.Write(encodeUTF16LENullTerm("FileContents"))
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatList, 0, srvFmt.Bytes())))

		// Expect: CB_FORMAT_LIST_RESPONSE, CB_LOCK_CLIPDATA(lockID), CB_FORMAT_DATA_REQUEST(0xC201)
		_, flResp := readClientVCPacket(t, srv)
		_, lockPDU := readClientVCPacket(t, srv)
		_, fdReq := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(flResp[0:2]) != cbMsgFormatListResponse {
			t.Errorf("expected CB_FORMAT_LIST_RESPONSE, got 0x%X", binary.LittleEndian.Uint16(flResp[0:2]))
		}
		if binary.LittleEndian.Uint16(lockPDU[0:2]) != cbMsgLockClipData {
			t.Errorf("expected CB_LOCK_CLIPDATA when serverCanLock=true, got 0x%X", binary.LittleEndian.Uint16(lockPDU[0:2]))
		}
		lockedID := binary.LittleEndian.Uint32(lockPDU[8:12])
		if lockedID == 0 {
			t.Errorf("expected non-zero clipDataId in CB_LOCK_CLIPDATA")
		}
		if binary.LittleEndian.Uint16(fdReq[0:2]) != cbMsgFormatDataRequest {
			t.Errorf("expected CB_FORMAT_DATA_REQUEST, got 0x%X", binary.LittleEndian.Uint16(fdReq[0:2]))
		}

		// Build 3 FILEDESCRIPTORW records WITHOUT fdFileSize (0x40)!
		fgdPayload := make([]byte, 4+3*cliprdrFileDescriptorBytes)
		binary.LittleEndian.PutUint32(fgdPayload[0:4], 3)

		// Item 0: standalone_doc.pdf (NO fdFileSize!)
		rec0 := fgdPayload[4 : 4+cliprdrFileDescriptorBytes]
		binary.LittleEndian.PutUint32(rec0[0:4], fdAttributes)
		binary.LittleEndian.PutUint32(rec0[36:40], winFileAttrArchive)
		copy(rec0[72:592], utf16LEFixed("standalone_doc.pdf", 520))

		// Item 1: ProjectX (Directory)
		rec1 := fgdPayload[4+cliprdrFileDescriptorBytes : 4+2*cliprdrFileDescriptorBytes]
		binary.LittleEndian.PutUint32(rec1[0:4], fdAttributes)
		binary.LittleEndian.PutUint32(rec1[36:40], winFileAttrDirectory)
		copy(rec1[72:592], utf16LEFixed("ProjectX", 520))

		// Item 2: ProjectX\main.go (NO fdFileSize!)
		rec2 := fgdPayload[4+2*cliprdrFileDescriptorBytes : 4+3*cliprdrFileDescriptorBytes]
		binary.LittleEndian.PutUint32(rec2[0:4], fdAttributes)
		binary.LittleEndian.PutUint32(rec2[36:40], winFileAttrArchive)
		copy(rec2[72:592], utf16LEFixed(`ProjectX\main.go`, 520))

		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatDataResponse, cbResponseOK, fgdPayload)))

		fileDataByIdx := map[uint32][]byte{
			0: wantStandalonePDF,
			2: wantNestedCode,
		}

		// Serve 4 requests: (SIZE + RANGE for idx 0) and (SIZE + RANGE for idx 2), strictly verifying 28-byte clipDataId!
		for step := 0; step < 4; step++ {
			_, reqPDU := readClientVCPacket(t, srv)
			if binary.LittleEndian.Uint16(reqPDU[0:2]) != cbMsgFileContentsRequest {
				t.Errorf("step %d: expected CB_FILECONTENTS_REQUEST, got 0x%X", step, binary.LittleEndian.Uint16(reqPDU[0:2]))
				break
			}
			body := reqPDU[8:]
			if len(body) != 28 {
				t.Errorf("step %d: expected 28-byte CB_FILECONTENTS_REQUEST with clipDataId, got %d bytes", step, len(body))
			} else if gotLock := binary.LittleEndian.Uint32(body[24:28]); gotLock != lockedID {
				t.Errorf("step %d: clipDataId mismatch: got %d want %d", step, gotLock, lockedID)
			}
			sid := binary.LittleEndian.Uint32(body[0:4])
			lidx := binary.LittleEndian.Uint32(body[4:8])
			dwFlags := binary.LittleEndian.Uint32(body[8:12])
			srcBytes := fileDataByIdx[lidx]

			switch dwFlags {
			case fileContentsSize:
				var szResp [12]byte
				binary.LittleEndian.PutUint32(szResp[0:4], sid)
				binary.LittleEndian.PutUint64(szResp[4:12], uint64(len(srcBytes)))
				_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFileContentsResponse, cbResponseOK, szResp[:])))
			case fileContentsRange:
				rngResp := make([]byte, 4+len(srcBytes))
				binary.LittleEndian.PutUint32(rngResp[0:4], sid)
				copy(rngResp[4:], srcBytes)
				_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFileContentsResponse, cbResponseOK, rngResp)))
			}
		}

		// Expect CB_UNLOCK_CLIPDATA(lockedID) after pull finishes!
		_, unlockPDU := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(unlockPDU[0:2]) != cbMsgUnlockClipData || binary.LittleEndian.Uint32(unlockPDU[8:12]) != lockedID {
			t.Errorf("expected CB_UNLOCK_CLIPDATA(%d), got type=0x%X", lockedID, binary.LittleEndian.Uint16(unlockPDU[0:2]))
		}

		serverDone <- nil
		time.Sleep(80 * time.Millisecond)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := DialRDP(ctx, RDPConfig{
		SessionID:  "rdp-winexp-out",
		Host:       host,
		Port:       port,
		User:       "zhb",
		SharedDir:  sharedDir,
		Width:      800,
		Height:     600,
		ColorDepth: 24,
		UseTLS:     false,
	})
	if err != nil {
		t.Fatalf("DialRDP failed: %v", err)
	}
	defer sess.Close()

	callbackFilesCh := make(chan []string, 1)
	sess.SetRemoteClipboardCallbacks(nil, func(topPaths []string) {
		select {
		case callbackFilesCh <- topPaths:
		default:
		}
	})

	if sErr := <-serverDone; sErr != nil {
		t.Fatalf("server error: %v", sErr)
	}

	var topPaths []string
	select {
	case topPaths = <-callbackFilesCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnRemoteFilesReady callback")
	}

	// Must have ONLY the 2 top-level entries: [standalone_doc.pdf, ProjectX] (NOT ProjectX\main.go at top level!)
	if len(topPaths) != 2 {
		t.Fatalf("expected 2 top-level paths for OS clipboard paste, got %v", topPaths)
	}
	if filepath.Base(topPaths[0]) != "standalone_doc.pdf" || filepath.Base(topPaths[1]) != "ProjectX" {
		t.Fatalf("unexpected top-level clipboard items: %v", topPaths)
	}
	gotPDF, err := os.ReadFile(topPaths[0])
	if err != nil || !bytes.Equal(gotPDF, wantStandalonePDF) {
		t.Fatalf("standalone_doc.pdf content mismatch: err=%v got=%q", err, gotPDF)
	}
	gotGo, err := os.ReadFile(filepath.Join(topPaths[1], "main.go"))
	if err != nil || !bytes.Equal(gotGo, wantNestedCode) {
		t.Fatalf("ProjectX/main.go content mismatch: err=%v got=%q", err, gotGo)
	}
}

func TestRDPPowerShellVTStreamAndExecOverVirtualChannel(t *testing.T) {
	sharedDir := t.TempDir()
	sess := &RDPSession{
		id:      "rdp-psvt-test",
		uri:     "rdp://zhb@172.21.5.228:3389",
		plog:    NewProtoLogBuffer("rdp://zhb@172.21.5.228:3389", nil),
		closeCh: make(chan struct{}),
	}
	sess.initVirtualChannels("172.21.5.228", sharedDir, 1004, 1005)
	sess.SetDisableAutoSSHProbe(true)

	var agentWG sync.WaitGroup
	stopAgent := make(chan struct{})
	defer func() {
		close(stopAgent)
		agentWG.Wait()
	}()

	// Simulate the remote Windows `.myterm_psvt` background PowerShell dispatcher inside `\\tsclient\myterm`
	sess.SetPowerShellBootstrapHook(func(psvtRoot string) error {
		_ = os.WriteFile(filepath.Join(psvtRoot, "daemon.hb"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
		agentWG.Add(1)
		go func() {
			defer agentWG.Done()
			queueDir := filepath.Join(psvtRoot, "queue")
			jobsDir := filepath.Join(psvtRoot, "jobs")
			for {
				select {
				case <-stopAgent:
					return
				default:
				}
				_ = os.WriteFile(filepath.Join(psvtRoot, "daemon.hb"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
				entries, _ := os.ReadDir(queueDir)
				for _, e := range entries {
					full := filepath.Join(queueDir, e.Name())
					if strings.HasSuffix(e.Name(), ".exec") {
						rawCmd, _ := os.ReadFile(full)
						_ = os.Remove(full)
						cmdStr := strings.TrimSpace(string(bytes.TrimPrefix(rawCmd, []byte{0xEF, 0xBB, 0xBF})))
						base := strings.TrimSuffix(e.Name(), ".exec")
						reply := "PS-EXEC-OK: " + cmdStr + "\r\nWindows IP Configuration: 172.21.5.228\r\n"
						_ = os.WriteFile(filepath.Join(jobsDir, base+".out"), []byte(reply), 0o644)
						_ = os.WriteFile(filepath.Join(jobsDir, base+".done"), []byte("0"), 0o644)
					} else if strings.HasSuffix(e.Name(), ".vt") {
						rawUNC, _ := os.ReadFile(full)
						_ = os.Remove(full)
						vtBase := filepath.Base(strings.ReplaceAll(strings.TrimSpace(string(rawUNC)), `\`, "/"))
						vtDir := filepath.Join(psvtRoot, "sessions", vtBase)
						agentWG.Add(1)
						go func(dir string) {
							defer agentWG.Done()
							txPath := filepath.Join(dir, "tx.in")
							rxPath := filepath.Join(dir, "rx.out")
							readyPath := filepath.Join(dir, "ready.flag")
							closePath := filepath.Join(dir, "close.flag")
							_ = os.WriteFile(readyPath, []byte("ok"), 0o644)
							appendRX := func(s string) {
								f, err := os.OpenFile(rxPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
								if err == nil {
									_, _ = f.WriteString(s)
									_ = f.Close()
								}
							}
							appendRX("\x1b[1;36mWindows PowerShell VT\x1b[0m\r\n\x1b[1;32mPS C:\\Users\\zhb>\x1b[0m ")
							var off int64
							var lineBuf strings.Builder
							for {
								select {
								case <-stopAgent:
									return
								default:
								}
								if _, err := os.Stat(closePath); err == nil {
									return
								}
								if fi, err := os.Stat(txPath); err == nil && fi.Size() > off {
									f, _ := os.Open(txPath)
									buf := make([]byte, fi.Size()-off)
									n, _ := f.ReadAt(buf, off)
									_ = f.Close()
									if n > 0 {
										off += int64(n)
										for _, b := range buf[:n] {
											if b == '\r' || b == '\n' {
												cmd := strings.TrimSpace(lineBuf.String())
												lineBuf.Reset()
												if cmd == "" {
													continue
												}
												if cmd == "exit" {
													appendRX("\r\nBye!\r\n")
													_ = os.WriteFile(closePath, []byte("exit"), 0o644)
													return
												}
												appendRX("\r\n[OUT] " + cmd + " -> DESKTOP-03T88H7\\zhb\r\n\x1b[1;32mPS C:\\Users\\zhb>\x1b[0m ")
											} else {
												lineBuf.WriteByte(b)
												appendRX(string(b))
											}
										}
									}
								}
								time.Sleep(15 * time.Millisecond)
							}
						}(vtDir)
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		return nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Verify one-shot ExecPowerShellCommand over RDP
	execOut, err := sess.ExecPowerShellCommand(ctx, "ipconfig /all")
	if err != nil {
		t.Fatalf("ExecPowerShellCommand failed: %v", err)
	}
	if !strings.Contains(execOut, "172.21.5.228") || !strings.Contains(execOut, "ipconfig /all") {
		t.Fatalf("unexpected ExecPowerShellCommand output: %q", execOut)
	}

	// 2. Verify full-duplex Interactive PowerShell VT StreamSession
	vtStream, err := sess.OpenPowerShellVT(ctx, 120, 34)
	if err != nil {
		t.Fatalf("OpenPowerShellVT failed: %v", err)
	}
	defer vtStream.Close()

	var rxAcc bytes.Buffer
	var rxMu sync.Mutex
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 1024)
		for {
			n, rErr := vtStream.Read(buf)
			if n > 0 {
				rxMu.Lock()
				rxAcc.Write(buf[:n])
				rxMu.Unlock()
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Wait for initial PS prompt
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rxMu.Lock()
		got := rxAcc.String()
		rxMu.Unlock()
		if strings.Contains(got, "PS C:\\Users\\zhb>") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Send interactive command `whoami\r`
	if _, err := io.WriteString(vtStream, "whoami\r"); err != nil {
		t.Fatalf("vtStream.Write(whoami) failed: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	sawWhoami := false
	for time.Now().Before(deadline) {
		rxMu.Lock()
		got := rxAcc.String()
		rxMu.Unlock()
		if strings.Contains(got, "DESKTOP-03T88H7\\zhb") {
			sawWhoami = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawWhoami {
		rxMu.Lock()
		got := rxAcc.String()
		rxMu.Unlock()
		t.Fatalf("expected interactive whoami output in PowerShell VT stream, got %q", got)
	}

	// Send `exit\r` and confirm clean stream closure
	_, _ = io.WriteString(vtStream, "exit\r")
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PowerShell VT stream EOF after exit")
	}
}
