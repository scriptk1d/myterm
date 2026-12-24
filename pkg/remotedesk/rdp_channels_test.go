/**
 * @file rdp_channels_test.go
 * @brief End-to-end protocol tests for [MS-RDPECLIP] ("cliprdr") bidirectional file/text copy-paste,
 *        [MS-RDPEFS] ("rdpdr" `\\tsclient\myterm`) drive redirection IRPs, and `RDPSession` `protocol.VFSSession`.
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
	"testing"
	"time"
)

func wrapServerVC(channelID uint16, showProto bool, vcBody []byte) []byte {
	flags := vcFlagFirst | vcFlagLast
	if showProto {
		flags |= vcFlagShowProtocol
	}
	vc := make([]byte, 8+len(vcBody))
	binary.LittleEndian.PutUint32(vc[0:4], uint32(len(vcBody)))
	binary.LittleEndian.PutUint32(vc[4:8], flags)
	copy(vc[8:], vcBody)
	return wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, channelID, vc)))
}

func buildMCSConnectResponseWithChannels(ioCh uint16, extra []uint16) []byte {
	scNetLen := 8 + len(extra)*2
	scNet := make([]byte, scNetLen)
	binary.LittleEndian.PutUint16(scNet[0:2], 0x0C03)
	binary.LittleEndian.PutUint16(scNet[2:4], uint16(scNetLen))
	binary.LittleEndian.PutUint16(scNet[4:6], ioCh)
	binary.LittleEndian.PutUint16(scNet[6:8], uint16(len(extra)))
	for i, cid := range extra {
		binary.LittleEndian.PutUint16(scNet[8+i*2:10+i*2], cid)
	}

	var mcs bytes.Buffer
	mcs.Write([]byte{0x7F, 0x66, 0x20, 0x0A, 0x01, 0x00})
	mcs.WriteString("McDn")
	mcs.WriteByte(byte(len(scNet)))
	mcs.Write(scNet)
	return wrapTPKT(wrapX224Data(mcs.Bytes()))
}

func readClientVCPacket(t *testing.T, c net.Conn) (uint16, []byte) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		pkt, _, err := readTPKT(c, nil)
		if err != nil {
			t.Fatalf("readClientVCPacket error: %v", err)
		}
		if len(pkt) < 10 || pkt[1] != x224DataTPDU {
			continue
		}
		mcs := pkt[3:]
		if (mcs[0] >> 2) != 25 { // SendDataRequest (0x64 >> 2 == 25)
			continue
		}
		chID := binary.BigEndian.Uint16(mcs[3:5])
		off := 6
		if mcs[off]&0x80 != 0 {
			off += 2
		} else {
			off++
		}
		rawVC := mcs[off:]
		if chID == 1003 {
			continue
		}
		if len(rawVC) < 8 {
			continue
		}
		return chID, rawVC[8:]
	}
}

func TestRDPCliprdrFileCopyPasteAndRdpdrDriveRedirectionE2E(t *testing.T) {
	tmpRoot := t.TempDir()
	sharedDir := filepath.Join(tmpRoot, "shared-drive")
	localSrcDir := filepath.Join(tmpRoot, "local-src")
	_ = os.MkdirAll(sharedDir, 0o755)
	_ = os.MkdirAll(localSrcDir, 0o755)

	localTestFile := filepath.Join(localSrcDir, "firmware_spec.bin")
	wantLocalBytes := []byte("MYTERM-CLIPRDR-LOCAL-TO-REMOTE-PASTE-PAYLOAD-2026")
	if err := os.WriteFile(localTestFile, wantLocalBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sharedDir, "hello_host.txt"), []byte("Hello from myterm Shared Drive!"), 0o644); err != nil {
		t.Fatal(err)
	}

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

	serverDone := make(chan error, 1)
	clientReadyForFilePaste := make(chan struct{})
	remoteCopyBytes := []byte("WINDOWS-EXPLORER-CTRL-C-REMOTE-TO-LOCAL-FILE-DATA")

	go func() {
		srv, aErr := ln.Accept()
		if aErr != nil {
			serverDone <- aErr
			return
		}
		defer srv.Close()

		// 1. X.224 Connection Request -> Confirm (Standard/no TLS for fast deterministic wire framing)
		ciReq, _, err := readTPKT(srv, nil)
		if err != nil {
			serverDone <- err
			return
		}
		_ = ciReq
		cc := []byte{0x0E, x224ConnectionConfirm, 0x00, 0x00, 0x12, 0x34, 0x00, rdpNegRespType, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = srv.Write(wrapTPKT(cc))

		// 2. MCS Connect-Initial (verify CS_NET contains "cliprdr" & "rdpdr"!) -> Connect-Response ([1004, 1005])
		mcsCI, _, err := readTPKT(srv, nil)
		if err != nil {
			serverDone <- err
			return
		}
		if !bytes.Contains(mcsCI, []byte("cliprdr\x00")) || !bytes.Contains(mcsCI, []byte("rdpdr\x00\x00\x00")) {
			t.Errorf("MCS Connect-Initial missing cliprdr/rdpdr in CS_NET")
		}
		_, _ = srv.Write(buildMCSConnectResponseWithChannels(ioCh, []uint16{cliprdrCh, rdpdrCh}))

		// ErectDomain + AttachUser -> AttachUserConfirm (userID = 1007)
		_, _, _ = readTPKT(srv, nil)
		_, _, _ = readTPKT(srv, nil)
		_, _ = srv.Write(wrapTPKT(wrapX224Data([]byte{0x2E, 0x00, 0x00, 0x06})))

		// Join 4 channels: userID(1007), ioCh(1003), cliprdrCh(1004), rdpdrCh(1005)
		for i := 0; i < 4; i++ {
			_, _, _ = readTPKT(srv, nil)
			_, _ = srv.Write(wrapTPKT(wrapX224Data([]byte{0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB})))
		}
		// Client Info PDU
		_, _, _ = readTPKT(srv, nil)

		// DemandActivePDU
		var da [16]byte
		binary.LittleEndian.PutUint16(da[0:2], 16)
		binary.LittleEndian.PutUint16(da[2:4], pduTypeDemandActive)
		binary.LittleEndian.PutUint16(da[4:6], 1002)
		binary.LittleEndian.PutUint32(da[6:10], 0x000103EA)
		_, _ = srv.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, ioCh, da[:]))))

		// 3. Initiate CLIPRDR handshake: CB_CLIP_CAPS (long format names + file streams) + CB_MONITOR_READY
		var srvCaps [16]byte
		binary.LittleEndian.PutUint16(srvCaps[0:2], 1)
		binary.LittleEndian.PutUint16(srvCaps[4:6], cbCapsTypeGeneral)
		binary.LittleEndian.PutUint16(srvCaps[6:8], 12)
		binary.LittleEndian.PutUint32(srvCaps[8:12], cbCapsVersion2)
		binary.LittleEndian.PutUint32(srvCaps[12:16], cbUseLongFormatNames|cbStreamFileClipEnabled|cbHugeFileSupportEnabled)
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgClipCaps, 0, srvCaps[:])))
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgMonitorReady, 0, nil)))

		// Expect Client CB_CLIP_CAPS + initial CB_FORMAT_LIST
		ch1, pdu1 := readClientVCPacket(t, srv)
		ch2, pdu2 := readClientVCPacket(t, srv)
		if ch1 != cliprdrCh || binary.LittleEndian.Uint16(pdu1[0:2]) != cbMsgClipCaps {
			t.Errorf("expected client CB_CLIP_CAPS, got ch=%d type=0x%X", ch1, binary.LittleEndian.Uint16(pdu1[0:2]))
		}
		if ch2 != cliprdrCh || binary.LittleEndian.Uint16(pdu2[0:2]) != cbMsgFormatList {
			t.Errorf("expected client initial CB_FORMAT_LIST, got ch=%d type=0x%X", ch2, binary.LittleEndian.Uint16(pdu2[0:2]))
		}

		// 4. Initiate RDPDR handshake: SERVER_ANNOUNCE -> SERVER_CAPABILITY -> USER_LOGGEDON
		var sa [12]byte
		binary.LittleEndian.PutUint16(sa[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(sa[2:4], pakidCoreServerAnnounce)
		binary.LittleEndian.PutUint16(sa[4:6], 1)
		binary.LittleEndian.PutUint16(sa[6:8], 0x000C)
		binary.LittleEndian.PutUint32(sa[8:12], 0x12345678)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, sa[:]))

		_, rdpdrConfirm := readClientVCPacket(t, srv)
		_, rdpdrName := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(rdpdrConfirm[2:4]) != pakidCoreClientIDConfirm || binary.LittleEndian.Uint16(rdpdrName[2:4]) != pakidCoreClientName {
			t.Errorf("unexpected RDPDR announce replies")
		}

		var sc [8]byte
		binary.LittleEndian.PutUint16(sc[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(sc[2:4], pakidCoreServerCapability)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, sc[:]))
		_, rdpdrCliCap := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(rdpdrCliCap[2:4]) != pakidCoreClientCapability {
			t.Errorf("expected PAKID_CORE_CLIENT_CAPABILITY")
		}

		var ul [4]byte
		binary.LittleEndian.PutUint16(ul[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(ul[2:4], pakidCoreUserLoggedOn)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, ul[:]))
		_, devAnn := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(devAnn[2:4]) != pakidCoreDeviceListAnnounce || !bytes.Contains(devAnn, []byte("myterm")) {
			t.Errorf("expected PAKID_CORE_DEVICELIST_ANNOUNCE for myterm")
		}

		// Send PAKID_CORE_DEVICE_REPLY (ResultCode = 0)
		var dr [12]byte
		binary.LittleEndian.PutUint16(dr[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(dr[2:4], pakidCoreDeviceReply)
		binary.LittleEndian.PutUint32(dr[4:8], rdpdrDeviceID)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, dr[:]))

		// 5. Exercise RDPDR Drive IRP: CREATE + WRITE `\from_windows_rdpdr.txt` on `\\tsclient\myterm`!
		wPath := encodeUTF16LENullTerm(`\from_windows_rdpdr.txt`)
		createReq := make([]byte, 24+32+len(wPath))
		binary.LittleEndian.PutUint16(createReq[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(createReq[2:4], pakidCoreDeviceIORequest)
		binary.LittleEndian.PutUint32(createReq[4:8], rdpdrDeviceID)
		binary.LittleEndian.PutUint32(createReq[12:16], 101) // CompletionId
		binary.LittleEndian.PutUint32(createReq[16:20], irpMJCreate)
		binary.LittleEndian.PutUint32(createReq[24:28], 0x40000000) // GENERIC_WRITE
		binary.LittleEndian.PutUint32(createReq[44:48], fileOverwriteIf)
		binary.LittleEndian.PutUint32(createReq[52:56], uint32(len(wPath)))
		copy(createReq[56:], wPath)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, createReq))

		_, createRsp := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint32(createRsp[12:16]) != ntStatusSuccess {
			t.Errorf("IRP_MJ_CREATE failed: status=0x%08X", binary.LittleEndian.Uint32(createRsp[12:16]))
		}
		openedFileID := binary.LittleEndian.Uint32(createRsp[16:20])

		wData := []byte("Written directly from Windows Explorer over \\\\tsclient\\myterm!")
		writeReq := make([]byte, 24+32+len(wData))
		binary.LittleEndian.PutUint16(writeReq[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(writeReq[2:4], pakidCoreDeviceIORequest)
		binary.LittleEndian.PutUint32(writeReq[4:8], rdpdrDeviceID)
		binary.LittleEndian.PutUint32(writeReq[8:12], openedFileID)
		binary.LittleEndian.PutUint32(writeReq[12:16], 102)
		binary.LittleEndian.PutUint32(writeReq[16:20], irpMJWrite)
		binary.LittleEndian.PutUint32(writeReq[24:28], uint32(len(wData)))
		copy(writeReq[56:], wData)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, writeReq))
		_, writeRsp := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint32(writeRsp[12:16]) != ntStatusSuccess {
			t.Errorf("IRP_MJ_WRITE failed")
		}

		closeReq := make([]byte, 24+32)
		binary.LittleEndian.PutUint16(closeReq[0:2], rdpdrCtypCore)
		binary.LittleEndian.PutUint16(closeReq[2:4], pakidCoreDeviceIORequest)
		binary.LittleEndian.PutUint32(closeReq[4:8], rdpdrDeviceID)
		binary.LittleEndian.PutUint32(closeReq[8:12], openedFileID)
		binary.LittleEndian.PutUint32(closeReq[12:16], 103)
		binary.LittleEndian.PutUint32(closeReq[16:20], irpMJClose)
		_, _ = srv.Write(wrapServerVC(rdpdrCh, false, closeReq))
		_, _ = readClientVCPacket(t, srv)

		// 6. Wait for client to call SendClipboardFiles (Local -> Remote Paste!)
		close(clientReadyForFilePaste)
		_, fmtListPDU := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(fmtListPDU[0:2]) != cbMsgFormatList {
			t.Errorf("expected client CB_FORMAT_LIST after SendClipboardFiles")
		}
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatListResponse, cbResponseOK, nil)))

		// Request FileGroupDescriptorW
		var fgdReq [4]byte
		binary.LittleEndian.PutUint32(fgdReq[0:4], localFmtFileGroupDescriptorW)
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatDataRequest, 0, fgdReq[:])))
		_, fgdRsp := readClientVCPacket(t, srv)
		descs := decodeCliprdrFileList(fgdRsp[8:])
		if len(descs) != 1 || descs[0].RelWinPath != "firmware_spec.bin" {
			t.Errorf("unexpected FileGroupDescriptorW items: %+v", descs)
		}

		// Request FILECONTENTS_SIZE + FILECONTENTS_RANGE
		var fcSizeReq [24]byte
		binary.LittleEndian.PutUint32(fcSizeReq[0:4], 77)
		binary.LittleEndian.PutUint32(fcSizeReq[8:12], fileContentsSize)
		binary.LittleEndian.PutUint32(fcSizeReq[20:24], 8)
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFileContentsRequest, 0, fcSizeReq[:])))
		_, fcSizeRsp := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint64(fcSizeRsp[12:20]) != uint64(len(wantLocalBytes)) {
			t.Errorf("unexpected FILECONTENTS_SIZE")
		}

		var fcRangeReq [24]byte
		binary.LittleEndian.PutUint32(fcRangeReq[0:4], 78)
		binary.LittleEndian.PutUint32(fcRangeReq[8:12], fileContentsRange)
		binary.LittleEndian.PutUint32(fcRangeReq[20:24], uint32(len(wantLocalBytes)))
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFileContentsRequest, 0, fcRangeReq[:])))
		_, fcRangeRsp := readClientVCPacket(t, srv)
		if !bytes.Equal(fcRangeRsp[12:], wantLocalBytes) {
			t.Errorf("FILECONTENTS_RANGE mismatch: got %q", fcRangeRsp[12:])
		}

		// 7. Remote -> Local File Copy (simulate Windows user pressing Ctrl+C on `win_report.txt`!)
		var srvFmtBuf bytes.Buffer
		var idBuf [4]byte
		binary.LittleEndian.PutUint32(idBuf[:], 0xC110)
		srvFmtBuf.Write(idBuf[:])
		srvFmtBuf.Write(encodeUTF16LENullTerm("FileGroupDescriptorW"))
		binary.LittleEndian.PutUint32(idBuf[:], 0xC111)
		srvFmtBuf.Write(idBuf[:])
		srvFmtBuf.Write(encodeUTF16LENullTerm("FileContents"))
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatList, 0, srvFmtBuf.Bytes())))

		// Client sends CB_FORMAT_LIST_RESPONSE + CB_FORMAT_DATA_REQUEST(0xC110)
		_, _ = readClientVCPacket(t, srv)
		_, cliDataReq := readClientVCPacket(t, srv)
		if binary.LittleEndian.Uint16(cliDataReq[0:2]) != cbMsgFormatDataRequest {
			t.Errorf("expected client CB_FORMAT_DATA_REQUEST for remote copied files")
		}

		srvFiles := encodeCliprdrFileList([]stagedClipFile{{
			RelWinPath: "win_report.txt",
			Size:       int64(len(remoteCopyBytes)),
			ModTime:    time.Now(),
		}})
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFormatDataResponse, cbResponseOK, srvFiles)))

		// Client sends CB_FILECONTENTS_REQUEST (FILECONTENTS_RANGE)
		_, cliFCReq := readClientVCPacket(t, srv)
		reqStreamID := binary.LittleEndian.Uint32(cliFCReq[8:12])
		fcOut := make([]byte, 4+len(remoteCopyBytes))
		binary.LittleEndian.PutUint32(fcOut[0:4], reqStreamID)
		copy(fcOut[4:], remoteCopyBytes)
		_, _ = srv.Write(wrapServerVC(cliprdrCh, true, buildCliprdrPDU(cbMsgFileContentsResponse, cbResponseOK, fcOut)))

		serverDone <- nil
		time.Sleep(100 * time.Millisecond)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := DialRDP(ctx, RDPConfig{
		SessionID:  "rdp-vc-e2e",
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

	select {
	case <-clientReadyForFilePaste:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for CLIPRDR + RDPDR handshake")
	}

	// Stage local file onto RDP clipboard
	nStaged, err := sess.SendClipboardFiles([]string{localTestFile})
	if err != nil || nStaged != 1 {
		t.Fatalf("SendClipboardFiles failed: n=%d err=%v", nStaged, err)
	}

	if sErr := <-serverDone; sErr != nil {
		t.Fatalf("server protocol error: %v", sErr)
	}

	// Wait briefly for client to flush RemoteClipboard file to disk
	deadline := time.Now().Add(2 * time.Second)
	for len(sess.RemoteClipboardFiles()) == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if len(sess.RemoteClipboardFiles()) != 1 {
		t.Fatalf("expected 1 pulled remote clipboard file, got %v", sess.RemoteClipboardFiles())
	}

	// Verify via RDPSession's protocol.VFSSession (Filer) that BOTH:
	// 1. `/from_windows_rdpdr.txt` (written over RDPDR `\\tsclient\myterm`) AND
	// 2. `/RemoteClipboard/win_report.txt` (copied via Ctrl+C inside remote Windows)
	// are directly browsable and readable!
	rootEntries, err := sess.ReadDir(ctx, "/")
	if err != nil || len(rootEntries) < 2 {
		t.Fatalf("VFSSession.ReadDir(/) failed: entries=%v err=%v", rootEntries, err)
	}
	rc1, err := sess.OpenReader(ctx, "/from_windows_rdpdr.txt", 0)
	if err != nil {
		t.Fatalf("missing /from_windows_rdpdr.txt in VFS: %v", err)
	}
	gotRdpdr, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	if !bytes.Contains(gotRdpdr, []byte("\\\\tsclient\\myterm")) {
		t.Fatalf("unexpected rdpdr file content: %q", gotRdpdr)
	}

	rc2, err := sess.OpenReader(ctx, "/RemoteClipboard/win_report.txt", 0)
	if err != nil {
		t.Fatalf("missing /RemoteClipboard/win_report.txt in VFS: %v", err)
	}
	gotClip, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(gotClip, remoteCopyBytes) {
		t.Fatalf("unexpected remote clipboard file content: %q", gotClip)
	}
}
