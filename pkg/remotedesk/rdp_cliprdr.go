/**
 * @file rdp_cliprdr.go
 * @brief Zero-CGO [MS-RDPECLIP] ("cliprdr") Static Virtual Channel engine supporting bidirectional
 *        Unicode text (`CF_UNICODETEXT`) and 100% native `mstsc.exe`-style file & folder copy/paste
 *        (`FileGroupDescriptorW`, `CB_LOCK_CLIPDATA` `clipDataId`, mandatory `FILECONTENTS_SIZE` +
 *        `FILECONTENTS_RANGE` streaming, and instant Host OS File Clipboard integration).
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
)

// Static Virtual Channel framing constants (MS-RDPBCGR §2.2.6.1).
const (
	vcChunkMaxSize            = 1600
	vcFlagFirst        uint32 = 0x00000001 // CHANNEL_FLAG_FIRST
	vcFlagLast         uint32 = 0x00000002 // CHANNEL_FLAG_LAST
	vcFlagShowProtocol uint32 = 0x00000010 // CHANNEL_FLAG_SHOW_PROTOCOL

	// CS_NET channel option flags (MS-RDPBCGR §2.2.1.3.4)
	vcOptInitialized  uint32 = 0x80000000
	vcOptEncryptRDP   uint32 = 0x40000000
	vcOptCompressRDP  uint32 = 0x00800000
	vcOptShowProtocol uint32 = 0x00200000
)

// [MS-RDPECLIP] PDU message types, flags, and capability bits.
const (
	cbMsgMonitorReady         uint16 = 0x0001
	cbMsgFormatList           uint16 = 0x0002
	cbMsgFormatListResponse   uint16 = 0x0003
	cbMsgFormatDataRequest    uint16 = 0x0004
	cbMsgFormatDataResponse   uint16 = 0x0005
	cbMsgTempDirectory        uint16 = 0x0006
	cbMsgClipCaps             uint16 = 0x0007
	cbMsgFileContentsRequest  uint16 = 0x0008
	cbMsgFileContentsResponse uint16 = 0x0009
	cbMsgLockClipData         uint16 = 0x000A
	cbMsgUnlockClipData       uint16 = 0x000B

	cbResponseOK    uint16 = 0x0001
	cbResponseFail  uint16 = 0x0002
	cbASCIIFmtNames uint16 = 0x0004

	cbCapsTypeGeneral uint16 = 0x0001
	cbCapsVersion2    uint32 = 0x00000002

	cbUseLongFormatNames     uint32 = 0x00000002
	cbStreamFileClipEnabled  uint32 = 0x00000004
	cbFileClipNoFilePaths    uint32 = 0x00000008
	cbCanLockClipData        uint32 = 0x00000010
	cbHugeFileSupportEnabled uint32 = 0x00000020

	cfText        uint32 = 1
	cfUnicodeText uint32 = 13

	// Local synthetic format IDs advertised to the remote Windows server for file copy/paste.
	localFmtFileGroupDescriptorW uint32 = 0xC0BC
	localFmtFileContents         uint32 = 0xC0BD

	// CLIPRDR_FILEDESCRIPTOR flags & Win32 file attributes (MS-RDPECLIP §2.2.5.2.3.1).
	fdAttributes     uint32 = 0x00000004
	fdWriteTime      uint32 = 0x00000020
	fdFileSize       uint32 = 0x00000040
	fdShowProgressUI uint32 = 0x00004000

	winFileAttrReadOnly  uint32 = 0x00000001
	winFileAttrHidden    uint32 = 0x00000002
	winFileAttrDirectory uint32 = 0x00000010
	winFileAttrArchive   uint32 = 0x00000020
	winFileAttrNormal    uint32 = 0x00000080

	fileContentsSize  uint32 = 0x00000001
	fileContentsRange uint32 = 0x00000002

	cliprdrFileDescriptorBytes = 592
	windowsEpochDiff100ns      = 116444736000000000
)

// DesktopFileClipboardSession extends DesktopSession for protocols (such as RDP) supporting
// native bidirectional clipboard file copy/paste (`[MS-RDPECLIP]`) and drive redirection (`[MS-RDPEFS]`).
type DesktopFileClipboardSession interface {
	DesktopSession
	SendClipboardFiles(localPaths []string) (int, error)
	RemoteClipboardText() string
	RemoteClipboardFiles() []string
	RemoteClipboardTopFiles() []string
	RemoteClipboardBatchSeq() uint64
	SetRemoteClipboardCallbacks(onText func(text string), onFiles func(topLevelPaths []string))
	SharedDriveDir() string
	SetSharedDriveDir(localDir string) error
}

type stagedClipFile struct {
	RelWinPath string // Relative Windows path using '\', max 259 UTF-16 code units
	LocalPath  string
	Size       int64
	ModTime    time.Time
	IsDir      bool
}

type remoteClipFileDesc struct {
	Index         int
	RelWinPath    string
	Size          uint64
	HasSize       bool
	NeedSizeQuery bool
	ModTime       time.Time
	IsDir         bool
}

type pendingRemotePull struct {
	batchRoot          string
	mirrorRoot         string
	topOrder           []string
	files              []remoteClipFileDesc
	curIdx             int
	curOffset          uint64
	curBuf             bytes.Buffer
	streamID           uint32
	lockID             uint32
	awaitingSize       bool
	omitLockIDFallback bool
	active             bool
}

type rdpCliprdrState struct {
	mu sync.Mutex

	ready              bool
	serverLongNames    bool
	serverFileStreams  bool
	serverCanLock      bool
	serverHugeFiles    bool
	serverFGDFormatID  uint32
	serverFCFormatID   uint32
	pendingReqFormatID uint32
	activeLockID       uint32

	// Local -> Remote staged clipboard state
	mode        string // "", "text", "files"
	localText   string
	stagedFiles []stagedClipFile

	// Remote -> Local received clipboard state
	remoteText     string
	remoteFiles    []string // All materialized files/folders under staging dir
	remoteTopFiles []string // Top-level local paths ready for Host OS CF_HDROP / FileList paste!
	remoteBatchSeq uint64
	pull           pendingRemotePull
	nextStream     atomic.Uint32
	nextLockID     atomic.Uint32
	nextBatch      atomic.Uint64

	onRemoteText  func(string)
	onRemoteFiles func([]string)
}

// vcReassembler reassembles fragmented Static Virtual Channel PDUs per channelID.
type vcReassembler struct {
	mu   sync.Mutex
	bufs map[uint16]*bytes.Buffer
}

func newVCReassembler() *vcReassembler {
	return &vcReassembler{bufs: make(map[uint16]*bytes.Buffer)}
}

func (v *vcReassembler) feed(channelID uint16, raw []byte) ([]byte, bool) {
	if len(raw) < 8 {
		return nil, false
	}
	totalLen := int(binary.LittleEndian.Uint32(raw[0:4]))
	flags := binary.LittleEndian.Uint32(raw[4:8])
	chunk := raw[8:]

	if (flags&vcFlagFirst) != 0 && (flags&vcFlagLast) != 0 {
		out := make([]byte, len(chunk))
		copy(out, chunk)
		return out, true
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	b, ok := v.bufs[channelID]
	if !ok || (flags&vcFlagFirst) != 0 {
		b = &bytes.Buffer{}
		if totalLen > 0 && totalLen <= 64*1024*1024 {
			b.Grow(min(totalLen, 65536))
		}
		v.bufs[channelID] = b
	}
	if b.Len()+len(chunk) <= 256*1024*1024 {
		b.Write(chunk)
	}
	if (flags & vcFlagLast) != 0 {
		out := make([]byte, b.Len())
		copy(out, b.Bytes())
		delete(v.bufs, channelID)
		return out, true
	}
	return nil, false
}

// writeVirtualChannel sends a full Virtual Channel payload over MCS channelID,
// automatically fragmenting at 1600 bytes per MS-RDPBCGR §2.2.6.1.
func (s *RDPSession) writeVirtualChannel(channelID uint16, showProtocol bool, payload []byte) error {
	if channelID == 0 {
		return nil
	}
	totalLen := uint32(len(payload))
	offset := 0
	for {
		end := min(len(payload), offset+vcChunkMaxSize)
		chunk := payload[offset:end]

		var flags uint32
		if offset == 0 {
			flags |= vcFlagFirst
		}
		if end == len(payload) {
			flags |= vcFlagLast
		}
		if showProtocol {
			flags |= vcFlagShowProtocol
		}

		vcPDU := make([]byte, 8+len(chunk))
		binary.LittleEndian.PutUint32(vcPDU[0:4], totalLen)
		binary.LittleEndian.PutUint32(vcPDU[4:8], flags)
		copy(vcPDU[8:], chunk)

		if err := s.writeChannelPayload(channelID, 0, vcPDU); err != nil {
			return err
		}
		offset = end
		if offset >= len(payload) {
			break
		}
	}
	return nil
}

func buildCliprdrPDU(msgType, msgFlags uint16, body []byte) []byte {
	out := make([]byte, 8+len(body))
	binary.LittleEndian.PutUint16(out[0:2], msgType)
	binary.LittleEndian.PutUint16(out[2:4], msgFlags)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(body)))
	copy(out[8:], body)
	return out
}

func (s *RDPSession) sendCliprdrPDU(msgType, msgFlags uint16, body []byte) error {
	if s.cliprdrChID == 0 {
		return nil
	}
	return s.writeVirtualChannel(s.cliprdrChID, true, buildCliprdrPDU(msgType, msgFlags, body))
}

func (s *RDPSession) handleCliprdrChannelPDU(pdu []byte) {
	// Windows rdpclip.exe may coalesce multiple CLIPRDR PDUs (or append trailing zero padding) in one VC message.
	pos := 0
	for pos+8 <= len(pdu) {
		msgType := binary.LittleEndian.Uint16(pdu[pos : pos+2])
		msgFlags := binary.LittleEndian.Uint16(pdu[pos+2 : pos+4])
		dataLen := int(binary.LittleEndian.Uint32(pdu[pos+4 : pos+8]))
		if msgType == 0 && msgFlags == 0 && dataLen == 0 {
			pos += 4
			continue
		}
		if dataLen < 0 || pos+8+dataLen > len(pdu) {
			dataLen = len(pdu) - (pos + 8)
		}
		body := pdu[pos+8 : pos+8+dataLen]
		pos += 8 + dataLen
		// Align past optional 4-byte zero padding between coalesced PDUs if remaining bytes start with 0x0000
		s.dispatchSingleCliprdrPDU(msgType, msgFlags, body)
	}
}

func (s *RDPSession) dispatchSingleCliprdrPDU(msgType, msgFlags uint16, body []byte) {
	switch msgType {
	case cbMsgClipCaps:
		s.onCliprdrServerCaps(body)

	case cbMsgMonitorReady:
		s.onCliprdrMonitorReady()

	case cbMsgFormatList:
		s.onCliprdrServerFormatList(msgFlags, body)

	case cbMsgFormatListResponse:
		// Server acknowledged our CB_FORMAT_LIST.

	case cbMsgFormatDataRequest:
		s.onCliprdrFormatDataRequest(body)

	case cbMsgFormatDataResponse:
		s.onCliprdrFormatDataResponse(msgFlags, body)

	case cbMsgFileContentsRequest:
		s.onCliprdrFileContentsRequest(body)

	case cbMsgFileContentsResponse:
		s.onCliprdrFileContentsResponse(msgFlags, body)

	case cbMsgLockClipData, cbMsgUnlockClipData, cbMsgTempDirectory:
		// Accepted no-op: staged files remain pinned in memory until replaced.
	}
}

func (s *RDPSession) onCliprdrServerCaps(body []byte) {
	if len(body) < 4 {
		return
	}
	cSets := int(binary.LittleEndian.Uint16(body[0:2]))
	pos := 4
	s.clip.mu.Lock()
	defer s.clip.mu.Unlock()
	for i := 0; i < cSets && pos+4 <= len(body); i++ {
		capType := binary.LittleEndian.Uint16(body[pos : pos+2])
		capLen := int(binary.LittleEndian.Uint16(body[pos+2 : pos+4]))
		if capLen < 4 || pos+capLen > len(body) {
			break
		}
		if capType == cbCapsTypeGeneral && capLen >= 12 {
			flags := binary.LittleEndian.Uint32(body[pos+8 : pos+12])
			s.clip.serverLongNames = (flags & cbUseLongFormatNames) != 0
			s.clip.serverFileStreams = (flags & cbStreamFileClipEnabled) != 0
			s.clip.serverCanLock = (flags & cbCanLockClipData) != 0
			s.clip.serverHugeFiles = (flags & cbHugeFileSupportEnabled) != 0
			s.plog.Logf("CLIPRDR: server caps flags=0x%08X (longNames=%v fileStream=%v canLock=%v hugeFiles=%v)",
				flags, s.clip.serverLongNames, s.clip.serverFileStreams, s.clip.serverCanLock, s.clip.serverHugeFiles)
		}
		pos += capLen
	}
}

func (s *RDPSession) onCliprdrMonitorReady() {
	s.clip.mu.Lock()
	var clientFlags uint32 = cbStreamFileClipEnabled | cbFileClipNoFilePaths | cbHugeFileSupportEnabled
	if s.clip.serverLongNames {
		clientFlags |= cbUseLongFormatNames
	}
	if s.clip.serverCanLock {
		clientFlags |= cbCanLockClipData
	}
	s.clip.ready = true
	s.clip.mu.Unlock()

	// 1. Send Client Clipboard Capabilities PDU (16-byte body: cCapabilitiesSets=1, pad=0, GeneralCapSet=12B)
	var capsBody [16]byte
	binary.LittleEndian.PutUint16(capsBody[0:2], 1)
	binary.LittleEndian.PutUint16(capsBody[4:6], cbCapsTypeGeneral)
	binary.LittleEndian.PutUint16(capsBody[6:8], 12)
	binary.LittleEndian.PutUint32(capsBody[8:12], cbCapsVersion2)
	binary.LittleEndian.PutUint32(capsBody[12:16], clientFlags)
	_ = s.sendCliprdrPDU(cbMsgClipCaps, 0, capsBody[:])

	// 2. Send initial Format List PDU completing CLIPRDR initialization handshake
	_ = s.advertiseLocalClipboardFormats()
	s.plog.Logf("CLIPRDR: clipboard channel ready (bidirectional OS native file & text Ctrl+C/Ctrl+V enabled)")
}

func (s *RDPSession) advertiseLocalClipboardFormats() error {
	s.clip.mu.Lock()
	if !s.clip.ready {
		s.clip.mu.Unlock()
		return nil
	}
	longNames := s.clip.serverLongNames
	mode := s.clip.mode
	s.clip.mu.Unlock()

	type fmtDef struct {
		id   uint32
		name string
	}
	var defs []fmtDef
	switch mode {
	case "text":
		defs = []fmtDef{
			{id: cfUnicodeText, name: ""},
			{id: cfText, name: ""},
		}
	case "files":
		defs = []fmtDef{
			{id: localFmtFileGroupDescriptorW, name: "FileGroupDescriptorW"},
			{id: localFmtFileContents, name: "FileContents"},
		}
	}

	var buf bytes.Buffer
	for _, d := range defs {
		var idBytes [4]byte
		binary.LittleEndian.PutUint32(idBytes[:], d.id)
		buf.Write(idBytes[:])
		if longNames {
			if d.name != "" {
				buf.Write(encodeUTF16LENullTerm(d.name))
			} else {
				buf.Write([]byte{0, 0})
			}
		} else {
			var shortName [32]byte
			if d.name != "" {
				u := utf16LEBytes(d.name)
				if len(u) > 30 {
					u = u[:30]
				}
				copy(shortName[:], u)
			}
			buf.Write(shortName[:])
		}
	}
	return s.sendCliprdrPDU(cbMsgFormatList, 0, buf.Bytes())
}

func (s *RDPSession) onCliprdrServerFormatList(msgFlags uint16, body []byte) {
	s.clip.mu.Lock()
	longNames := s.clip.serverLongNames
	canLock := s.clip.serverCanLock
	prevLockID := s.clip.activeLockID
	s.clip.activeLockID = 0
	s.clip.mu.Unlock()

	if prevLockID != 0 {
		var unlk [4]byte
		binary.LittleEndian.PutUint32(unlk[0:4], prevLockID)
		_ = s.sendCliprdrPDU(cbMsgUnlockClipData, 0, unlk[:])
	}

	var fgdID, fcID uint32
	hasUnicodeText := false
	hasANSIText := false

	pos := 0
	if longNames {
		for pos+6 <= len(body) {
			fmtID := binary.LittleEndian.Uint32(body[pos : pos+4])
			pos += 4
			var name string
			if (msgFlags & cbASCIIFmtNames) != 0 {
				end := bytes.IndexByte(body[pos:], 0)
				if end < 0 {
					name = string(body[pos:])
					pos = len(body)
				} else {
					name = string(body[pos : pos+end])
					pos += end + 1
				}
			} else {
				name, pos = readUTF16LENullTermAt(body, pos)
			}
			switch {
			case strings.EqualFold(name, "FileGroupDescriptorW"):
				fgdID = fmtID
			case strings.EqualFold(name, "FileContents"):
				fcID = fmtID
			case fmtID == cfUnicodeText:
				hasUnicodeText = true
			case fmtID == cfText:
				hasANSIText = true
			}
		}
	} else {
		for pos+36 <= len(body) {
			fmtID := binary.LittleEndian.Uint32(body[pos : pos+4])
			rawName := body[pos+4 : pos+36]
			pos += 36
			var name string
			if (msgFlags & cbASCIIFmtNames) != 0 {
				if idx := bytes.IndexByte(rawName, 0); idx >= 0 {
					rawName = rawName[:idx]
				}
				name = string(rawName)
			} else {
				name, _ = readUTF16LENullTermAt(rawName, 0)
			}
			switch {
			case strings.EqualFold(name, "FileGroupDescriptorW"):
				fgdID = fmtID
			case strings.EqualFold(name, "FileContents"):
				fcID = fmtID
			case fmtID == cfUnicodeText:
				hasUnicodeText = true
			case fmtID == cfText:
				hasANSIText = true
			}
		}
	}

	// Mandatory per MS-RDPECLIP §3.1.5.2: respond with CB_FORMAT_LIST_RESPONSE (CB_RESPONSE_OK) immediately.
	_ = s.sendCliprdrPDU(cbMsgFormatListResponse, cbResponseOK, nil)

	var newLockID uint32
	if fgdID != 0 && canLock {
		newLockID = s.clip.nextLockID.Add(1)
		var lk [4]byte
		binary.LittleEndian.PutUint32(lk[0:4], newLockID)
		_ = s.sendCliprdrPDU(cbMsgLockClipData, 0, lk[:])
	}

	s.clip.mu.Lock()
	s.clip.serverFGDFormatID = fgdID
	s.clip.serverFCFormatID = fcID
	s.clip.activeLockID = newLockID
	var reqFmt uint32
	if fgdID != 0 {
		reqFmt = fgdID
	} else if hasUnicodeText {
		reqFmt = cfUnicodeText
	} else if hasANSIText {
		reqFmt = cfText
	}
	s.clip.pendingReqFormatID = reqFmt
	s.clip.mu.Unlock()

	if reqFmt != 0 {
		var req [4]byte
		binary.LittleEndian.PutUint32(req[0:4], reqFmt)
		_ = s.sendCliprdrPDU(cbMsgFormatDataRequest, 0, req[:])
	}
}

func (s *RDPSession) onCliprdrFormatDataRequest(body []byte) {
	if len(body) < 4 {
		_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseFail, nil)
		return
	}
	reqFmt := binary.LittleEndian.Uint32(body[0:4])

	s.clip.mu.Lock()
	mode := s.clip.mode
	txt := s.clip.localText
	files := append([]stagedClipFile{}, s.clip.stagedFiles...)
	s.clip.mu.Unlock()

	switch reqFmt {
	case cfUnicodeText:
		if mode != "text" {
			_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseFail, nil)
			return
		}
		norm := normalizeCRLF(txt)
		_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseOK, encodeUTF16LENullTerm(norm))

	case cfText:
		if mode != "text" {
			_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseFail, nil)
			return
		}
		norm := append([]byte(normalizeCRLF(txt)), 0)
		_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseOK, norm)

	case localFmtFileGroupDescriptorW:
		if mode != "files" || len(files) == 0 {
			_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseFail, nil)
			return
		}
		payload := encodeCliprdrFileList(files)
		s.plog.Logf("CLIPRDR: sent FileGroupDescriptorW (%d items, %d bytes) for remote Paste", len(files), len(payload))
		_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseOK, payload)

	default:
		_ = s.sendCliprdrPDU(cbMsgFormatDataResponse, cbResponseFail, nil)
	}
}

func (s *RDPSession) onCliprdrFileContentsRequest(body []byte) {
	if len(body) < 24 {
		_ = s.sendCliprdrPDU(cbMsgFileContentsResponse, cbResponseFail, nil)
		return
	}
	streamID := binary.LittleEndian.Uint32(body[0:4])
	lindex := int(int32(binary.LittleEndian.Uint32(body[4:8])))
	dwFlags := binary.LittleEndian.Uint32(body[8:12])
	posLow := binary.LittleEndian.Uint32(body[12:16])
	posHigh := binary.LittleEndian.Uint32(body[16:20])
	cbRequested := int(binary.LittleEndian.Uint32(body[20:24]))

	failWithStream := func() {
		var resp [4]byte
		binary.LittleEndian.PutUint32(resp[0:4], streamID)
		_ = s.sendCliprdrPDU(cbMsgFileContentsResponse, cbResponseFail, resp[:])
	}

	s.clip.mu.Lock()
	var item stagedClipFile
	ok := s.clip.mode == "files" && lindex >= 0 && lindex < len(s.clip.stagedFiles)
	if ok {
		item = s.clip.stagedFiles[lindex]
	}
	s.clip.mu.Unlock()

	if !ok || item.IsDir {
		failWithStream()
		return
	}

	switch dwFlags {
	case fileContentsSize:
		fi, err := os.Stat(item.LocalPath)
		size := uint64(max(0, item.Size))
		if err == nil {
			size = uint64(max(0, fi.Size()))
		}
		var resp [12]byte
		binary.LittleEndian.PutUint32(resp[0:4], streamID)
		binary.LittleEndian.PutUint64(resp[4:12], size)
		_ = s.sendCliprdrPDU(cbMsgFileContentsResponse, cbResponseOK, resp[:])

	case fileContentsRange:
		offset := int64((uint64(posHigh) << 32) | uint64(posLow))
		if cbRequested < 0 {
			failWithStream()
			return
		}
		if cbRequested > 8*1024*1024 {
			cbRequested = 8 * 1024 * 1024
		}
		f, err := os.Open(item.LocalPath)
		if err != nil {
			failWithStream()
			return
		}
		defer f.Close()

		buf := make([]byte, 4+cbRequested)
		binary.LittleEndian.PutUint32(buf[0:4], streamID)
		n, readErr := f.ReadAt(buf[4:], offset)
		if readErr != nil && readErr != io.EOF {
			failWithStream()
			return
		}
		_ = s.sendCliprdrPDU(cbMsgFileContentsResponse, cbResponseOK, buf[:4+n])

	default:
		failWithStream()
	}
}

func (s *RDPSession) onCliprdrFormatDataResponse(msgFlags uint16, body []byte) {
	if (msgFlags & cbResponseOK) == 0 {
		return
	}
	s.clip.mu.Lock()
	reqFmt := s.clip.pendingReqFormatID
	fgdID := s.clip.serverFGDFormatID
	onText := s.clip.onRemoteText
	s.clip.pendingReqFormatID = 0
	s.clip.mu.Unlock()

	if reqFmt == cfUnicodeText || reqFmt == cfText {
		var txt string
		if reqFmt == cfUnicodeText {
			txt, _ = readUTF16LENullTermAt(body, 0)
		} else {
			if idx := bytes.IndexByte(body, 0); idx >= 0 {
				txt = string(body[:idx])
			} else {
				txt = string(body)
			}
		}
		txt = strings.ReplaceAll(txt, "\r\n", "\n")
		s.clip.mu.Lock()
		s.clip.remoteText = txt
		s.clip.mu.Unlock()
		s.plog.Logf("CLIPRDR: received remote text clipboard (%d chars) -> Host OS clipboard", len(txt))
		if onText != nil && txt != "" {
			go onText(txt)
		}
		return
	}

	if fgdID != 0 && reqFmt == fgdID {
		descs := decodeCliprdrFileList(body)
		if len(descs) == 0 {
			return
		}
		s.plog.Logf("CLIPRDR: remote Windows copied %d item(s) -> streaming to local OS File Clipboard", len(descs))
		s.startRemoteClipboardFilePull(descs)
	}
}

func pruneOldClipboardStagingDirs(baseClipRoot string, keep int) {
	entries, err := os.ReadDir(baseClipRoot)
	if err != nil {
		return
	}
	var batchDirs []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".stage_") {
			batchDirs = append(batchDirs, filepath.Join(baseClipRoot, e.Name()))
		}
	}
	if len(batchDirs) <= keep {
		return
	}
	sort.Strings(batchDirs)
	for _, old := range batchDirs[:len(batchDirs)-keep] {
		_ = os.RemoveAll(old)
	}
}

func topLevelComponent(relWinPath string) string {
	norm := strings.Trim(strings.ReplaceAll(relWinPath, "/", `\`), `\`)
	if norm == "" {
		return ""
	}
	if idx := strings.IndexByte(norm, '\\'); idx >= 0 {
		return norm[:idx]
	}
	return norm
}

func (s *RDPSession) startRemoteClipboardFilePull(descs []remoteClipFileDesc) {
	mirrorRoot := filepath.Join(s.SharedDriveDir(), "RemoteClipboard")
	_ = os.MkdirAll(mirrorRoot, 0o755)
	pruneOldClipboardStagingDirs(mirrorRoot, 5)

	batchNum := s.clip.nextBatch.Add(1)
	batchRoot := filepath.Join(mirrorRoot, fmt.Sprintf(".stage_%04d", batchNum))
	_ = os.MkdirAll(batchRoot, 0o755)

	var streamFiles []remoteClipFileDesc
	var materialized []string
	var topOrder []string
	seenTop := make(map[string]bool)

	for _, d := range descs {
		relOS := filepath.FromSlash(strings.ReplaceAll(d.RelWinPath, `\`, "/"))
		safePath, err := resolveSafeSubpath(batchRoot, relOS)
		if err != nil {
			continue
		}
		if top := topLevelComponent(d.RelWinPath); top != "" {
			lowTop := strings.ToLower(top)
			if !seenTop[lowTop] {
				seenTop[lowTop] = true
				if topSafe, tErr := resolveSafeSubpath(batchRoot, top); tErr == nil {
					topOrder = append(topOrder, topSafe)
				}
			}
		}

		if d.IsDir {
			_ = os.MkdirAll(safePath, 0o755)
			if mirrorPath, mErr := resolveSafeSubpath(mirrorRoot, relOS); mErr == nil {
				_ = os.MkdirAll(mirrorPath, 0o755)
			}
			materialized = append(materialized, safePath)
			continue
		}

		_ = os.MkdirAll(filepath.Dir(safePath), 0o755)

		// Crucial fix for Windows Explorer: ONLY treat a file as 0-byte empty if FD_FILESIZE (0x40) was explicitly set AND Size == 0!
		// When Windows Explorer omits FD_FILESIZE (!d.HasSize), we MUST query FILECONTENTS_SIZE (0x01) first!
		if d.HasSize && d.Size == 0 {
			_ = os.WriteFile(safePath, nil, 0o644)
			if mirrorPath, mErr := resolveSafeSubpath(mirrorRoot, relOS); mErr == nil {
				_ = os.MkdirAll(filepath.Dir(mirrorPath), 0o755)
				_ = os.WriteFile(mirrorPath, nil, 0o644)
			}
			materialized = append(materialized, safePath)
			continue
		}

		if !d.HasSize {
			d.NeedSizeQuery = true
			streamFiles = append(streamFiles, d)
			continue
		}
		if d.Size <= 512*1024*1024 {
			streamFiles = append(streamFiles, d)
		}
	}

	s.clip.mu.Lock()
	lockID := s.clip.activeLockID
	s.clip.remoteFiles = materialized
	s.clip.pull = pendingRemotePull{
		batchRoot:  batchRoot,
		mirrorRoot: mirrorRoot,
		topOrder:   topOrder,
		files:      streamFiles,
		curIdx:     0,
		lockID:     lockID,
		active:     len(streamFiles) > 0,
	}
	s.clip.mu.Unlock()

	if len(streamFiles) > 0 {
		s.requestNextRemoteFileChunk()
	} else {
		s.completeRemoteFilePullBatch()
	}
}

func (s *RDPSession) requestNextRemoteFileChunk() {
	s.clip.mu.Lock()
	if !s.clip.pull.active || s.clip.pull.curIdx >= len(s.clip.pull.files) {
		s.clip.pull.active = false
		s.clip.mu.Unlock()
		s.completeRemoteFilePullBatch()
		return
	}
	target := s.clip.pull.files[s.clip.pull.curIdx]
	sid := s.clip.nextStream.Add(1)
	s.clip.pull.streamID = sid
	lockID := s.clip.pull.lockID
	useLockID := lockID != 0 && !s.clip.pull.omitLockIDFallback

	var dwFlags uint32
	var offset uint64
	var cbRequested uint32

	if target.NeedSizeQuery {
		s.clip.pull.awaitingSize = true
		dwFlags = fileContentsSize
		offset = 0
		cbRequested = 8
	} else {
		s.clip.pull.awaitingSize = false
		dwFlags = fileContentsRange
		offset = s.clip.pull.curOffset
		rem := uint64(0)
		if target.Size > offset {
			rem = target.Size - offset
		}
		cbRequested = uint32(min(rem, 256*1024))
		if cbRequested == 0 {
			cbRequested = 64 * 1024
		}
	}
	s.clip.mu.Unlock()

	reqLen := 24
	if useLockID {
		reqLen = 28
	}
	req := make([]byte, reqLen)
	binary.LittleEndian.PutUint32(req[0:4], sid)
	binary.LittleEndian.PutUint32(req[4:8], uint32(target.Index))
	binary.LittleEndian.PutUint32(req[8:12], dwFlags)
	binary.LittleEndian.PutUint32(req[12:16], uint32(offset))
	binary.LittleEndian.PutUint32(req[16:20], uint32(offset>>32))
	binary.LittleEndian.PutUint32(req[20:24], cbRequested)
	if useLockID {
		binary.LittleEndian.PutUint32(req[24:28], lockID)
	}
	_ = s.sendCliprdrPDU(cbMsgFileContentsRequest, 0, req)
}

func (s *RDPSession) onCliprdrFileContentsResponse(msgFlags uint16, body []byte) {
	if len(body) < 4 {
		return
	}
	sid := binary.LittleEndian.Uint32(body[0:4])
	chunk := body[4:]

	s.clip.mu.Lock()
	if !s.clip.pull.active || s.clip.pull.streamID != sid || s.clip.pull.curIdx >= len(s.clip.pull.files) {
		s.clip.mu.Unlock()
		return
	}

	idx := s.clip.pull.curIdx
	target := s.clip.pull.files[idx]

	// Handle FILECONTENTS_SIZE response (8-byte uint64 file size)
	if s.clip.pull.awaitingSize {
		if (msgFlags&cbResponseOK) == 0 || len(chunk) < 8 {
			// If 28-byte clipDataId request was rejected by a non-locking server, retry once with 24-byte request!
			if s.clip.pull.lockID != 0 && !s.clip.pull.omitLockIDFallback {
				s.clip.pull.omitLockIDFallback = true
				s.clip.mu.Unlock()
				s.requestNextRemoteFileChunk()
				return
			}
			// Fallback: try direct 64KB FILECONTENTS_RANGE read until EOF
			s.clip.pull.awaitingSize = false
			s.clip.pull.files[idx].NeedSizeQuery = false
			s.clip.pull.files[idx].HasSize = false
			s.clip.pull.files[idx].Size = 512 * 1024 * 1024
			s.clip.mu.Unlock()
			s.requestNextRemoteFileChunk()
			return
		}

		actualSize := binary.LittleEndian.Uint64(chunk[0:8])
		s.clip.pull.awaitingSize = false
		s.clip.pull.files[idx].NeedSizeQuery = false
		s.clip.pull.files[idx].HasSize = true
		s.clip.pull.files[idx].Size = actualSize
		target = s.clip.pull.files[idx]

		if actualSize == 0 || actualSize > 512*1024*1024 {
			if actualSize == 0 {
				s.finalizePulledRemoteFileLocked(target)
			}
			s.clip.pull.curIdx++
			s.clip.pull.curOffset = 0
			s.clip.pull.curBuf.Reset()
			more := s.clip.pull.curIdx < len(s.clip.pull.files)
			s.clip.pull.active = more
			s.clip.mu.Unlock()
			if more {
				s.requestNextRemoteFileChunk()
			} else {
				s.completeRemoteFilePullBatch()
			}
			return
		}
		s.clip.mu.Unlock()
		s.requestNextRemoteFileChunk()
		return
	}

	// Handle FILECONTENTS_RANGE response
	if (msgFlags&cbResponseOK) == 0 || len(chunk) == 0 {
		if (msgFlags&cbResponseOK) == 0 && s.clip.pull.curOffset == 0 && s.clip.pull.lockID != 0 && !s.clip.pull.omitLockIDFallback {
			s.clip.pull.omitLockIDFallback = true
			s.clip.mu.Unlock()
			s.requestNextRemoteFileChunk()
			return
		}
		s.finalizePulledRemoteFileLocked(target)
		s.clip.pull.curIdx++
		s.clip.pull.curOffset = 0
		s.clip.pull.curBuf.Reset()
		more := s.clip.pull.curIdx < len(s.clip.pull.files)
		s.clip.pull.active = more
		s.clip.mu.Unlock()
		if more {
			s.requestNextRemoteFileChunk()
		} else {
			s.completeRemoteFilePullBatch()
		}
		return
	}

	s.clip.pull.curBuf.Write(chunk)
	s.clip.pull.curOffset += uint64(len(chunk))
	// Complete when curOffset reaches known Size, OR when unknown-size stream returns a short (< 64KB) final chunk
	doneFile := (target.HasSize && s.clip.pull.curOffset >= target.Size) || (!target.HasSize && len(chunk) < 64*1024)
	var more bool
	var savedBytes int
	if doneFile {
		savedBytes = s.clip.pull.curBuf.Len()
		s.finalizePulledRemoteFileLocked(target)
		s.clip.pull.curIdx++
		s.clip.pull.curOffset = 0
		s.clip.pull.curBuf.Reset()
		more = s.clip.pull.curIdx < len(s.clip.pull.files)
		s.clip.pull.active = more
	} else {
		more = true
	}
	s.clip.mu.Unlock()

	if doneFile {
		s.plog.Logf("CLIPRDR: pulled remote file %q (%d bytes)", target.RelWinPath, savedBytes)
	}
	if more {
		s.requestNextRemoteFileChunk()
	} else {
		s.completeRemoteFilePullBatch()
	}
}

func (s *RDPSession) finalizePulledRemoteFileLocked(target remoteClipFileDesc) {
	relOS := filepath.FromSlash(strings.ReplaceAll(target.RelWinPath, `\`, "/"))
	data := s.clip.pull.curBuf.Bytes()

	if s.clip.pull.batchRoot != "" {
		if safePath, err := resolveSafeSubpath(s.clip.pull.batchRoot, relOS); err == nil {
			_ = os.MkdirAll(filepath.Dir(safePath), 0o755)
			if wErr := os.WriteFile(safePath, data, 0o644); wErr == nil {
				if !target.ModTime.IsZero() {
					_ = os.Chtimes(safePath, target.ModTime, target.ModTime)
				}
				s.clip.remoteFiles = append(s.clip.remoteFiles, safePath)
			}
		}
	}

	// Also mirror into <SharedDriveDir>/RemoteClipboard/<RelWinPath> so users see it immediately in Filer!
	if s.clip.pull.mirrorRoot != "" {
		if mirrorPath, err := resolveSafeSubpath(s.clip.pull.mirrorRoot, relOS); err == nil {
			_ = os.MkdirAll(filepath.Dir(mirrorPath), 0o755)
			if wErr := os.WriteFile(mirrorPath, data, 0o644); wErr == nil && !target.ModTime.IsZero() {
				_ = os.Chtimes(mirrorPath, target.ModTime, target.ModTime)
			}
		}
	}
}

func (s *RDPSession) completeRemoteFilePullBatch() {
	s.clip.mu.Lock()
	lockID := s.clip.pull.lockID
	if s.clip.activeLockID == lockID {
		s.clip.activeLockID = 0
	}
	s.clip.pull.lockID = 0
	s.clip.pull.active = false

	var readyTop []string
	for _, p := range s.clip.pull.topOrder {
		if _, err := os.Stat(p); err == nil {
			if abs, aErr := filepath.Abs(p); aErr == nil {
				readyTop = append(readyTop, abs)
			} else {
				readyTop = append(readyTop, p)
			}
		}
	}
	s.clip.remoteTopFiles = readyTop
	if len(readyTop) > 0 {
		s.clip.remoteBatchSeq++
	}
	onFiles := s.clip.onRemoteFiles
	s.clip.mu.Unlock()

	if lockID != 0 {
		var unlk [4]byte
		binary.LittleEndian.PutUint32(unlk[0:4], lockID)
		_ = s.sendCliprdrPDU(cbMsgUnlockClipData, 0, unlk[:])
	}

	if len(readyTop) > 0 {
		s.plog.Logf("CLIPRDR: placed %d remote item(s) onto Host OS native File Clipboard (ready for local Ctrl+V / Paste!)", len(readyTop))
		if onFiles != nil {
			go onFiles(append([]string(nil), readyTop...))
		}
	}
}

// SetRemoteClipboardCallbacks registers hooks fired immediately whenever text or files copied on the remote
// Windows desktop arrive over [MS-RDPECLIP], allowing the Host OS clipboard (`CF_HDROP` / `NSPasteboard` / `FileList`)
// to be populated natively so local `Ctrl+V` / Right-Click -> Paste works identically to `mstsc.exe`.
func (s *RDPSession) SetRemoteClipboardCallbacks(onText func(text string), onFiles func(topLevelPaths []string)) {
	s.clip.mu.Lock()
	s.clip.onRemoteText = onText
	s.clip.onRemoteFiles = onFiles
	s.clip.mu.Unlock()
}

// SendClipboard pushes Unicode text to the remote Windows clipboard via [MS-RDPECLIP] CB_FORMAT_LIST.
func (s *RDPSession) SendClipboard(text string) error {
	if s.viewOnly {
		return nil
	}
	s.clip.mu.Lock()
	s.clip.mode = "text"
	s.clip.localText = text
	s.clip.stagedFiles = nil
	s.clip.mu.Unlock()
	return s.advertiseLocalClipboardFormats()
}

// SendClipboardFiles stages one or more local files or folders onto the RDP [MS-RDPECLIP] clipboard
// so the user can press Ctrl+V or right-click -> Paste directly inside remote Windows Explorer / Desktop.
func (s *RDPSession) SendClipboardFiles(localPaths []string) (int, error) {
	if s.viewOnly {
		return 0, fmt.Errorf("rdp session is in view-only mode")
	}
	var staged []stagedClipFile
	seenRel := make(map[string]bool)

	for _, rawP := range localPaths {
		cleanP := filepath.Clean(strings.TrimSpace(rawP))
		if cleanP == "" {
			continue
		}
		fi, err := os.Stat(cleanP)
		if err != nil {
			return 0, err
		}
		baseParent := filepath.Dir(cleanP)
		err = filepath.Walk(cleanP, func(p string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info == nil {
				return nil
			}
			rel, rErr := filepath.Rel(baseParent, p)
			if rErr != nil || rel == "." || rel == "" {
				rel = filepath.Base(p)
			}
			winRel := strings.ReplaceAll(filepath.ToSlash(rel), "/", `\`)
			if len(utf16.Encode([]rune(winRel))) >= 259 {
				return nil
			}
			key := strings.ToLower(winRel)
			if seenRel[key] {
				return nil
			}
			seenRel[key] = true
			sz := info.Size()
			if info.IsDir() {
				sz = 0
			}
			staged = append(staged, stagedClipFile{
				RelWinPath: winRel,
				LocalPath:  p,
				Size:       max(0, sz),
				ModTime:    info.ModTime(),
				IsDir:      info.IsDir(),
			})
			return nil
		})
		if err != nil {
			return 0, err
		}
		_ = fi
	}
	if len(staged) == 0 {
		return 0, fmt.Errorf("no readable local files selected for RDP clipboard")
	}

	s.clip.mu.Lock()
	s.clip.mode = "files"
	s.clip.stagedFiles = staged
	s.clip.mu.Unlock()

	if err := s.advertiseLocalClipboardFormats(); err != nil {
		return 0, err
	}
	s.plog.Logf("CLIPRDR: staged %d local file/folder item(s) -> ready to Ctrl+V / Paste in remote Windows", len(staged))
	return len(staged), nil
}

// RemoteClipboardText returns the most recent Unicode text copied inside the remote Windows session.
func (s *RDPSession) RemoteClipboardText() string {
	s.clip.mu.Lock()
	defer s.clip.mu.Unlock()
	return s.clip.remoteText
}

// RemoteClipboardFiles returns all materialized local file/folder paths pulled from remote Windows Ctrl+C.
func (s *RDPSession) RemoteClipboardFiles() []string {
	s.clip.mu.Lock()
	defer s.clip.mu.Unlock()
	return append([]string{}, s.clip.remoteFiles...)
}

// RemoteClipboardTopFiles returns the top-level local absolute paths of the most recent remote Ctrl+C copy batch,
// formatted for native OS file clipboard (`CF_HDROP` / `NSPasteboard` / `text/uri-list`) pasting.
func (s *RDPSession) RemoteClipboardTopFiles() []string {
	s.clip.mu.Lock()
	defer s.clip.mu.Unlock()
	return append([]string{}, s.clip.remoteTopFiles...)
}

// RemoteClipboardBatchSeq returns the monotonic batch counter incremented whenever a remote file copy pull finishes.
func (s *RDPSession) RemoteClipboardBatchSeq() uint64 {
	s.clip.mu.Lock()
	defer s.clip.mu.Unlock()
	return s.clip.remoteBatchSeq
}

func encodeCliprdrFileList(files []stagedClipFile) []byte {
	out := make([]byte, 4+len(files)*cliprdrFileDescriptorBytes)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(files)))
	for i, f := range files {
		rec := out[4+i*cliprdrFileDescriptorBytes : 4+(i+1)*cliprdrFileDescriptorBytes]
		flags := fdAttributes | fdWriteTime | fdShowProgressUI
		attrs := winFileAttrArchive
		if f.IsDir {
			attrs = winFileAttrDirectory
		} else {
			flags |= fdFileSize
		}
		binary.LittleEndian.PutUint32(rec[0:4], flags)
		binary.LittleEndian.PutUint32(rec[36:40], attrs)
		binary.LittleEndian.PutUint64(rec[56:64], timeToWinFiletime(f.ModTime))
		uSize := uint64(max(0, f.Size))
		binary.LittleEndian.PutUint32(rec[64:68], uint32(uSize>>32))
		binary.LittleEndian.PutUint32(rec[68:72], uint32(uSize))
		copy(rec[72:592], utf16LEFixed(f.RelWinPath, 520))
	}
	return out
}

func decodeCliprdrFileList(body []byte) []remoteClipFileDesc {
	if len(body) < 4 {
		return nil
	}
	cnt := int(binary.LittleEndian.Uint32(body[0:4]))
	pos := 4
	var out []remoteClipFileDesc
	for i := 0; i < cnt && pos+cliprdrFileDescriptorBytes <= len(body); i++ {
		rec := body[pos : pos+cliprdrFileDescriptorBytes]
		pos += cliprdrFileDescriptorBytes
		flags := binary.LittleEndian.Uint32(rec[0:4])
		rawAttrs := binary.LittleEndian.Uint32(rec[36:40])
		ft := binary.LittleEndian.Uint64(rec[56:64])
		sizeHi := binary.LittleEndian.Uint32(rec[64:68])
		sizeLo := binary.LittleEndian.Uint32(rec[68:72])
		name, _ := readUTF16LENullTermAt(rec[72:592], 0)
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		isDir := (flags&fdAttributes) != 0 && (rawAttrs&winFileAttrDirectory) != 0
		hasSize := !isDir && (flags&fdFileSize) != 0
		var sz uint64
		if hasSize {
			sz = (uint64(sizeHi) << 32) | uint64(sizeLo)
		}
		out = append(out, remoteClipFileDesc{
			Index:      i,
			RelWinPath: name,
			Size:       sz,
			HasSize:    hasSize,
			ModTime:    winFiletimeToTime(ft),
			IsDir:      isDir,
		})
	}
	return out
}

func timeToWinFiletime(t time.Time) uint64 {
	if t.IsZero() {
		t = time.Now()
	}
	ns100 := t.UTC().UnixNano() / 100
	if ns100+windowsEpochDiff100ns <= 0 {
		return windowsEpochDiff100ns
	}
	return uint64(ns100 + windowsEpochDiff100ns)
}

func winFiletimeToTime(ft uint64) time.Time {
	if ft <= windowsEpochDiff100ns {
		return time.Time{}
	}
	ns := int64(ft-windowsEpochDiff100ns) * 100
	return time.Unix(0, ns)
}

func encodeUTF16LENullTerm(s string) []byte {
	codes := utf16.Encode([]rune(s))
	out := make([]byte, (len(codes)+1)*2)
	for i, c := range codes {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

func readUTF16LENullTermAt(b []byte, start int) (string, int) {
	var codes []uint16
	pos := start
	for pos+2 <= len(b) {
		u := binary.LittleEndian.Uint16(b[pos : pos+2])
		pos += 2
		if u == 0 {
			break
		}
		codes = append(codes, u)
	}
	return string(utf16.Decode(codes)), pos
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
