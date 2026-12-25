/**
 * @file rdp_rdpdr_vfs.go
 * @brief Zero-CGO [MS-RDPEFS] ("rdpdr") Filesystem Redirection (`\\tsclient\myterm`) and
 *        `protocol.VFSSession` graphical Filer integration for RDP remote desktop sessions.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"myterm/pkg/protocol"
)

// [MS-RDPEFS] Component, PacketId, Capability, Device, IRP, and NTSTATUS constants.
const (
	rdpdrCtypCore uint16 = 0x4472

	pakidCoreServerAnnounce     uint16 = 0x496E
	pakidCoreClientIDConfirm    uint16 = 0x4343
	pakidCoreClientName         uint16 = 0x434E
	pakidCoreDeviceListAnnounce uint16 = 0x4441
	pakidCoreDeviceReply        uint16 = 0x6472
	pakidCoreDeviceIORequest    uint16 = 0x4952
	pakidCoreDeviceIOCompletion uint16 = 0x4943
	pakidCoreServerCapability   uint16 = 0x5350
	pakidCoreClientCapability   uint16 = 0x4350
	pakidCoreUserLoggedOn       uint16 = 0x554C

	rdpdrCapGeneralType uint16 = 0x0001
	rdpdrCapDriveType   uint16 = 0x0003

	rdpdrDtypFilesystem uint32 = 0x00000008
	rdpdrDeviceID uint32 = 1

	// IRP Major / Minor Functions (MS-RDPEFS §2.2.1.4)
	irpMJCreate                 uint32 = 0x00000000
	irpMJClose                  uint32 = 0x00000002
	irpMJRead                   uint32 = 0x00000003
	irpMJWrite                  uint32 = 0x00000004
	irpMJQueryInformation       uint32 = 0x00000005
	irpMJSetInformation         uint32 = 0x00000006
	irpMJFlushBuffers           uint32 = 0x00000009
	irpMJQueryVolumeInformation uint32 = 0x0000000A
	irpMJDirectoryControl       uint32 = 0x0000000C
	irpMJDeviceControl          uint32 = 0x0000000E
	irpMJLockControl            uint32 = 0x00000011

	irpMNQueryDirectory uint32 = 0x00000001

	// CreateDisposition values (MS-SMB2 / MS-RDPEFS)
	fileSupersede   uint32 = 0x00000000
	fileOpen        uint32 = 0x00000001
	fileCreate      uint32 = 0x00000002
	fileOpenIf      uint32 = 0x00000003
	fileOverwrite   uint32 = 0x00000004
	fileOverwriteIf uint32 = 0x00000005

	// CreateOptions bits
	fileDirectoryFile    uint32 = 0x00000001
	fileNonDirectoryFile uint32 = 0x00000040
	fileDeleteOnClose    uint32 = 0x00001000

	// Create Response Information codes
	infoFileSuperseded  byte = 0x00
	infoFileOpened      byte = 0x01
	infoFileCreated     byte = 0x02
	infoFileOverwritten byte = 0x03

	// File / Directory / Volume Information Classes ([MS-FSCC])
	fsInfoDirectory            uint32 = 1
	fsInfoFullDirectory        uint32 = 2
	fsInfoBothDirectory        uint32 = 3
	fsInfoBasic                uint32 = 4
	fsInfoStandard             uint32 = 5
	fsInfoInternal             uint32 = 6
	fsInfoEa                   uint32 = 7
	fsInfoRename               uint32 = 10
	fsInfoNames                uint32 = 12
	fsInfoDisposition          uint32 = 13
	fsInfoAllocation           uint32 = 19
	fsInfoEndOfFile            uint32 = 20
	fsInfoAttributeTag         uint32 = 35

	fsVolInfoVolume    uint32 = 1
	fsVolInfoSize      uint32 = 3
	fsVolInfoDevice    uint32 = 4
	fsVolInfoAttribute uint32 = 5
	fsVolInfoFullSize  uint32 = 7

	// NTSTATUS codes ([MS-ERREF] §2.3)
	ntStatusSuccess               uint32 = 0x00000000
	ntStatusNoMoreFiles           uint32 = 0x80000006
	ntStatusUnsuccessful          uint32 = 0xC0000001
	ntStatusNotImplemented        uint32 = 0xC0000002
	ntStatusInvalidInfoClass      uint32 = 0xC0000003
	ntStatusInvalidParameter      uint32 = 0xC000000D
	ntStatusNoSuchFile            uint32 = 0xC000000F
	ntStatusInvalidDeviceRequest  uint32 = 0xC0000010
	ntStatusAccessDenied          uint32 = 0xC0000022
	ntStatusObjectNameInvalid     uint32 = 0xC0000033
	ntStatusObjectNameNotFound    uint32 = 0xC0000034
	ntStatusObjectNameCollision   uint32 = 0xC0000035
	ntStatusObjectPathNotFound    uint32 = 0xC000003A
	ntStatusFileIsADirectory      uint32 = 0xC00000BA
	ntStatusNotSupported          uint32 = 0xC00000BB
	ntStatusDirectoryNotEmpty     uint32 = 0xC0000101
	ntStatusNotADirectory         uint32 = 0xC0000103
)

var (
	_ protocol.VFSSession         = (*RDPSession)(nil)
	_ DesktopFileClipboardSession = (*RDPSession)(nil)
)

type rdpdrOpenHandle struct {
	id            uint32
	localPath     string
	relPath       string
	isDir         bool
	file          *os.File
	deleteOnClose bool

	dirEntries []rdpdrDirItem
	dirCursor  int
	dirPattern string
}

type rdpdrDirItem struct {
	name    string
	size    int64
	modTime time.Time
	isDir   bool
}

type rdpdrDriveState struct {
	mu             sync.Mutex
	rootDir        string
	clientID       uint32
	versionMinor   uint16
	capsExchanged  bool
	driveAnnounced bool
	driveMounted   bool

	nextFileID atomic.Uint32
	handles    map[uint32]*rdpdrOpenHandle
}

func defaultRDPSharedDriveDir(host string) string {
	safeHost := strings.Map(func(r rune) rune {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			return r
		default:
			return '_'
		}
	}, strings.TrimSpace(host))
	if safeHost == "" {
		safeHost = "default"
	}
	base, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(base) == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, ".myterm", "rdp-drives", safeHost)
	if err := os.MkdirAll(filepath.Join(dir, "RemoteClipboard"), 0o755); err != nil {
		fallback := filepath.Join(os.TempDir(), "myterm-rdp-drives", safeHost)
		_ = os.MkdirAll(filepath.Join(fallback, "RemoteClipboard"), 0o755)
		return fallback
	}
	return dir
}

func (s *RDPSession) initVirtualChannels(host, customSharedDir string, clipCh, rdpdrCh uint16) {
	s.vcReasm = newVCReassembler()
	s.cliprdrChID = clipCh
	s.rdpdrChID = rdpdrCh

	root := strings.TrimSpace(customSharedDir)
	if root == "" {
		root = defaultRDPSharedDriveDir(host)
	} else {
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
		_ = os.MkdirAll(filepath.Join(root, "RemoteClipboard"), 0o755)
	}

	s.drive.mu.Lock()
	s.drive.rootDir = root
	s.drive.handles = make(map[uint32]*rdpdrOpenHandle)
	s.drive.mu.Unlock()
}

// SharedDriveDir returns the local directory mapped into remote Windows as `\\tsclient\myterm`
// and exposed graphically in myterm's Filer VFS Filer panel.
func (s *RDPSession) SharedDriveDir() string {
	s.drive.mu.Lock()
	defer s.drive.mu.Unlock()
	if s.drive.rootDir == "" {
		s.drive.rootDir = defaultRDPSharedDriveDir("rdp")
	}
	return s.drive.rootDir
}

// SetSharedDriveDir switches the local directory backing `\\tsclient\myterm` and myterm's Filer VFS Filer.
func (s *RDPSession) SetSharedDriveDir(localDir string) error {
	clean := strings.TrimSpace(localDir)
	if clean == "" {
		return fmt.Errorf("shared drive directory cannot be empty")
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(abs, "RemoteClipboard"), 0o755); err != nil {
		return err
	}
	s.drive.mu.Lock()
	s.drive.rootDir = abs
	s.drive.mu.Unlock()
	s.plog.Logf("RDPDR: mapped \\\\tsclient\\myterm local root -> %s", abs)
	return nil
}

func (s *RDPSession) closeDriveHandles() {
	s.drive.mu.Lock()
	defer s.drive.mu.Unlock()
	for id, h := range s.drive.handles {
		if h.file != nil {
			_ = h.file.Close()
			h.file = nil
		}
		delete(s.drive.handles, id)
	}
}

func (s *RDPSession) sendRdpdrPDU(packetID uint16, body []byte) error {
	if s.rdpdrChID == 0 {
		return nil
	}
	out := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint16(out[0:2], rdpdrCtypCore)
	binary.LittleEndian.PutUint16(out[2:4], packetID)
	copy(out[4:], body)
	return s.writeVirtualChannel(s.rdpdrChID, false, out)
}

func (s *RDPSession) handleRdpdrChannelPDU(pdu []byte) {
	if len(pdu) < 4 {
		return
	}
	comp := binary.LittleEndian.Uint16(pdu[0:2])
	pktID := binary.LittleEndian.Uint16(pdu[2:4])
	if comp != rdpdrCtypCore {
		return
	}
	body := pdu[4:]

	switch pktID {
	case pakidCoreServerAnnounce:
		if len(body) < 8 {
			return
		}
		verMinor := binary.LittleEndian.Uint16(body[2:4])
		clientID := binary.LittleEndian.Uint32(body[4:8])
		if verMinor > 0x000C {
			verMinor = 0x000C
		}
		s.drive.mu.Lock()
		s.drive.clientID = clientID
		s.drive.versionMinor = verMinor
		s.drive.capsExchanged = false
		s.drive.driveAnnounced = false
		s.drive.mu.Unlock()

		// 1. Reply with DR_CORE_CLIENT_ANNOUNCE_RSP (PAKID_CORE_CLIENTID_CONFIRM)
		var confirm [8]byte
		binary.LittleEndian.PutUint16(confirm[0:2], 0x0001)
		binary.LittleEndian.PutUint16(confirm[2:4], verMinor)
		binary.LittleEndian.PutUint32(confirm[4:8], clientID)
		_ = s.sendRdpdrPDU(pakidCoreClientIDConfirm, confirm[:])

		// 2. Send DR_CORE_CLIENT_NAME_REQ (PAKID_CORE_CLIENT_NAME)
		compName := encodeUTF16LENullTerm("MYTERM")
		nameBody := make([]byte, 12+len(compName))
		binary.LittleEndian.PutUint32(nameBody[0:4], 1) // UnicodeFlag = 1
		binary.LittleEndian.PutUint32(nameBody[4:8], 0) // CodePage = 0
		binary.LittleEndian.PutUint32(nameBody[8:12], uint32(len(compName)))
		copy(nameBody[12:], compName)
		_ = s.sendRdpdrPDU(pakidCoreClientName, nameBody)

	case pakidCoreServerCapability:
		s.drive.mu.Lock()
		verMinor := s.drive.versionMinor
		if verMinor == 0 {
			verMinor = 0x000C
		}
		s.drive.capsExchanged = true
		s.drive.mu.Unlock()

		// Reply with DR_CORE_CAPABILITY_RSP (numCapabilities=2: CAP_GENERAL_TYPE 44B + CAP_DRIVE_TYPE 8B)
		var caps bytes.Buffer
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], 2) // numCapabilities = 2
		caps.Write(hdr[:])

		var genCap [44]byte
		binary.LittleEndian.PutUint16(genCap[0:2], rdpdrCapGeneralType)
		binary.LittleEndian.PutUint16(genCap[2:4], 44)
		binary.LittleEndian.PutUint32(genCap[4:8], 0x00000002) // GENERAL_CAPABILITY_VERSION_02
		binary.LittleEndian.PutUint32(genCap[8:12], 0x00000002) // OS_TYPE_WINNT
		binary.LittleEndian.PutUint32(genCap[12:16], 0)
		binary.LittleEndian.PutUint16(genCap[16:18], 1)
		binary.LittleEndian.PutUint16(genCap[18:20], verMinor)
		binary.LittleEndian.PutUint32(genCap[20:24], 0x0000FFFF) // ioCode1
		binary.LittleEndian.PutUint32(genCap[24:28], 0)
		binary.LittleEndian.PutUint32(genCap[28:32], 0x00000007) // REMOVE | DISPLAY_NAME | USER_LOGGEDON
		caps.Write(genCap[:])

		var drvCap [8]byte
		binary.LittleEndian.PutUint16(drvCap[0:2], rdpdrCapDriveType)
		binary.LittleEndian.PutUint16(drvCap[2:4], 8)
		binary.LittleEndian.PutUint32(drvCap[4:8], 0x00000002) // DRIVE_CAPABILITY_VERSION_02
		caps.Write(drvCap[:])

		_ = s.sendRdpdrPDU(pakidCoreClientCapability, caps.Bytes())

	case pakidCoreUserLoggedOn, pakidCoreClientIDConfirm:
		s.drive.mu.Lock()
		shouldAnnounce := s.drive.capsExchanged && !s.drive.driveAnnounced && (pktID == pakidCoreUserLoggedOn || s.drive.versionMinor < 0x000C || pktID == pakidCoreClientIDConfirm)
		if shouldAnnounce {
			s.drive.driveAnnounced = true
		}
		rootDir := s.drive.rootDir
		s.drive.mu.Unlock()

		if shouldAnnounce {
			var ann [24]byte // DeviceCount(4) + DEVICE_ANNOUNCE(20)
			binary.LittleEndian.PutUint32(ann[0:4], 1)
			binary.LittleEndian.PutUint32(ann[4:8], rdpdrDtypFilesystem)
			binary.LittleEndian.PutUint32(ann[8:12], rdpdrDeviceID)
			copy(ann[12:20], "myterm\x00\x00")
			binary.LittleEndian.PutUint32(ann[20:24], 0) // DeviceDataLength = 0 -> universal V1/V2 PreferredDosName!
			_ = s.sendRdpdrPDU(pakidCoreDeviceListAnnounce, ann[:])
			s.plog.Logf("RDPDR: announced redirected filesystem \\\\tsclient\\myterm -> %s", rootDir)
		}

	case pakidCoreDeviceReply:
		if len(body) >= 8 {
			devID := binary.LittleEndian.Uint32(body[0:4])
			resCode := binary.LittleEndian.Uint32(body[4:8])
			if devID == rdpdrDeviceID && resCode == 0 {
				s.drive.mu.Lock()
				s.drive.driveMounted = true
				s.drive.mu.Unlock()
				s.plog.Logf("RDPDR: Windows mounted \\\\tsclient\\myterm (DeviceId=%d) SUCCEEDED", devID)
			} else {
				s.plog.Logf("RDPDR: DeviceReply DeviceId=%d ResultCode=0x%08X", devID, resCode)
			}
		}

	case pakidCoreDeviceIORequest:
		s.handleRdpdrIORequest(body)
	}
}

func (s *RDPSession) sendRdpdrIOCompletion(deviceID, completionID, ioStatus uint32, extra []byte) {
	body := make([]byte, 12+len(extra))
	binary.LittleEndian.PutUint32(body[0:4], deviceID)
	binary.LittleEndian.PutUint32(body[4:8], completionID)
	binary.LittleEndian.PutUint32(body[8:12], ioStatus)
	copy(body[12:], extra)
	_ = s.sendRdpdrPDU(pakidCoreDeviceIOCompletion, body)
}

func (s *RDPSession) handleRdpdrIORequest(body []byte) {
	if len(body) < 20 {
		return
	}
	devID := binary.LittleEndian.Uint32(body[0:4])
	fileID := binary.LittleEndian.Uint32(body[4:8])
	compID := binary.LittleEndian.Uint32(body[8:12])
	major := binary.LittleEndian.Uint32(body[12:16])
	minor := binary.LittleEndian.Uint32(body[16:20])
	payload := body[20:]

	if devID != rdpdrDeviceID {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, make([]byte, 5))
		return
	}

	switch major {
	case irpMJCreate:
		s.irpDriveCreate(devID, compID, payload)
	case irpMJClose:
		s.irpDriveClose(devID, fileID, compID)
	case irpMJRead:
		s.irpDriveRead(devID, fileID, compID, payload)
	case irpMJWrite:
		s.irpDriveWrite(devID, fileID, compID, payload)
	case irpMJQueryInformation:
		s.irpDriveQueryInfo(devID, fileID, compID, payload)
	case irpMJSetInformation:
		s.irpDriveSetInfo(devID, fileID, compID, payload)
	case irpMJQueryVolumeInformation:
		s.irpDriveQueryVolumeInfo(devID, compID, payload)
	case irpMJDirectoryControl:
		if minor == irpMNQueryDirectory {
			s.irpDriveQueryDirectory(devID, fileID, compID, payload)
		} else {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusNotSupported, make([]byte, 5))
		}
	case irpMJFlushBuffers, irpMJLockControl:
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, make([]byte, 5))
	case irpMJDeviceControl:
		var out [4]byte
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, out[:])
	default:
		s.sendRdpdrIOCompletion(devID, compID, ntStatusNotSupported, make([]byte, 5))
	}
}

func resolveSafeSubpath(rootDir, rel string) (string, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	cleaned := strings.TrimLeft(strings.ReplaceAll(rel, `\`, "/"), "/")
	if cleaned == "" || cleaned == "." {
		return absRoot, nil
	}
	target, err := filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(cleaned)))
	if err != nil {
		return "", err
	}
	relCheck, err := filepath.Rel(absRoot, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes shared root")
	}
	return target, nil
}

func (s *RDPSession) irpDriveCreate(devID, compID uint32, payload []byte) {
	var failOut [5]byte
	if len(payload) < 32 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, failOut[:])
		return
	}
	desiredAccess := binary.LittleEndian.Uint32(payload[0:4])
	// allocationSize := binary.LittleEndian.Uint64(payload[4:12])
	// fileAttrs := binary.LittleEndian.Uint32(payload[12:16])
	createDisp := binary.LittleEndian.Uint32(payload[20:24])
	createOpts := binary.LittleEndian.Uint32(payload[24:28])
	pathLen := int(binary.LittleEndian.Uint32(payload[28:32]))
	if pathLen < 0 || 32+pathLen > len(payload) {
		pathLen = max(0, len(payload)-32)
	}
	winPath, _ := readUTF16LENullTermAt(payload[32:32+pathLen], 0)
	relSlash := strings.Trim(strings.ReplaceAll(winPath, `\`, "/"), "/")

	root := s.SharedDriveDir()
	localPath, err := resolveSafeSubpath(root, relSlash)
	if err != nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
		return
	}

	if s.viewOnly && (createDisp != fileOpen || (desiredAccess&0x40010006) != 0 && createDisp != fileOpen) {
		// In viewOnly mode allow pure reads (FILE_OPEN without write/delete creation)
		if createDisp != fileOpen {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
			return
		}
	}

	fi, statErr := os.Stat(localPath)
	exists := statErr == nil
	wantDir := (createOpts & fileDirectoryFile) != 0
	wantNonDir := (createOpts & fileNonDirectoryFile) != 0
	if relSlash == "" {
		wantDir = true
	}

	if exists {
		if wantDir && !fi.IsDir() {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusNotADirectory, failOut[:])
			return
		}
		if wantNonDir && fi.IsDir() {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusFileIsADirectory, failOut[:])
			return
		}
	} else {
		parentDir := filepath.Dir(localPath)
		if pfi, pErr := os.Stat(parentDir); pErr != nil || !pfi.IsDir() {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectPathNotFound, failOut[:])
			return
		}
	}

	infoCode := infoFileOpened
	isDir := exists && fi.IsDir()
	var osFile *os.File

	if wantDir || isDir {
		switch createDisp {
		case fileOpen:
			if !exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameNotFound, failOut[:])
				return
			}
		case fileCreate:
			if exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameCollision, failOut[:])
				return
			}
			if err := os.Mkdir(localPath, 0o755); err != nil {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
				return
			}
			infoCode = infoFileCreated
		case fileOpenIf:
			if !exists {
				if err := os.Mkdir(localPath, 0o755); err != nil {
					s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
					return
				}
				infoCode = infoFileCreated
			}
		default:
			if !exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameNotFound, failOut[:])
				return
			}
		}
		isDir = true
	} else {
		wantWrite := (desiredAccess & (0x00000002 | 0x00000004 | 0x00010000 | 0x40000000 | 0x10000000)) != 0
		if s.viewOnly {
			wantWrite = false
		}
		openFlags := os.O_RDONLY
		if wantWrite {
			openFlags = os.O_RDWR
		}

		switch createDisp {
		case fileOpen:
			if !exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameNotFound, failOut[:])
				return
			}
		case fileCreate:
			if exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameCollision, failOut[:])
				return
			}
			openFlags = os.O_RDWR | os.O_CREATE | os.O_EXCL
			infoCode = infoFileCreated
		case fileOpenIf:
			if !exists {
				openFlags = os.O_RDWR | os.O_CREATE
				infoCode = infoFileCreated
			}
		case fileOverwrite:
			if !exists {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameNotFound, failOut[:])
				return
			}
			openFlags = os.O_RDWR | os.O_TRUNC
			infoCode = infoFileOverwritten
		case fileOverwriteIf, fileSupersede:
			openFlags = os.O_RDWR | os.O_CREATE | os.O_TRUNC
			if exists {
				if createDisp == fileSupersede {
					infoCode = infoFileSuperseded
				} else {
					infoCode = infoFileOverwritten
				}
			} else {
				infoCode = infoFileCreated
			}
		}

		f, oErr := os.OpenFile(localPath, openFlags, 0o644)
		if oErr != nil && openFlags == os.O_RDWR {
			// Fallback to O_RDONLY if file is read-only on host OS
			f, oErr = os.Open(localPath)
		}
		if oErr != nil {
			st := ntStatusAccessDenied
			if os.IsNotExist(oErr) {
				st = ntStatusObjectNameNotFound
			}
			s.sendRdpdrIOCompletion(devID, compID, st, failOut[:])
			return
		}
		osFile = f
	}

	fid := s.drive.nextFileID.Add(1)
	h := &rdpdrOpenHandle{
		id:            fid,
		localPath:     localPath,
		relPath:       relSlash,
		isDir:         isDir,
		file:          osFile,
		deleteOnClose: (createOpts&fileDeleteOnClose) != 0 && !s.viewOnly,
	}
	s.drive.mu.Lock()
	s.drive.handles[fid] = h
	s.drive.mu.Unlock()

	var rsp [5]byte
	binary.LittleEndian.PutUint32(rsp[0:4], fid)
	rsp[4] = infoCode
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, rsp[:])
}

func (s *RDPSession) irpDriveClose(devID, fileID, compID uint32) {
	s.drive.mu.Lock()
	h, ok := s.drive.handles[fileID]
	if ok {
		delete(s.drive.handles, fileID)
	}
	root := s.drive.rootDir
	s.drive.mu.Unlock()

	if ok {
		if h.file != nil {
			_ = h.file.Close()
		}
		if h.deleteOnClose && h.localPath != "" && h.localPath != root {
			_ = os.Remove(h.localPath)
		}
	}
	var pad [5]byte
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, pad[:])
}

func (s *RDPSession) irpDriveRead(devID, fileID, compID uint32, payload []byte) {
	if len(payload) < 12 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, make([]byte, 4))
		return
	}
	readLen64 := uint64(binary.LittleEndian.Uint32(payload[0:4]))
	offset := int64(binary.LittleEndian.Uint64(payload[4:12]))
	if offset < 0 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, make([]byte, 4))
		return
	}
	if readLen64 > 4*1024*1024 {
		readLen64 = 4 * 1024 * 1024
	}
	readLen := int(readLen64)

	s.drive.mu.Lock()
	h := s.drive.handles[fileID]
	s.drive.mu.Unlock()
	if h == nil || h.file == nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, make([]byte, 4))
		return
	}

	out := make([]byte, 4+readLen)
	n, err := h.file.ReadAt(out[4:], offset)
	if err != nil && err != io.EOF {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusUnsuccessful, make([]byte, 4))
		return
	}
	binary.LittleEndian.PutUint32(out[0:4], uint32(n))
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, out[:4+n])
}

func (s *RDPSession) irpDriveWrite(devID, fileID, compID uint32, payload []byte) {
	var failOut [5]byte
	if s.viewOnly {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
		return
	}
	if len(payload) < 32 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, failOut[:])
		return
	}
	writeLen64 := uint64(binary.LittleEndian.Uint32(payload[0:4]))
	offset := int64(binary.LittleEndian.Uint64(payload[4:12]))
	if offset < 0 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, failOut[:])
		return
	}
	if writeLen64 > uint64(len(payload)-32) {
		writeLen64 = uint64(len(payload) - 32)
	}
	data := payload[32 : 32+int(writeLen64)]

	s.drive.mu.Lock()
	h := s.drive.handles[fileID]
	s.drive.mu.Unlock()
	if h == nil || h.file == nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, failOut[:])
		return
	}

	n, err := h.file.WriteAt(data, offset)
	if err != nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, failOut[:])
		return
	}
	var rsp [5]byte
	binary.LittleEndian.PutUint32(rsp[0:4], uint32(n))
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, rsp[:])
}

func winAttrsForFileInfo(fi os.FileInfo, name string) uint32 {
	if fi.IsDir() {
		if strings.HasPrefix(name, ".") && name != "." && name != ".." {
			return winFileAttrDirectory | winFileAttrHidden
		}
		return winFileAttrDirectory
	}
	attrs := winFileAttrArchive
	if strings.HasPrefix(name, ".") {
		attrs |= winFileAttrHidden
	}
	if fi.Mode().Perm()&0o200 == 0 {
		attrs |= winFileAttrReadOnly
	}
	return attrs
}

func (s *RDPSession) irpDriveQueryInfo(devID, fileID, compID uint32, payload []byte) {
	var emptyRsp [5]byte
	if len(payload) < 8 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, emptyRsp[:])
		return
	}
	infoClass := binary.LittleEndian.Uint32(payload[0:4])

	s.drive.mu.Lock()
	h := s.drive.handles[fileID]
	s.drive.mu.Unlock()
	if h == nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, emptyRsp[:])
		return
	}

	fi, err := os.Stat(h.localPath)
	if err != nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameNotFound, emptyRsp[:])
		return
	}
	ft := timeToWinFiletime(fi.ModTime())
	attrs := winAttrsForFileInfo(fi, filepath.Base(h.localPath))
	sz := max(int64(0), fi.Size())
	if fi.IsDir() {
		sz = 0
	}

	var buf []byte
	switch infoClass {
	case fsInfoBasic: // 36 bytes (Reserved MUST NOT be present in MS-RDPEFS!)
		buf = make([]byte, 36)
		binary.LittleEndian.PutUint64(buf[0:8], ft)
		binary.LittleEndian.PutUint64(buf[8:16], ft)
		binary.LittleEndian.PutUint64(buf[16:24], ft)
		binary.LittleEndian.PutUint64(buf[24:32], ft)
		binary.LittleEndian.PutUint32(buf[32:36], attrs)

	case fsInfoStandard: // 22 bytes (Reserved MUST NOT be present in MS-RDPEFS!)
		buf = make([]byte, 22)
		alloc := ((sz + 4095) / 4096) * 4096
		binary.LittleEndian.PutUint64(buf[0:8], uint64(alloc))
		binary.LittleEndian.PutUint64(buf[8:16], uint64(sz))
		binary.LittleEndian.PutUint32(buf[16:20], 1)
		if h.deleteOnClose {
			buf[20] = 1
		}
		if fi.IsDir() {
			buf[21] = 1
		}

	case fsInfoAttributeTag:
		buf = make([]byte, 8)
		binary.LittleEndian.PutUint32(buf[0:4], attrs)

	case fsInfoInternal:
		buf = make([]byte, 8)
		binary.LittleEndian.PutUint64(buf[0:8], uint64(h.id))

	case fsInfoEa:
		buf = make([]byte, 4)

	default:
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidInfoClass, emptyRsp[:])
		return
	}

	rsp := make([]byte, 4+len(buf))
	binary.LittleEndian.PutUint32(rsp[0:4], uint32(len(buf)))
	copy(rsp[4:], buf)
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, rsp)
}

func (s *RDPSession) irpDriveSetInfo(devID, fileID, compID uint32, payload []byte) {
	var okRsp [5]byte
	if s.viewOnly {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, okRsp[:])
		return
	}
	if len(payload) < 32 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, okRsp[:])
		return
	}
	infoClass := binary.LittleEndian.Uint32(payload[0:4])
	setLen := int(binary.LittleEndian.Uint32(payload[4:8]))
	if setLen < 0 || 32+setLen > len(payload) {
		setLen = max(0, len(payload)-32)
	}
	setBuf := payload[32 : 32+setLen]
	binary.LittleEndian.PutUint32(okRsp[0:4], uint32(setLen))

	s.drive.mu.Lock()
	h := s.drive.handles[fileID]
	root := s.drive.rootDir
	s.drive.mu.Unlock()
	if h == nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, okRsp[:])
		return
	}

	switch infoClass {
	case fsInfoBasic:
		if len(setBuf) >= 24 {
			wt := binary.LittleEndian.Uint64(setBuf[16:24])
			if wt > windowsEpochDiff100ns && wt != 0xFFFFFFFFFFFFFFFF {
				mt := winFiletimeToTime(wt)
				_ = os.Chtimes(h.localPath, mt, mt)
			}
		}
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, okRsp[:])

	case fsInfoEndOfFile, fsInfoAllocation:
		if len(setBuf) >= 8 {
			newSz := int64(binary.LittleEndian.Uint64(setBuf[0:8]))
			if newSz >= 0 {
				if h.file != nil {
					_ = h.file.Truncate(newSz)
				} else {
					_ = os.Truncate(h.localPath, newSz)
				}
			}
		}
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, okRsp[:])

	case fsInfoDisposition:
		del := true
		if len(setBuf) >= 1 {
			del = setBuf[0] != 0
		}
		if del && h.isDir && h.localPath != root {
			entries, _ := os.ReadDir(h.localPath)
			if len(entries) > 0 {
				s.sendRdpdrIOCompletion(devID, compID, ntStatusDirectoryNotEmpty, okRsp[:])
				return
			}
		}
		s.drive.mu.Lock()
		h.deleteOnClose = del
		s.drive.mu.Unlock()
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, okRsp[:])

	case fsInfoRename: // RDP_FILE_RENAME_INFORMATION: ReplaceIfExists(1) + RootDir(1) + FileNameLength(4) + FileName
		if len(setBuf) < 6 {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, okRsp[:])
			return
		}
		replace := setBuf[0] != 0
		fnLen := int(binary.LittleEndian.Uint32(setBuf[2:6]))
		if fnLen < 0 || 6+fnLen > len(setBuf) {
			fnLen = len(setBuf) - 6
		}
		newWinName, _ := readUTF16LENullTermAt(setBuf[6:6+fnLen], 0)
		newRel := strings.Trim(strings.ReplaceAll(newWinName, `\`, "/"), "/")
		dstPath, err := resolveSafeSubpath(root, newRel)
		if err != nil || dstPath == root {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, okRsp[:])
			return
		}
		if _, err := os.Stat(dstPath); err == nil && !replace {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectNameCollision, okRsp[:])
			return
		}
		if h.file != nil {
			_ = h.file.Close()
			h.file = nil
		}
		if err := os.Rename(h.localPath, dstPath); err != nil {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusAccessDenied, okRsp[:])
			return
		}
		s.drive.mu.Lock()
		h.localPath = dstPath
		h.relPath = newRel
		s.drive.mu.Unlock()
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, okRsp[:])

	default:
		s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, okRsp[:])
	}
}

func (s *RDPSession) irpDriveQueryVolumeInfo(devID, compID uint32, payload []byte) {
	var emptyRsp [5]byte
	if len(payload) < 8 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, emptyRsp[:])
		return
	}
	infoClass := binary.LittleEndian.Uint32(payload[0:4])
	var buf []byte

	switch infoClass {
	case fsVolInfoVolume: // 17 bytes + label UTF-16LE (NO Reserved byte in MS-RDPEFS!)
		label := utf16LEBytes("myterm")
		buf = make([]byte, 17+len(label))
		binary.LittleEndian.PutUint64(buf[0:8], timeToWinFiletime(s.started))
		binary.LittleEndian.PutUint32(buf[8:12], 0x4D59544D) // Serial "MYTM"
		binary.LittleEndian.PutUint32(buf[12:16], uint32(len(label)))
		buf[16] = 0 // SupportsObjects = FALSE
		copy(buf[17:], label)

	case fsVolInfoSize: // 24 bytes
		buf = make([]byte, 24)
		binary.LittleEndian.PutUint64(buf[0:8], 64*1024*1024) // TotalAllocationUnits (~256 GB @ 4KB)
		binary.LittleEndian.PutUint64(buf[8:16], 32*1024*1024)
		binary.LittleEndian.PutUint32(buf[16:20], 8)   // SectorsPerAllocationUnit
		binary.LittleEndian.PutUint32(buf[20:24], 512) // BytesPerSector

	case fsVolInfoFullSize: // 32 bytes
		buf = make([]byte, 32)
		binary.LittleEndian.PutUint64(buf[0:8], 64*1024*1024)
		binary.LittleEndian.PutUint64(buf[8:16], 32*1024*1024)
		binary.LittleEndian.PutUint64(buf[16:24], 32*1024*1024)
		binary.LittleEndian.PutUint32(buf[24:28], 8)
		binary.LittleEndian.PutUint32(buf[28:32], 512)

	case fsVolInfoDevice: // 8 bytes
		buf = make([]byte, 8)
		binary.LittleEndian.PutUint32(buf[0:4], 0x00000007) // FILE_DEVICE_DISK
		binary.LittleEndian.PutUint32(buf[4:8], 0x00000010) // FILE_REMOTE_DEVICE

	case fsVolInfoAttribute: // 12 bytes + FileSystemName UTF-16LE
		fsName := utf16LEBytes("NTFS")
		buf = make([]byte, 12+len(fsName))
		// FILE_CASE_PRESERVED_NAMES(2) | FILE_UNICODE_ON_DISK(4)
		binary.LittleEndian.PutUint32(buf[0:4], 0x00000006)
		binary.LittleEndian.PutUint32(buf[4:8], 255)
		binary.LittleEndian.PutUint32(buf[8:12], uint32(len(fsName)))
		copy(buf[12:], fsName)

	default:
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidInfoClass, emptyRsp[:])
		return
	}

	rsp := make([]byte, 4+len(buf))
	binary.LittleEndian.PutUint32(rsp[0:4], uint32(len(buf)))
	copy(rsp[4:], buf)
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, rsp)
}

func winWildcardMatch(pattern, name string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" || p == "*.*" {
		return true
	}
	// Translate DOS wildcard '<' ('*') and '>' ('?') conventions too
	p = strings.ReplaceAll(p, "<", "*")
	p = strings.ReplaceAll(p, ">", "?")
	p = strings.ReplaceAll(p, `"`, ".")
	return wildcardMatchFold([]rune(p), []rune(strings.ToLower(name)))
}

func wildcardMatchFold(pat, str []rune) bool {
	for len(pat) > 0 {
		switch pat[0] {
		case '*':
			for len(pat) > 0 && pat[0] == '*' {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(str); i++ {
				if wildcardMatchFold(pat, str[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(str) == 0 {
				return false
			}
			pat = pat[1:]
			str = str[1:]
		default:
			if len(str) == 0 || pat[0] != str[0] {
				return false
			}
			pat = pat[1:]
			str = str[1:]
		}
	}
	return len(str) == 0
}

func (s *RDPSession) irpDriveQueryDirectory(devID, fileID, compID uint32, payload []byte) {
	var emptyRsp [5]byte
	if len(payload) < 32 {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidParameter, emptyRsp[:])
		return
	}
	infoClass := binary.LittleEndian.Uint32(payload[0:4])
	initialQuery := payload[4] != 0
	pathLen := int(binary.LittleEndian.Uint32(payload[5:9]))
	if pathLen < 0 || 32+pathLen > len(payload) {
		pathLen = max(0, len(payload)-32)
	}

	s.drive.mu.Lock()
	h := s.drive.handles[fileID]
	s.drive.mu.Unlock()
	if h == nil {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidDeviceRequest, emptyRsp[:])
		return
	}

	if initialQuery {
		rawQueryPath, _ := readUTF16LENullTermAt(payload[32:32+pathLen], 0)
		pattern := "*"
		if idx := strings.LastIndexAny(rawQueryPath, `\/`); idx >= 0 {
			pattern = rawQueryPath[idx+1:]
		} else if rawQueryPath != "" {
			pattern = rawQueryPath
		}
		if pattern == "" {
			pattern = "*"
		}

		dirEntries, err := os.ReadDir(h.localPath)
		if err != nil {
			s.sendRdpdrIOCompletion(devID, compID, ntStatusObjectPathNotFound, emptyRsp[:])
			return
		}
		var list []rdpdrDirItem
		now := time.Now()
		if dFi, sErr := os.Stat(h.localPath); sErr == nil {
			now = dFi.ModTime()
		}
		if winWildcardMatch(pattern, ".") {
			list = append(list, rdpdrDirItem{name: ".", modTime: now, isDir: true})
		}
		if winWildcardMatch(pattern, "..") {
			list = append(list, rdpdrDirItem{name: "..", modTime: now, isDir: true})
		}
		for _, de := range dirEntries {
			nm := de.Name()
			if !winWildcardMatch(pattern, nm) {
				continue
			}
			info, iErr := de.Info()
			var sz int64
			mt := now
			isDir := de.IsDir()
			if iErr == nil && info != nil {
				isDir = info.IsDir()
				if !isDir {
					sz = max(0, info.Size())
				}
				mt = info.ModTime()
			}
			list = append(list, rdpdrDirItem{
				name:    nm,
				size:    sz,
				modTime: mt,
				isDir:   isDir,
			})
		}

		s.drive.mu.Lock()
		h.dirPattern = pattern
		h.dirEntries = list
		h.dirCursor = 0
		s.drive.mu.Unlock()
	}

	s.drive.mu.Lock()
	if h.dirCursor >= len(h.dirEntries) {
		s.drive.mu.Unlock()
		st := ntStatusNoMoreFiles
		if initialQuery {
			st = ntStatusNoSuchFile
		}
		s.sendRdpdrIOCompletion(devID, compID, st, emptyRsp[:])
		return
	}
	item := h.dirEntries[h.dirCursor]
	h.dirCursor++
	s.drive.mu.Unlock()

	rec, ok := encodeRdpdrDirEntry(infoClass, item)
	if !ok {
		s.sendRdpdrIOCompletion(devID, compID, ntStatusInvalidInfoClass, emptyRsp[:])
		return
	}
	rsp := make([]byte, 4+len(rec))
	binary.LittleEndian.PutUint32(rsp[0:4], uint32(len(rec)))
	copy(rsp[4:], rec)
	s.sendRdpdrIOCompletion(devID, compID, ntStatusSuccess, rsp)
}

func encodeRdpdrDirEntry(infoClass uint32, item rdpdrDirItem) ([]byte, bool) {
	nameBytes := encodeUTF16LENoNull(item.name)
	ft := timeToWinFiletime(item.modTime)
	attrs := winFileAttrArchive
	if item.isDir {
		attrs = winFileAttrDirectory
	}
	if strings.HasPrefix(item.name, ".") && item.name != "." && item.name != ".." {
		attrs |= winFileAttrHidden
	}
	alloc := ((item.size + 4095) / 4096) * 4096

	switch infoClass {
	case fsInfoBothDirectory: // 93-byte header + FileName (NO Reserved byte in MS-RDPEFS!)
		buf := make([]byte, 93+len(nameBytes))
		binary.LittleEndian.PutUint64(buf[8:16], ft)
		binary.LittleEndian.PutUint64(buf[16:24], ft)
		binary.LittleEndian.PutUint64(buf[24:32], ft)
		binary.LittleEndian.PutUint64(buf[32:40], ft)
		binary.LittleEndian.PutUint64(buf[40:48], uint64(item.size))
		binary.LittleEndian.PutUint64(buf[48:56], uint64(alloc))
		binary.LittleEndian.PutUint32(buf[56:60], attrs)
		binary.LittleEndian.PutUint32(buf[60:64], uint32(len(nameBytes)))
		// EaSize = 0 (buf[64:68]), ShortNameLength = 0 (buf[68]), ShortName = 24 zero bytes (buf[69:93])
		copy(buf[93:], nameBytes)
		return buf, true

	case fsInfoFullDirectory: // 68-byte header + FileName
		buf := make([]byte, 68+len(nameBytes))
		binary.LittleEndian.PutUint64(buf[8:16], ft)
		binary.LittleEndian.PutUint64(buf[16:24], ft)
		binary.LittleEndian.PutUint64(buf[24:32], ft)
		binary.LittleEndian.PutUint64(buf[32:40], ft)
		binary.LittleEndian.PutUint64(buf[40:48], uint64(item.size))
		binary.LittleEndian.PutUint64(buf[48:56], uint64(alloc))
		binary.LittleEndian.PutUint32(buf[56:60], attrs)
		binary.LittleEndian.PutUint32(buf[60:64], uint32(len(nameBytes)))
		copy(buf[68:], nameBytes)
		return buf, true

	case fsInfoDirectory: // 64-byte header + FileName
		buf := make([]byte, 64+len(nameBytes))
		binary.LittleEndian.PutUint64(buf[8:16], ft)
		binary.LittleEndian.PutUint64(buf[16:24], ft)
		binary.LittleEndian.PutUint64(buf[24:32], ft)
		binary.LittleEndian.PutUint64(buf[32:40], ft)
		binary.LittleEndian.PutUint64(buf[40:48], uint64(item.size))
		binary.LittleEndian.PutUint64(buf[48:56], uint64(alloc))
		binary.LittleEndian.PutUint32(buf[56:60], attrs)
		binary.LittleEndian.PutUint32(buf[60:64], uint32(len(nameBytes)))
		copy(buf[64:], nameBytes)
		return buf, true

	case fsInfoNames: // 12-byte header + FileName
		buf := make([]byte, 12+len(nameBytes))
		binary.LittleEndian.PutUint32(buf[8:12], uint32(len(nameBytes)))
		copy(buf[12:], nameBytes)
		return buf, true

	default:
		return nil, false
	}
}

func encodeUTF16LENoNull(s string) []byte {
	codes := utf16.Encode([]rune(s))
	out := make([]byte, len(codes)*2)
	for i, c := range codes {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

// ============================================================================
// protocol.VFSSession Implementation on *RDPSession (Filer Panel Support)
// ============================================================================
//
// Exposes the live bidirectional RDP Shared Drive (`\\tsclient\myterm`) and
// `/RemoteClipboard` inside myterm's left Filer panel. Uploading
// or dragging any file into Filer immediately writes it to the mapped shared
// drive AND stages it onto the remote Windows clipboard (`Ctrl+V` / Paste)!

func normalizeVFSPath(p string) string {
	cleaned := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if cleaned == "" || cleaned == "." {
		return "/"
	}
	return cleaned
}

func (s *RDPSession) resolveVFSLocalPath(vfsPath string) (string, string, error) {
	vp := normalizeVFSPath(vfsPath)
	lp, err := resolveSafeSubpath(s.SharedDriveDir(), strings.TrimPrefix(vp, "/"))
	return vp, lp, err
}

func (s *RDPSession) Pwd(ctx context.Context) (string, error) {
	if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
		if pwd, err := sftpVFS.Pwd(ctx); err == nil && pwd != "" {
			return normalizeRemoteWinVFSPath(pwd), nil
		}
	}
	if resp, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{Op: "pwd"}); err == nil {
		if resp.Home != "" {
			return normalizeRemoteWinVFSPath(resp.Home), nil
		}
		if resp.Pwd != "" {
			return normalizeRemoteWinVFSPath(resp.Pwd), nil
		}
	}
	return "/", nil
}

func (s *RDPSession) readLocalSharedDir(vfsPath string) ([]protocol.FileEntry, error) {
	vp, lp, err := s.resolveVFSLocalPath(vfsPath)
	if err != nil {
		return nil, err
	}
	if vp == "/" {
		_ = os.MkdirAll(filepath.Join(lp, "RemoteClipboard"), 0o755)
	}
	entries, err := os.ReadDir(lp)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FileEntry, 0, len(entries))
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), ".myterm_") {
			continue
		}
		info, iErr := de.Info()
		var sz int64
		var mode fs.FileMode = 0o644
		var mt time.Time
		isDir := de.IsDir()
		if iErr == nil && info != nil {
			sz = info.Size()
			mode = info.Mode()
			mt = info.ModTime()
			isDir = info.IsDir()
		}
		childVP := path.Join(vp, de.Name())
		out = append(out, protocol.FileEntry{
			Name:    de.Name(),
			Path:    childVP,
			Size:    sz,
			Mode:    mode,
			ModTime: mt,
			IsDir:   isDir,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (s *RDPSession) ReadDir(ctx context.Context, vfsPath string) ([]protocol.FileEntry, error) {
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if s.isLocalSharedBridgePath(vp) {
		return s.readLocalSharedDir(s.mapSharedBridgeSubpath(vp))
	}
	if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
		entries, err := sftpVFS.ReadDir(ctx, vp)
		if err == nil {
			for i := range entries {
				entries[i].Path = normalizeRemoteWinVFSPath(entries[i].Path)
			}
			if vp == "/" {
				entries = append(entries, protocol.FileEntry{
					Name:  `SharedDrive (\\tsclient\myterm)`,
					Path:  "/SharedDrive",
					Mode:  fs.ModeDir | 0o755,
					IsDir: true,
				})
			}
			return entries, nil
		}
	}
	if resp, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{Op: "readdir", Path: vfsPathToWindowsNative(vp)}); err == nil {
		entries := convertPSVTEntries(resp.Entries)
		if vp == "/" {
			entries = append(entries, protocol.FileEntry{
				Name:  `SharedDrive (\\tsclient\myterm)`,
				Path:  "/SharedDrive",
				Mode:  fs.ModeDir | 0o755,
				IsDir: true,
			})
		}
		return entries, nil
	}
	return s.readLocalSharedDir(vp)
}

func (s *RDPSession) Stat(ctx context.Context, vfsPath string) (protocol.FileEntry, error) {
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			if st, err := sftpVFS.Stat(ctx, vp); err == nil {
				st.Path = normalizeRemoteWinVFSPath(st.Path)
				return st, nil
			}
		}
		if resp, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{Op: "stat", Path: vfsPathToWindowsNative(vp)}); err == nil && resp.Stat != nil {
			conv := convertPSVTEntries([]rdpPSVTVFSItem{*resp.Stat})
			if len(conv) == 1 {
				return conv[0], nil
			}
		}
	}
	sub := s.mapSharedBridgeSubpath(vp)
	_, lp, err := s.resolveVFSLocalPath(sub)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	fi, err := os.Stat(lp)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	name := path.Base(vp)
	if vp == "/" {
		name = "/"
	}
	return protocol.FileEntry{
		Name:    name,
		Path:    vp,
		Size:    fi.Size(),
		Mode:    fi.Mode(),
		ModTime: fi.ModTime(),
		IsDir:   fi.IsDir(),
	}, nil
}

func (s *RDPSession) MkdirAll(ctx context.Context, vfsPath string, perm fs.FileMode) error {
	if s.viewOnly {
		return fmt.Errorf("rdp session is in view-only mode")
	}
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			return sftpVFS.MkdirAll(ctx, vp, perm)
		}
		if _, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{Op: "mkdir", Path: vfsPathToWindowsNative(vp)}); err == nil {
			return nil
		}
	}
	_, lp, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(vp))
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o755
	}
	return os.MkdirAll(lp, perm)
}

func (s *RDPSession) OpenReader(ctx context.Context, vfsPath string, offset int64) (io.ReadCloser, error) {
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			if rc, err := sftpVFS.OpenReader(ctx, vp, offset); err == nil {
				return rc, nil
			}
		}
		psvtRoot := filepath.Join(s.SharedDriveDir(), ".myterm_psvt")
		if isPSVTDaemonAlive(psvtRoot) {
			blobName := fmt.Sprintf("read_%d_%d.bin", s.psSeq.Add(1), time.Now().UnixNano()%100000)
			blobPath := filepath.Join(psvtRoot, "jobs", blobName)
			if _, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{
				Op:   "read",
				Path: vfsPathToWindowsNative(vp),
				Blob: blobName,
			}); err == nil {
				f, oErr := os.Open(blobPath)
				if oErr != nil {
					_ = os.Remove(blobPath)
					return nil, oErr
				}
				if offset > 0 {
					if _, sErr := f.Seek(offset, io.SeekStart); sErr != nil {
						_ = f.Close()
						_ = os.Remove(blobPath)
						return nil, sErr
					}
				}
				return &psvtTempReadCloser{File: f, cleanupPath: blobPath}, nil
			}
		}
	}
	_, lp, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(vp))
	if err != nil {
		return nil, err
	}
	f, err := os.Open(lp)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, sErr := f.Seek(offset, io.SeekStart); sErr != nil {
			_ = f.Close()
			return nil, sErr
		}
	}
	return f, nil
}

type rdpVFSWriteCloser struct {
	file      *os.File
	localPath string
	sess      *RDPSession
}

func (w *rdpVFSWriteCloser) Write(p []byte) (int, error) {
	return w.file.Write(p)
}

func (w *rdpVFSWriteCloser) Close() error {
	err := w.file.Close()
	if err == nil && w.sess != nil && !w.sess.viewOnly {
		_, _ = w.sess.SendClipboardFiles([]string{w.localPath})
	}
	return err
}

func (s *RDPSession) OpenWriter(ctx context.Context, vfsPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	if s.viewOnly {
		return nil, fmt.Errorf("rdp session is in view-only mode")
	}
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			return sftpVFS.OpenWriter(ctx, vp, opts)
		}
		psvtRoot := filepath.Join(s.SharedDriveDir(), ".myterm_psvt")
		if isPSVTDaemonAlive(psvtRoot) {
			blobName := fmt.Sprintf("write_%d_%d.upload", s.psSeq.Add(1), time.Now().UnixNano()%100000)
			blobPath := filepath.Join(psvtRoot, "jobs", blobName)
			if err := os.MkdirAll(filepath.Dir(blobPath), 0o755); err != nil {
				return nil, err
			}
			f, err := os.OpenFile(blobPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
			if err != nil {
				return nil, err
			}
			return &psvtRemoteWriteCloser{
				sess:       s,
				remotePath: vp,
				blobName:   blobName,
				localPath:  blobPath,
				file:       f,
			}, nil
		}
	}
	_, lp, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(vp))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lp), 0o755); err != nil {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_CREATE
	if opts.Append {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	perm := opts.Perm
	if perm == 0 {
		perm = 0o644
	}
	f, err := os.OpenFile(lp, flags, perm)
	if err != nil {
		return nil, err
	}
	return &rdpVFSWriteCloser{file: f, localPath: lp, sess: s}, nil
}

func (s *RDPSession) Rename(ctx context.Context, oldPath, newPath string) error {
	if s.viewOnly {
		return fmt.Errorf("rdp session is in view-only mode")
	}
	oldVP := normalizeRemoteWinVFSPath(oldPath)
	newVP := normalizeRemoteWinVFSPath(newPath)
	if !s.isLocalSharedBridgePath(oldVP) && !s.isLocalSharedBridgePath(newVP) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			return sftpVFS.Rename(ctx, oldVP, newVP)
		}
		if _, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{
			Op:      "rename",
			Path:    vfsPathToWindowsNative(oldVP),
			NewPath: vfsPathToWindowsNative(newVP),
		}); err == nil {
			return nil
		}
	}
	oldSub, oldLP, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(oldVP))
	if err != nil || oldSub == "/" {
		return fmt.Errorf("invalid source path")
	}
	newSub, newLP, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(newVP))
	if err != nil || newSub == "/" {
		return fmt.Errorf("invalid destination path")
	}
	if err := os.MkdirAll(filepath.Dir(newLP), 0o755); err != nil {
		return err
	}
	return os.Rename(oldLP, newLP)
}

func (s *RDPSession) Remove(ctx context.Context, vfsPath string, recursive bool) error {
	if s.viewOnly {
		return fmt.Errorf("rdp session is in view-only mode")
	}
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			return sftpVFS.Remove(ctx, vp, recursive)
		}
		if _, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{
			Op:      "remove",
			Path:    vfsPathToWindowsNative(vp),
			Recurse: recursive,
		}); err == nil {
			return nil
		}
	}
	sub, lp, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(vp))
	if err != nil || sub == "/" {
		return fmt.Errorf("cannot remove root shared drive")
	}
	if recursive {
		return os.RemoveAll(lp)
	}
	return os.Remove(lp)
}

func (s *RDPSession) Chmod(ctx context.Context, vfsPath string, mode fs.FileMode) error {
	if s.viewOnly {
		return fmt.Errorf("rdp session is in view-only mode")
	}
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if !s.isLocalSharedBridgePath(vp) {
		if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
			return sftpVFS.Chmod(ctx, vp, mode)
		}
	}
	_, lp, err := s.resolveVFSLocalPath(s.mapSharedBridgeSubpath(vp))
	if err != nil {
		return err
	}
	return os.Chmod(lp, mode)
}
