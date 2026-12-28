// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file xdr.go
 * @brief Pure-Go RFC 4506 XDR encoder/decoder, virNetMessageHeader framing, and upstream libvirt remote_protocol.x constants.
 * @ingroup libvirt
 */
package libvirt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Libvirt RPC wire framing constants from upstream src/rpc/virnetprotocol.x and src/remote/remote_protocol.x.
const (
	RemoteProgram         uint32 = 0x20008086
	RemoteProtocolVersion uint32 = 1

	VirNetMessageHeaderLen uint32 = 24
	VirNetMessageMinFrame  uint32 = 28       // 4-byte inclusive length prefix + 24-byte virNetMessageHeader
	VirNetMessageMaxFrame  uint32 = 33554436 // 4 + VIR_NET_MESSAGE_MAX (33554432)
	RemoteStringMax        uint32 = 4194304
	VirUUIDBufLen                 = 16
)

// MessageType corresponds to virNetMessageType in virnetprotocol.x.
type MessageType int32

const (
	MsgCall         MessageType = 0
	MsgReply        MessageType = 1
	MsgMessage      MessageType = 2
	MsgStream       MessageType = 3
	MsgCallWithFDs  MessageType = 4
	MsgReplyWithFDs MessageType = 5
	MsgStreamHole   MessageType = 6
)

// MessageStatus corresponds to virNetMessageStatus in virnetprotocol.x.
type MessageStatus int32

const (
	StatusOK       MessageStatus = 0
	StatusError    MessageStatus = 1
	StatusContinue MessageStatus = 2
)

// AuthType corresponds to remote_auth_type in remote_protocol.x.
type AuthType int32

const (
	AuthNone   AuthType = 0
	AuthSASL   AuthType = 1
	AuthPolkit AuthType = 2
)

// Verified upstream remote_procedure IDs from libvirt src/remote/remote_protocol.x.
const (
	ProcConnectOpen                 int32 = 1
	ProcConnectClose                int32 = 2
	ProcConnectGetVersion           int32 = 4
	ProcNodeGetInfo                 int32 = 6
	ProcConnectGetCapabilities      int32 = 7
	ProcDomainAttachDevice          int32 = 8
	ProcDomainCreate                int32 = 9
	ProcDomainDefineXML             int32 = 11
	ProcDomainDestroy               int32 = 12
	ProcDomainDetachDevice          int32 = 13
	ProcDomainGetXMLDesc            int32 = 14
	ProcDomainGetAutostart          int32 = 15
	ProcDomainGetInfo               int32 = 16
	ProcDomainLookupByName          int32 = 23
	ProcDomainLookupByUUID          int32 = 24
	ProcDomainReboot                int32 = 27
	ProcDomainResume                int32 = 28
	ProcDomainSetAutostart          int32 = 29
	ProcDomainShutdown              int32 = 33
	ProcDomainSuspend               int32 = 34
	ProcDomainUndefine              int32 = 35
	ProcNetworkGetXMLDesc           int32 = 43
	ProcConnectGetHostname          int32 = 59
	ProcDomainBlockStats            int32 = 64
	ProcDomainInterfaceStats        int32 = 65
	ProcAuthList                    int32 = 66
	ProcAuthPolkit                  int32 = 70
	ProcStoragePoolRefresh          int32 = 83
	ProcStoragePoolLookupByName     int32 = 84
	ProcStoragePoolGetInfo          int32 = 87
	ProcStoragePoolGetXMLDesc       int32 = 88
	ProcStorageVolCreateXML         int32 = 93
	ProcStorageVolDelete            int32 = 94
	ProcStorageVolGetInfo           int32 = 98
	ProcStorageVolGetXMLDesc        int32 = 99
	ProcNetworkIsActive             int32 = 152
	ProcConnectGetLibVersion        int32 = 157
	ProcDomainMemoryStats           int32 = 159
	ProcDomainAttachDeviceFlags     int32 = 160
	ProcDomainDetachDeviceFlags     int32 = 161
	ProcDomainUpdateDeviceFlags     int32 = 174
	ProcDomainManagedSave           int32 = 182
	ProcDomainHasManagedSaveImage   int32 = 183
	ProcDomainSnapshotCreateXML     int32 = 185
	ProcDomainSnapshotGetXMLDesc    int32 = 186
	ProcDomainRevertToSnapshot      int32 = 192
	ProcDomainSnapshotDelete        int32 = 193
	ProcDomainCreateWithFlags       int32 = 196
	ProcDomainSetVcpusFlags         int32 = 199
	ProcDomainOpenConsole           int32 = 201
	ProcDomainSetMemoryFlags        int32 = 204
	ProcDomainUndefineFlags         int32 = 231
	ProcDomainDestroyFlags          int32 = 234
	ProcDomainReset                 int32 = 245
	ProcDomainShutdownFlags         int32 = 258
	ProcConnectListAllDomains       int32 = 273
	ProcDomainListAllSnapshots      int32 = 274
	ProcConnectListAllStoragePools  int32 = 281
	ProcStoragePoolListAllVolumes   int32 = 282
	ProcConnectListAllNetworks      int32 = 283
	ProcConnectListAllInterfaces    int32 = 284
	ProcDomainDefineXMLFlags        int32 = 350
	ProcDomainInterfaceAddresses    int32 = 353
)

// DomainState corresponds to virDomainState in libvirt-domain.h.
type DomainState uint8

const (
	DomainNoState     DomainState = 0
	DomainRunning     DomainState = 1
	DomainBlocked     DomainState = 2
	DomainPaused      DomainState = 3
	DomainShutdown    DomainState = 4
	DomainShutoff     DomainState = 5
	DomainCrashed     DomainState = 6
	DomainPMSuspended DomainState = 7
)

// String returns a lowercase human-readable label for DomainState.
func (s DomainState) String() string {
	switch s {
	case DomainRunning:
		return "running"
	case DomainBlocked:
		return "blocked"
	case DomainPaused:
		return "paused"
	case DomainShutdown:
		return "shutting down"
	case DomainShutoff:
		return "shut off"
	case DomainCrashed:
		return "crashed"
	case DomainPMSuspended:
		return "suspended"
	default:
		return "unknown"
	}
}

// IsActive reports whether the domain currently holds a live QEMU execution context.
func (s DomainState) IsActive() bool {
	return s == DomainRunning || s == DomainBlocked || s == DomainPaused || s == DomainPMSuspended
}

// Libvirt bitmask flags for domain XML, modification impact, enumeration, console, and undefine.
const (
	DomainXMLSecure     uint32 = 1 << 0
	DomainXMLInactive   uint32 = 1 << 1
	DomainXMLUpdateCPU  uint32 = 1 << 2
	DomainXMLMigratable uint32 = 1 << 3

	DomainAffectCurrent uint32 = 0
	DomainAffectLive    uint32 = 1 << 0
	DomainAffectConfig  uint32 = 1 << 1
	DomainDeviceForce   uint32 = 1 << 2
	DomainMemMaximum    uint32 = 1 << 2
	DomainVcpuMaximum   uint32 = 1 << 2

	ListDomainsActive   uint32 = 1 << 0
	ListDomainsInactive uint32 = 1 << 1

	ConsoleForce uint32 = 1 << 0
	ConsoleSafe  uint32 = 1 << 1

	UndefineManagedSave       uint32 = 1 << 0
	UndefineSnapshotsMetadata uint32 = 1 << 1
	UndefineNVRAM             uint32 = 1 << 2
	UndefineKeepNVRAM         uint32 = 1 << 3
	UndefineCheckpointsMeta   uint32 = 1 << 4
	UndefineTPM               uint32 = 1 << 5

	SnapshotDeleteChildren     uint32 = 1 << 0
	SnapshotDeleteMetadataOnly uint32 = 1 << 1
	SnapshotDeleteChildrenOnly uint32 = 1 << 2

	IfaceAddrSrcLease uint32 = 0
	IfaceAddrSrcAgent uint32 = 1
	IfaceAddrSrcARP   uint32 = 2
)

// MessageHeader represents the 24-byte virNetMessageHeader.
type MessageHeader struct {
	Program uint32
	Version uint32
	Proc    int32
	Type    MessageType
	Serial  uint32
	Status  MessageStatus
}

// DomainRef corresponds to remote_nonnull_domain on the wire.
type DomainRef struct {
	Name string
	UUID [VirUUIDBufLen]byte
	ID   int32
}

// FormatUUID formats a 16-byte raw UUID in canonical 8-4-4-4-12 lowercase hex.
func FormatUUID(u [VirUUIDBufLen]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// ParseUUID parses a canonical or hyphenless 32-hex-digit UUID into 16 raw bytes.
func ParseUUID(s string) ([VirUUIDBufLen]byte, error) {
	var out [VirUUIDBufLen]byte
	hexNibbles := make([]byte, 0, 32)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == ' ' {
			continue
		}
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return out, fmt.Errorf("invalid uuid character %q", c)
		}
		hexNibbles = append(hexNibbles, v)
	}
	if len(hexNibbles) != 32 {
		return out, fmt.Errorf("invalid uuid length: got %d hex digits", len(hexNibbles))
	}
	for i := 0; i < 16; i++ {
		out[i] = (hexNibbles[i*2] << 4) | hexNibbles[i*2+1]
	}
	return out, nil
}

// StoragePoolRef corresponds to remote_nonnull_storage_pool.
type StoragePoolRef struct {
	Name string
	UUID [VirUUIDBufLen]byte
}

// StorageVolRef corresponds to remote_nonnull_storage_vol.
type StorageVolRef struct {
	Pool string
	Name string
	Key  string
}

// SnapshotRef corresponds to remote_nonnull_domain_snapshot.
type SnapshotRef struct {
	Name   string
	Domain DomainRef
}

// NetworkRef corresponds to remote_nonnull_network.
type NetworkRef struct {
	Name string
	UUID [VirUUIDBufLen]byte
}

// RemoteError represents virNetMessageError decoded from StatusError replies.
type RemoteError struct {
	Code    int32
	Domain  int32
	Message string
	Level   int32
	Str1    string
	Str2    string
	Str3    string
	Int1    int32
	Int2    int32
}

func (e *RemoteError) Error() string {
	if e == nil {
		return "libvirt rpc error"
	}
	if e.Message != "" {
		return fmt.Sprintf("libvirt error (code=%d): %s", e.Code, e.Message)
	}
	if e.Str1 != "" {
		return fmt.Sprintf("libvirt error (code=%d): %s", e.Code, e.Str1)
	}
	return fmt.Sprintf("libvirt error (code=%d, domain=%d)", e.Code, e.Domain)
}

// Encoder serializes values using RFC 4506 XDR rules (4-byte big-endian alignment).
type Encoder struct {
	buf []byte
}

// NewEncoder returns an XDR Encoder pre-sized with capacityHint bytes.
func NewEncoder(capacityHint int) *Encoder {
	if capacityHint < 32 {
		capacityHint = 32
	}
	return &Encoder{buf: make([]byte, 0, capacityHint)}
}

// Bytes returns the encoded XDR payload slice.
func (e *Encoder) Bytes() []byte { return e.buf }

func (e *Encoder) WriteUint32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *Encoder) WriteInt32(v int32) {
	e.WriteUint32(uint32(v))
}

func (e *Encoder) WriteUint64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.buf = append(e.buf, b[:]...)
}

func (e *Encoder) WriteInt64(v int64) {
	e.WriteUint64(uint64(v))
}

func (e *Encoder) WriteBool(v bool) {
	if v {
		e.WriteUint32(1)
	} else {
		e.WriteUint32(0)
	}
}

// WriteFixedBytes writes a fixed-length XDR opaque array (no length prefix, padded to 4-byte boundary).
func (e *Encoder) WriteFixedBytes(b []byte) {
	e.buf = append(e.buf, b...)
	if rem := len(b) % 4; rem != 0 {
		var pad [4]byte
		e.buf = append(e.buf, pad[:4-rem]...)
	}
}

// WriteOpaque writes a variable-length XDR opaque slice (4-byte length + bytes + padding).
func (e *Encoder) WriteOpaque(b []byte) {
	e.WriteUint32(uint32(len(b)))
	e.WriteFixedBytes(b)
}

// WriteString writes a remote_nonnull_string.
func (e *Encoder) WriteString(s string) {
	e.WriteUint32(uint32(len(s)))
	e.buf = append(e.buf, s...)
	if rem := len(s) % 4; rem != 0 {
		var pad [4]byte
		e.buf = append(e.buf, pad[:4-rem]...)
	}
}

// WriteOptString writes a remote_string (XDR optional pointer: bool + nonnull string).
func (e *Encoder) WriteOptString(s *string) {
	if s == nil {
		e.WriteBool(false)
		return
	}
	e.WriteBool(true)
	e.WriteString(*s)
}

func (e *Encoder) WriteHeader(h MessageHeader) {
	e.WriteUint32(h.Program)
	e.WriteUint32(h.Version)
	e.WriteInt32(h.Proc)
	e.WriteInt32(int32(h.Type))
	e.WriteUint32(h.Serial)
	e.WriteInt32(int32(h.Status))
}

func (e *Encoder) WriteDomainRef(d DomainRef) {
	e.WriteString(d.Name)
	e.WriteFixedBytes(d.UUID[:])
	e.WriteInt32(d.ID)
}

func (e *Encoder) WriteStoragePoolRef(p StoragePoolRef) {
	e.WriteString(p.Name)
	e.WriteFixedBytes(p.UUID[:])
}

func (e *Encoder) WriteStorageVolRef(v StorageVolRef) {
	e.WriteString(v.Pool)
	e.WriteString(v.Name)
	e.WriteString(v.Key)
}

func (e *Encoder) WriteSnapshotRef(s SnapshotRef) {
	e.WriteString(s.Name)
	e.WriteDomainRef(s.Domain)
}

func (e *Encoder) WriteNetworkRef(n NetworkRef) {
	e.WriteString(n.Name)
	e.WriteFixedBytes(n.UUID[:])
}

// EncodeFrame builds a complete wire packet with inclusive 4-byte length prefix + 24-byte header + payload.
func EncodeFrame(h MessageHeader, payload []byte) []byte {
	totalLen := VirNetMessageMinFrame + uint32(len(payload))
	out := make([]byte, 4, totalLen)
	binary.BigEndian.PutUint32(out[0:4], totalLen)
	enc := Encoder{buf: out}
	enc.WriteHeader(h)
	enc.buf = append(enc.buf, payload...)
	return enc.buf
}

// ReadFrame reads a single libvirt RPC frame from r, returning its decoded MessageHeader and raw body bytes.
func ReadFrame(r io.Reader) (MessageHeader, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return MessageHeader{}, nil, err
	}
	totalLen := binary.BigEndian.Uint32(lenBuf[:])
	if totalLen < VirNetMessageMinFrame || totalLen > VirNetMessageMaxFrame {
		return MessageHeader{}, nil, fmt.Errorf("invalid libvirt frame length %d (expected %d..%d)", totalLen, VirNetMessageMinFrame, VirNetMessageMaxFrame)
	}
	rest := make([]byte, totalLen-4)
	if _, err := io.ReadFull(r, rest); err != nil {
		return MessageHeader{}, nil, err
	}
	dec := NewDecoder(rest[:VirNetMessageHeaderLen])
	hdr, err := dec.ReadHeader()
	if err != nil {
		return MessageHeader{}, nil, err
	}
	return hdr, rest[VirNetMessageHeaderLen:], nil
}

// Decoder deserializes values encoded via RFC 4506 XDR.
type Decoder struct {
	buf []byte
	off int
}

func NewDecoder(b []byte) *Decoder {
	return &Decoder{buf: b}
}

func (d *Decoder) Remaining() int {
	return len(d.buf) - d.off
}

func (d *Decoder) ReadUint32() (uint32, error) {
	if d.off+4 > len(d.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(d.buf[d.off : d.off+4])
	d.off += 4
	return v, nil
}

func (d *Decoder) ReadInt32() (int32, error) {
	v, err := d.ReadUint32()
	return int32(v), err
}

func (d *Decoder) ReadUint64() (uint64, error) {
	if d.off+8 > len(d.buf) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(d.buf[d.off : d.off+8])
	d.off += 8
	return v, nil
}

func (d *Decoder) ReadInt64() (int64, error) {
	v, err := d.ReadUint64()
	return int64(v), err
}

func (d *Decoder) ReadBool() (bool, error) {
	v, err := d.ReadUint32()
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func (d *Decoder) ReadFixedBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, errors.New("negative xdr fixed length")
	}
	padded := n
	if rem := n % 4; rem != 0 {
		padded += 4 - rem
	}
	if d.off+padded > len(d.buf) {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, n)
	copy(out, d.buf[d.off:d.off+n])
	d.off += padded
	return out, nil
}

func (d *Decoder) ReadString() (string, error) {
	n, err := d.ReadUint32()
	if err != nil {
		return "", err
	}
	if n > RemoteStringMax {
		return "", fmt.Errorf("xdr string length %d exceeds RemoteStringMax", n)
	}
	b, err := d.ReadFixedBytes(int(n))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (d *Decoder) ReadOptString() (*string, error) {
	present, err := d.ReadBool()
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, nil
	}
	s, err := d.ReadString()
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (d *Decoder) ReadHeader() (MessageHeader, error) {
	prog, err := d.ReadUint32()
	if err != nil {
		return MessageHeader{}, err
	}
	vers, err := d.ReadUint32()
	if err != nil {
		return MessageHeader{}, err
	}
	proc, err := d.ReadInt32()
	if err != nil {
		return MessageHeader{}, err
	}
	mtype, err := d.ReadInt32()
	if err != nil {
		return MessageHeader{}, err
	}
	serial, err := d.ReadUint32()
	if err != nil {
		return MessageHeader{}, err
	}
	status, err := d.ReadInt32()
	if err != nil {
		return MessageHeader{}, err
	}
	return MessageHeader{
		Program: prog,
		Version: vers,
		Proc:    proc,
		Type:    MessageType(mtype),
		Serial:  serial,
		Status:  MessageStatus(status),
	}, nil
}

func (d *Decoder) ReadDomainRef() (DomainRef, error) {
	name, err := d.ReadString()
	if err != nil {
		return DomainRef{}, err
	}
	uuidBytes, err := d.ReadFixedBytes(VirUUIDBufLen)
	if err != nil {
		return DomainRef{}, err
	}
	id, err := d.ReadInt32()
	if err != nil {
		return DomainRef{}, err
	}
	var ref DomainRef
	ref.Name = name
	copy(ref.UUID[:], uuidBytes)
	ref.ID = id
	return ref, nil
}

func (d *Decoder) ReadStoragePoolRef() (StoragePoolRef, error) {
	name, err := d.ReadString()
	if err != nil {
		return StoragePoolRef{}, err
	}
	uuidBytes, err := d.ReadFixedBytes(VirUUIDBufLen)
	if err != nil {
		return StoragePoolRef{}, err
	}
	var ref StoragePoolRef
	ref.Name = name
	copy(ref.UUID[:], uuidBytes)
	return ref, nil
}

func (d *Decoder) ReadStorageVolRef() (StorageVolRef, error) {
	pool, err := d.ReadString()
	if err != nil {
		return StorageVolRef{}, err
	}
	name, err := d.ReadString()
	if err != nil {
		return StorageVolRef{}, err
	}
	key, err := d.ReadString()
	if err != nil {
		return StorageVolRef{}, err
	}
	return StorageVolRef{Pool: pool, Name: name, Key: key}, nil
}

func (d *Decoder) ReadSnapshotRef() (SnapshotRef, error) {
	name, err := d.ReadString()
	if err != nil {
		return SnapshotRef{}, err
	}
	dom, err := d.ReadDomainRef()
	if err != nil {
		return SnapshotRef{}, err
	}
	return SnapshotRef{Name: name, Domain: dom}, nil
}

func (d *Decoder) ReadNetworkRef() (NetworkRef, error) {
	name, err := d.ReadString()
	if err != nil {
		return NetworkRef{}, err
	}
	uuidBytes, err := d.ReadFixedBytes(VirUUIDBufLen)
	if err != nil {
		return NetworkRef{}, err
	}
	var ref NetworkRef
	ref.Name = name
	copy(ref.UUID[:], uuidBytes)
	return ref, nil
}

// DecodeRemoteError parses the 11-field virNetMessageError structure.
func DecodeRemoteError(payload []byte) *RemoteError {
	d := NewDecoder(payload)
	re := &RemoteError{}
	var err error
	if re.Code, err = d.ReadInt32(); err != nil {
		return &RemoteError{Message: "truncated libvirt error payload"}
	}
	if re.Domain, err = d.ReadInt32(); err != nil {
		return re
	}
	if msg, err := d.ReadOptString(); err == nil && msg != nil {
		re.Message = *msg
	}
	re.Level, _ = d.ReadInt32()
	if hasDom, err := d.ReadBool(); err == nil && hasDom {
		_, _ = d.ReadDomainRef()
	}
	if s1, err := d.ReadOptString(); err == nil && s1 != nil {
		re.Str1 = *s1
	}
	if s2, err := d.ReadOptString(); err == nil && s2 != nil {
		re.Str2 = *s2
	}
	if s3, err := d.ReadOptString(); err == nil && s3 != nil {
		re.Str3 = *s3
	}
	re.Int1, _ = d.ReadInt32()
	re.Int2, _ = d.ReadInt32()
	if hasNet, err := d.ReadBool(); err == nil && hasNet {
		_, _ = d.ReadNetworkRef()
	}
	return re
}
