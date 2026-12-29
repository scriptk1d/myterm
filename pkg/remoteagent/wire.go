// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file wire.go
 * @brief MYAG v1 binary multiplexed wire framing and RPC payload schemas for the fileless in-memory remote agent.
 * @ingroup remoteagent
 */
package remoteagent

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// WireMagic0 and WireMagic1 prefix every MYAG v1 binary frame.
	WireMagic0 byte = 'M'
	WireMagic1 byte = 'A'

	// ProtocolVersion identifies the MYAG binary framing revision.
	ProtocolVersion = 1

	// FrameHeaderSize is [Magic0][Magic1][Op][StreamID u16][PayloadLen u32].
	FrameHeaderSize = 9

	// MaxFramePayload caps a single control or UART data frame at 1 MiB.
	MaxFramePayload = 1 << 20
)

// Frame validation and opcode constants.
const (
	OpHelloResp      uint8 = 0x01
	OpPing           uint8 = 0x02
	OpPong           uint8 = 0x03
	OpEnumSerialReq  uint8 = 0x10
	OpEnumSerialResp uint8 = 0x11
	OpHostInfoReq    uint8 = 0x12
	OpHostInfoResp   uint8 = 0x13

	OpSerialOpenReq  uint8 = 0x20
	OpSerialOpenResp uint8 = 0x21
	OpSerialData     uint8 = 0x22
	OpSerialCtrlReq  uint8 = 0x23
	OpSerialCtrlResp uint8 = 0x24
	OpSerialClose    uint8 = 0x25

	OpRespError uint8 = 0x7F
)

// Frame represents a single multiplexed MYAG v1 packet over the SSH stdio pipe.
type Frame struct {
	Op       uint8
	StreamID uint16
	Payload  []byte
}

// WriteFrame serializes a MYAG v1 frame atomically into w.
func WriteFrame(w io.Writer, op uint8, streamID uint16, payload []byte) error {
	if len(payload) > MaxFramePayload {
		return fmt.Errorf("remoteagent: payload length %d exceeds max %d", len(payload), MaxFramePayload)
	}
	buf := make([]byte, FrameHeaderSize+len(payload))
	buf[0] = WireMagic0
	buf[1] = WireMagic1
	buf[2] = op
	binary.BigEndian.PutUint16(buf[3:5], streamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[FrameHeaderSize:], payload)

	written := 0
	for written < len(buf) {
		n, err := w.Write(buf[written:])
		if n > 0 {
			written += n
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// ReadFrame decodes the next MYAG v1 frame from r.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != WireMagic0 || hdr[1] != WireMagic1 {
		return Frame{}, fmt.Errorf("remoteagent: invalid frame magic 0x%02x%02x", hdr[0], hdr[1])
	}
	op := hdr[2]
	streamID := binary.BigEndian.Uint16(hdr[3:5])
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > MaxFramePayload {
		return Frame{}, fmt.Errorf("remoteagent: oversized frame %d bytes", length)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Op:       op,
		StreamID: streamID,
		Payload:  payload,
	}, nil
}

// HelloInfo is emitted immediately by myterm-agent upon fileless startup (OpHelloResp, StreamID=0).
type HelloInfo struct {
	Protocol int    `json:"protocol"`
	Version  string `json:"version"`
	GOOS     string `json:"goos"`
	GOARCH   string `json:"goarch"`
	PID      int    `json:"pid"`
	UID      int    `json:"uid"`
	ExePath  string `json:"exe_path"` // e.g. "/memfd:myterm (deleted)"
	ExecMode string `json:"exec_mode"`
	Hostname string `json:"hostname"`
	Kernel   string `json:"kernel"`
}

// SerialOpenParams configures a physical or USB UART port opened inside myterm-agent.
type SerialOpenParams struct {
	Path      string `json:"path"`
	Baud      int    `json:"baud"`
	DataBits  int    `json:"data_bits"`
	Parity    string `json:"parity"`    // "none", "even", "odd"
	StopBits  string `json:"stop_bits"` // "1", "1.5", "2"
	DTR       bool   `json:"dtr"`
	RTS       bool   `json:"rts"`
	Exclusive bool   `json:"exclusive"`
}

// SerialCtrlParams mutates or inspects an already-open UART file descriptor in-band without re-opening the device.
type SerialCtrlParams struct {
	Action     string            `json:"action"` // "set_pins", "get_pins", "break", "reconfig"
	DTR        *bool             `json:"dtr,omitempty"`
	RTS        *bool             `json:"rts,omitempty"`
	DurationMs int               `json:"duration_ms,omitempty"`
	Reconfig   *SerialOpenParams `json:"reconfig,omitempty"`
}

// SerialPinState reports hardware RS-232 / USB-UART modem control and status lines via TIOCMGET.
type SerialPinState struct {
	DTR bool `json:"dtr"`
	RTS bool `json:"rts"`
	CTS bool `json:"cts"`
	DSR bool `json:"dsr"`
	DCD bool `json:"dcd"`
	RI  bool `json:"ri"`
}

// SerialPortRecord describes one discovered UART device on the remote target.
type SerialPortRecord struct {
	Path         string `json:"path"`
	Name         string `json:"name"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Product      string `json:"product,omitempty"`
	VIDPID       string `json:"vid_pid,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	Driver       string `json:"driver,omitempty"`
	ByIDPath     string `json:"by_id_path,omitempty"`
}

// HostDiskRecord reports filesystem capacity via direct Statfs/Getfsstat syscalls (zero subprocess forks).
type HostDiskRecord struct {
	Filesystem string `json:"filesystem"`
	Mount      string `json:"mount"`
	TotalBytes uint64 `json:"total_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
	AvailBytes uint64 `json:"avail_bytes"`
}

// HostNetRecord reports NIC traffic counters and CIDR IP addresses directly via Netlink/RouteRIB syscalls.
type HostNetRecord struct {
	Name    string   `json:"name"`
	State   string   `json:"state"`
	Addrs   []string `json:"addrs,omitempty"`
	RXBytes uint64   `json:"rx_bytes"`
	TXBytes uint64   `json:"tx_bytes"`
}

// HostTelemetryRecord captures a full zero-fork host OS telemetry snapshot from myterm-agent.
type HostTelemetryRecord struct {
	Hostname       string           `json:"hostname"`
	OSRelease      string           `json:"os_release"`
	KernelArch     string           `json:"kernel_arch"`
	UptimeSec      uint64           `json:"uptime_sec"`
	LoadAvg        string           `json:"load_avg"`
	CPUCores       int              `json:"cpu_cores"`
	CPUTotalJiff   uint64           `json:"cpu_total_jiff"`
	CPUIdleJiff    uint64           `json:"cpu_idle_jiff"`
	MemTotalBytes  uint64           `json:"mem_total_bytes"`
	MemAvailBytes  uint64           `json:"mem_avail_bytes"`
	SwapTotalBytes uint64           `json:"swap_total_bytes"`
	SwapFreeBytes  uint64           `json:"swap_free_bytes"`
	Disks          []HostDiskRecord `json:"disks,omitempty"`
	Nets           []HostNetRecord  `json:"nets,omitempty"`
}
