// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file shell_v2.go
 * @brief Pure-Go ADB Shell v2 PTY multiplexer (stdin/stdout/stderr/exit/window-resize)
 *        with seamless fallback to legacy raw shell streams on older Android releases.
 * @ingroup adb
 */
package adb

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"sync"
)

// Shell v2 packet IDs defined by Android system/core/adb/shell_service_protocol.h.
const (
	shellV2Stdin        uint8 = 0
	shellV2Stdout       uint8 = 1
	shellV2Stderr       uint8 = 2
	shellV2Exit         uint8 = 3
	shellV2CloseStdin   uint8 = 4
	shellV2WindowResize uint8 = 5
)

// ShellStream wraps either a framed shell,v2 PTY stream or a legacy raw shell stream
// as a standard io.ReadWriteCloser + Resize(cols, rows int).
type ShellStream struct {
	raw     io.ReadWriteCloser
	isV2    bool
	writeMu sync.Mutex

	rxBuf  bytes.Buffer
	exitCh chan int
	exited bool
	exitCd int
}

// OpenInteractiveShell negotiates an interactive PTY shell over backend, preferring shell,v2
// so terminal window resizing works natively inside vtterm, and falling back to legacy shell:.
func OpenInteractiveShell(ctx context.Context, backend TransportBackend, cols, rows int) (*ShellStream, error) {
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 36
	}
	raw, err := backend.OpenService(ctx, "shell,v2,TERM=xterm-256color:")
	if err == nil {
		ss := &ShellStream{
			raw:    raw,
			isV2:   true,
			exitCh: make(chan int, 1),
		}
		_ = ss.Resize(cols, rows)
		return ss, nil
	}

	// Fallback for legacy Android < 7 adbd daemons without shell_v2 support.
	rawLegacy, errLegacy := backend.OpenService(ctx, "shell:")
	if errLegacy != nil {
		return nil, err
	}
	return &ShellStream{
		raw:    rawLegacy,
		isV2:   false,
		exitCh: make(chan int, 1),
	}, nil
}

func (s *ShellStream) writeV2Packet(id uint8, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var hdr [5]byte
	hdr[0] = id
	binary.LittleEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	if len(payload) == 0 {
		_, err := s.raw.Write(hdr[:])
		return err
	}
	frame := make([]byte, 5+len(payload))
	copy(frame[:5], hdr[:])
	copy(frame[5:], payload)
	_, err := s.raw.Write(frame)
	return err
}

func (s *ShellStream) Read(p []byte) (int, error) {
	if !s.isV2 {
		return s.raw.Read(p)
	}
	if s.rxBuf.Len() > 0 {
		return s.rxBuf.Read(p)
	}
	if s.exited {
		return 0, io.EOF
	}
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(s.raw, hdr[:]); err != nil {
			return 0, err
		}
		id := hdr[0]
		plen := binary.LittleEndian.Uint32(hdr[1:5])
		if plen > 8*1024*1024 {
			return 0, fmt.Errorf("adb: shell_v2 packet oversized (%d bytes)", plen)
		}
		var data []byte
		if plen > 0 {
			data = make([]byte, plen)
			if _, err := io.ReadFull(s.raw, data); err != nil {
				return 0, err
			}
		}
		switch id {
		case shellV2Stdout, shellV2Stderr:
			if len(data) > 0 {
				_, _ = s.rxBuf.Write(data)
				return s.rxBuf.Read(p)
			}
		case shellV2Exit:
			code := 0
			if len(data) > 0 {
				code = int(data[0])
			}
			s.exited = true
			s.exitCd = code
			select {
			case s.exitCh <- code:
			default:
			}
			return 0, io.EOF
		}
	}
}

func (s *ShellStream) Write(p []byte) (int, error) {
	if !s.isV2 {
		return s.raw.Write(p)
	}
	const maxChunk = 32 * 1024
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		if err := s.writeV2Packet(shellV2Stdin, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// Resize updates the remote Android PTY dimensions ("<rows>x<cols>,<xpix>x<ypix>").
func (s *ShellStream) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	if !s.isV2 {
		return nil
	}
	spec := fmt.Sprintf("%dx%d,0x0", rows, cols)
	return s.writeV2Packet(shellV2WindowResize, []byte(spec))
}

func (s *ShellStream) Close() error {
	if s.isV2 {
		_ = s.writeV2Packet(shellV2CloseStdin, nil)
	}
	return s.raw.Close()
}

// WrapPrivilegedCommand wraps a shell command in su -c '...' or run-as <pkg> sh -c '...' when requested.
func WrapPrivilegedCommand(privMode, runAsPkg, cmd string) string {
	switch strings.ToLower(strings.TrimSpace(privMode)) {
	case "su", "root":
		return "su -c " + ShellQuote(cmd)
	case "run-as":
		pkg := strings.TrimSpace(runAsPkg)
		if pkg != "" {
			return "run-as " + ShellQuote(pkg) + " sh -c " + ShellQuote(cmd)
		}
	}
	return cmd
}

// ShellQuote safely single-quotes an arbitrary POSIX/Android sh argument.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ExecShell runs a non-interactive command on the Android device and returns combined output + exit code.
func ExecShell(ctx context.Context, backend TransportBackend, privMode, runAsPkg, command string) ([]byte, int, error) {
	fullCmd := WrapPrivilegedCommand(privMode, runAsPkg, command)

	// Prefer shell,v2,raw:<cmd> so stdout/stderr are cleanly unmangled (no CRLF translation) and exit code is exact.
	if raw, err := backend.OpenService(ctx, "shell,v2,raw:"+fullCmd); err == nil {
		defer raw.Close()
		var out bytes.Buffer
		exitCode := 0
		for {
			var hdr [5]byte
			if _, rErr := io.ReadFull(raw, hdr[:]); rErr != nil {
				if rErr == io.EOF {
					break
				}
				return out.Bytes(), exitCode, rErr
			}
			id := hdr[0]
			plen := binary.LittleEndian.Uint32(hdr[1:5])
			if plen > 16*1024*1024 {
				return out.Bytes(), 1, fmt.Errorf("adb: exec packet too large (%d bytes)", plen)
			}
			var payload []byte
			if plen > 0 {
				payload = make([]byte, plen)
				if _, rErr := io.ReadFull(raw, payload); rErr != nil {
					return out.Bytes(), 1, rErr
				}
			}
			switch id {
			case shellV2Stdout, shellV2Stderr:
				_, _ = out.Write(payload)
			case shellV2Exit:
				if len(payload) > 0 {
					exitCode = int(payload[0])
				}
				return out.Bytes(), exitCode, nil
			}
		}
		return out.Bytes(), exitCode, nil
	}

	// Fallback to exec:<cmd> or shell:<cmd> on older adbd builds.
	raw, err := backend.OpenService(ctx, "exec:"+fullCmd)
	if err != nil {
		raw, err = backend.OpenService(ctx, "shell:"+fullCmd)
		if err != nil {
			return nil, -1, err
		}
	}
	defer raw.Close()
	data, rErr := io.ReadAll(raw)
	if rErr != nil {
		return data, 1, rErr
	}
	return data, 0, nil
}
