// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hdc

import (
	"bytes"
	"context"
	"errors"
	"image"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"myterm/pkg/protocol"
)

type diskFullMockHDCBackend struct {
	failMsg  string
	failExit string
	cmds     int
}

func (m *diskFullMockHDCBackend) ResolvedKey() string { return "ohos-mock" }
func (m *diskFullMockHDCBackend) Banner() string      { return "ohos-mock" }
func (m *diskFullMockHDCBackend) Close() error        { return nil }
func (m *diskFullMockHDCBackend) OpenChannelStream(_ context.Context, _ string) (io.ReadWriteCloser, error) {
	return nil, errors.New("channel unsupported")
}
func (m *diskFullMockHDCBackend) ListForwards(_ context.Context) ([]ForwardRule, error) {
	return nil, nil
}
func (m *diskFullMockHDCBackend) AddForward(_ context.Context, _, _, _ string) error { return nil }
func (m *diskFullMockHDCBackend) RemoveForward(_ context.Context, _, _, _ string) error {
	return nil
}
func (m *diskFullMockHDCBackend) ExecCommand(_ context.Context, _, cmd string) ([]byte, error) {
	m.cmds++
	if strings.Contains(cmd, "base64 -d") {
		return []byte(m.failMsg + "\n" + hdcRCExitSentinel + m.failExit + "\n"), nil
	}
	return []byte(hdcRCExitSentinel + "0\n"), nil
}

// TestDiscussion47_Finding13_HDCStreamingWriterDiskFullAndExitCode verifies bounded-chunk writes
// surface disk-full and non-zero exit codes instead of silently succeeding.
func TestDiscussion47_Finding13_HDCStreamingWriterDiskFullAndExitCode(t *testing.T) {
	mb := &diskFullMockHDCBackend{
		failMsg:  "write error: No space left on device",
		failExit: "1",
	}
	w, err := VFSOpenWriter(context.Background(), mb, "root", "/data/local/tmp/big.hap", protocol.WriteOptions{Perm: 0o644})
	if err != nil {
		t.Fatalf("VFSOpenWriter: %v", err)
	}
	_, wErr := w.Write(bytes.Repeat([]byte("A"), 60*1024))
	cErr := w.Close()
	if wErr == nil && cErr == nil {
		t.Fatal("expected disk-full write to return an error, got nil")
	}

	mb2 := &diskFullMockHDCBackend{
		failMsg:  "",
		failExit: "127",
	}
	w2, _ := VFSOpenWriter(context.Background(), mb2, "root", "/data/local/tmp/small.txt", protocol.WriteOptions{Perm: 0o644})
	_, _ = w2.Write([]byte("hello"))
	if err := w2.Close(); err == nil {
		t.Fatal("expected non-zero exit status 127 to return an error on Close()")
	}
}

// TestDiscussion47_Finding4_HDCSnapshotRGBARaceFree verifies concurrent SnapshotRGBA readers under -race.
func TestDiscussion47_Finding4_HDCSnapshotRGBARaceFree(t *testing.T) {
	mb := &diskFullMockHDCBackend{failExit: "0"}
	sc := NewScreenController(mb, 120)

	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				snap := sc.SnapshotRGBA()
				if snap != nil && len(snap.Pix) >= 4 {
					v := snap.Pix[0]
					if v != 15 {
						for j := 0; j < len(snap.Pix); j += 64 {
							if snap.Pix[j] != v {
								t.Errorf("torn HDC frame: %d != %d", snap.Pix[j], v)
								return
							}
						}
					}
				}
			}
		}()
	}

	ring := [2]*image.RGBA{
		image.NewRGBA(image.Rect(0, 0, 96, 96)),
		image.NewRGBA(image.Rect(0, 0, 96, 96)),
	}
	for f := 0; f < 120; f++ {
		dst := ring[f&1]
		val := uint8(30 + (f % 180))
		for i := 0; i < len(dst.Pix); i += 4 {
			dst.Pix[i] = val
			dst.Pix[i+1] = val
			dst.Pix[i+2] = val
			dst.Pix[i+3] = 0xff
		}
		sc.storeFrame(dst)
	}
	stop.Store(true)
	wg.Wait()
	_ = sc.Close()
}
