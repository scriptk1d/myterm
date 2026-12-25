// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file libvirt_fuzz_bench_test.go
 * @brief Fuzzing and benchmarks for Libvirt SSH StreamExec stdout sentinel framing (`runSentinelStreamRelay`).
 * @ingroup libvirt
 */
package libvirt

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"
)

func FuzzLibvirtSentinelStreamRelay(f *testing.F) {
	f.Add([]byte("Welcome to Debian 12\n" + sudoRelayReadyPrefix + "/var/run/libvirt/libvirt-sock\nREAL_XDR_BYTES"))
	f.Add([]byte(sudoRelayReadyPrefix + "/run/libvirt/virtqemud-sock\n\x00\x00\x00\x1c"))
	f.Add([]byte("pure banner output without sentinel"))

	f.Fuzz(func(t *testing.T, stream []byte) {
		streamFn := func(_ context.Context, _ string, _ io.Reader, stdout, _ io.Writer) error {
			_, _ = stdout.Write(stream)
			return nil
		}
		conn, _, err := runSentinelStreamRelay(context.Background(), streamFn, "test-cmd", "", "fuzz", 80*time.Millisecond)
		if conn != nil {
			_, _ = io.ReadAll(conn)
			_ = conn.Close()
		}
		_ = err
	})
}

func BenchmarkLibvirtSentinelHandshake(b *testing.B) {
	payload := []byte("Linux kvm-host 6.1.0-28-amd64\nLast login: Thu Dec 25\n" + sudoRelayReadyPrefix + "/var/run/libvirt/libvirt-sock\nXDR_PAYLOAD_OK")
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		streamFn := func(_ context.Context, _ string, _ io.Reader, stdout, _ io.Writer) error {
			_, _ = stdout.Write(payload)
			return nil
		}
		conn, sock, err := runSentinelStreamRelay(context.Background(), streamFn, "bench", "", "bench", time.Second)
		if err != nil || sock == "" {
			b.Fatalf("err=%v sock=%q", err, sock)
		}
		got, _ := io.ReadAll(conn)
		_ = conn.Close()
		if !bytes.Equal(got, []byte("XDR_PAYLOAD_OK")) {
			b.Fatalf("unexpected payload %q", got)
		}
	}
}
