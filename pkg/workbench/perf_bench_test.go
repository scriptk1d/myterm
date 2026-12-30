// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

package workbench_test

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"myterm/pkg/workbench"
	"myterm/pkg/dataprotect"
	"myterm/pkg/framer"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/vtterm"
)

// Legacy baseline implementations (preserved strictly in benchmark test to quantify real Before vs After speedup!)
func legacyFormatHexDumpBlock(data []byte) string {
	if len(data) == 0 {
		return "(empty payload)"
	}
	var sb strings.Builder
	const rowWidth = 16
	for offset := 0; offset < len(data); offset += rowWidth {
		end := offset + rowWidth
		if end > len(data) {
			end = len(data)
		}
		row := data[offset:end]
		sb.WriteString(fmt.Sprintf("%06X  ", offset))
		for i := 0; i < rowWidth; i++ {
			if i == 8 {
				sb.WriteByte(' ')
			}
			if i < len(row) {
				sb.WriteString(fmt.Sprintf("%02X ", row[i]))
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString(" |")
		for _, b := range row {
			if b >= 0x20 && b <= 0x7E {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return strings.TrimRight(sb.String(), "\n")
}

func legacyLinearFindFrame(frames []workbench.FrameRow, seq uint64) (workbench.FrameRow, bool) {
	for _, r := range frames {
		if r.Seq == seq {
			return r, true
		}
	}
	return workbench.FrameRow{}, false
}

func legacyFilterFramesToLower(frames []workbench.FrameRow, q string) int {
	cnt := 0
	for _, r := range frames {
		if strings.Contains(strings.ToLower(r.HexPreview), q) ||
			strings.Contains(strings.ToLower(r.ASCIIText), q) ||
			strings.Contains(strings.ToLower(r.PeerAddr), q) ||
			strings.Contains(strings.ToLower(r.CRCDetail), q) {
			cnt++
		}
	}
	return cnt
}

var (
	legacyRePEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	legacyReURI = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)@`)
	legacyReBr  = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*Bearer\s+|Bearer\s+)([A-Za-z0-9\-._~+/]+=*)`)
	legacyReJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	legacyReAWS = regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`)
	legacyReKV  = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|token)\s*([=:])\s*([^\s"'&;,]+)`)
)

func legacyRedactSensitiveText(input string) string {
	s := legacyRePEM.ReplaceAllString(input, "[REDACTED PRIVATE KEY BLOCK]")
	s = legacyReURI.ReplaceAllString(s, "${1}[REDACTED]@")
	s = legacyReBr.ReplaceAllString(s, "${1}[REDACTED]")
	s = legacyReJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = legacyReAWS.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = legacyReKV.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return s
}

func BenchmarkPerf_HexDump4KB_Legacy(b *testing.B) {
	payload := bytes.Repeat([]byte("PlutoSDR-UART-Telemetry-Frame-01"), 128) // 4096 bytes
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = legacyFormatHexDumpBlock(payload)
	}
}

func BenchmarkPerf_HexDump4KB_Accelerated(b *testing.B) {
	payload := bytes.Repeat([]byte("PlutoSDR-UART-Telemetry-Frame-01"), 128) // 4096 bytes
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = workbench.FormatHexDumpBlockFast(payload)
	}
}

func BenchmarkPerf_FindFrame10k_LegacyLinear(b *testing.B) {
	rows := make([]workbench.FrameRow, 10000)
	for i := range rows {
		rows[i] = workbench.FrameRow{Seq: uint64(i + 1), HexPreview: "01 03 00 00 00 0A"}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = legacyLinearFindFrame(rows, 9850)
	}
}

func BenchmarkPerf_FindFrame10k_AcceleratedO1Binary(b *testing.B) {
	rows := make([]workbench.FrameRow, 10000)
	for i := range rows {
		rows[i] = workbench.FrameRow{Seq: uint64(i + 1), HexPreview: "01 03 00 00 00 0A"}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = workbench.FindFrameBySeqBinary(rows, 9850)
	}
}

func BenchmarkPerf_Filter10kFrames_LegacyToLower(b *testing.B) {
	rows := make([]workbench.FrameRow, 10000)
	for i := range rows {
		rows[i] = workbench.FrameRow{
			Seq:        uint64(i + 1),
			HexPreview: "01 03 00 00 00 0A C5 CD",
			ASCIIText:  "PlutoSDR Telemetry Channel 4",
			PeerAddr:   "172.16.7.205:9000",
			CRCDetail:  "crc16-modbus OK (C5CD)",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = legacyFilterFramesToLower(rows, "modbus")
	}
}

func BenchmarkPerf_Filter10kFrames_AcceleratedZeroAlloc(b *testing.B) {
	rows := make([]workbench.FrameRow, 10000)
	for i := range rows {
		rows[i] = workbench.FrameRow{
			Seq:        uint64(i + 1),
			HexPreview: "01 03 00 00 00 0A C5 CD",
			ASCIIText:  "PlutoSDR Telemetry Channel 4",
			PeerAddr:   "172.16.7.205:9000",
			CRCDetail:  "crc16-modbus OK (C5CD)",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cnt := 0
		for _, r := range rows {
			if workbench.ContainsFoldASCII(r.HexPreview, "modbus") ||
				workbench.ContainsFoldASCII(r.ASCIIText, "modbus") ||
				workbench.ContainsFoldASCII(r.PeerAddr, "modbus") ||
				workbench.ContainsFoldASCII(r.CRCDetail, "modbus") {
				cnt++
			}
		}
		_ = cnt
	}
}

func BenchmarkPerf_DLPRedactCleanLine_LegacyRegex6(b *testing.B) {
	line := "drwxr-xr-x    5 root     root          4096 Dec 17 14:12 ai_workspace_telemetry_data_2026.bin"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = legacyRedactSensitiveText(line)
	}
}

func BenchmarkPerf_DLPRedactCleanLine_AcceleratedPreFilter(b *testing.B) {
	line := "drwxr-xr-x    5 root     root          4096 Dec 17 14:12 ai_workspace_telemetry_data_2026.bin"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dataprotect.RedactSensitiveText(line)
	}
}

func BenchmarkPerf_TimestampAndDelta_Legacy(b *testing.B) {
	now := time.Now()
	d := 425 * time.Microsecond
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = now.Format("15:04:05.000000")
		_ = fmt.Sprintf("+%d µs", d.Microseconds())
	}
}

func BenchmarkPerf_TimestampAndDelta_Accelerated(b *testing.B) {
	now := time.Now()
	d := 425 * time.Microsecond
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = workbench.FormatClockMicrosFast(now)
		_ = workbench.FormatDeltaFast(d)
	}
}

func BenchmarkPerf_DelimiterSplitter1000Frames_AcceleratedSlab(b *testing.B) {
	burst := bytes.Repeat([]byte("12.45,-8.12,24.01,99.8\n"), 1000)
	sp, _ := framer.NewDelimiterSplitter(framer.DelimiterConfig{Delimiter: []byte("\n")})
	b.ReportAllocs()
	b.SetBytes(int64(len(burst)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frames := sp.Feed(burst)
		if len(frames) != 1000 {
			b.Fatalf("got %d frames", len(frames))
		}
	}
}

func BenchmarkPerf_CRC16Modbus4KB_SlicingBy8(b *testing.B) {
	payload := bytes.Repeat([]byte{0x01, 0x03, 0x00, 0x10, 0xAA, 0x55, 0xFE, 0x09}, 512) // 4096 bytes
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = framer.ComputeCRC16ModbusFast(payload)
	}
}

func TestAcceleratedFormattersBitExactEquivalence(t *testing.T) {
	sample := []byte("PlutoSDR BusyBox v1.36.1\x00\x1e\x1f\xffHello World 1234567890!")
	wantDump := legacyFormatHexDumpBlock(sample)
	gotDump := workbench.FormatHexDumpBlockFast(sample)
	if gotDump != wantDump {
		t.Fatalf("FormatHexDumpBlockFast mismatch:\ngot:\n%s\nwant:\n%s", gotDump, wantDump)
	}

	now := time.Date(2026, 12, 17, 22, 20, 30, 123456000, time.Local)
	if got, want := workbench.FormatClockMicrosFast(now), now.Format("15:04:05.000000"); got != want {
		t.Fatalf("FormatClockMicrosFast = %q, want %q", got, want)
	}
}

func BenchmarkPerf_FilerSort100Items_AcceleratedZeroAlloc(b *testing.B) {
	seed := make([]workbench.FilerItem, 100)
	seed[0] = workbench.FilerItem{Name: "..", IsDir: true}
	for i := 1; i < len(seed); i++ {
		seed[i] = workbench.FilerItem{
			Name:  fmt.Sprintf("Project_Module_%03d_Config.YAML", (i*37)%100),
			IsDir: i%4 == 0,
			Size:  int64(i * 1024),
		}
	}
	work := make([]workbench.FilerItem, len(seed))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		copy(work, seed)
		workbench.SortFilerItemsByMode(work, "name", false)
	}
}

func BenchmarkPerf_BuiltinThemesCatalog_CachedZeroSort(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		themes := vtterm.BuiltinThemes()
		if len(themes) == 0 {
			b.Fatal("empty themes")
		}
	}
}

func BenchmarkPerf_NewConnDialogState_LazySchema(b *testing.B) {
	reg := protocol.NewDefaultRegistry()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st := workbench.NewConnDialogStateFor(reg)
		if st == nil {
			b.Fatal("nil state")
		}
	}
}

func BenchmarkPerf_WaitingDesktopPlaceholder_SharedZeroAlloc(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		img := remotedesk.SharedWaitingDesktopPlaceholderFrame()
		if img == nil {
			b.Fatal("nil frame")
		}
	}
}

func TestAcceleratedCompareFoldAndMonthDayClock(t *testing.T) {
	pairs := [][2]string{
		{"alpha.go", "Beta.go"},
		{"README.md", "readme.txt"},
		{"config_01.json", "CONFIG_01.json"},
		{"中文目录_A", "中文目录_B"},
	}
	for _, pr := range pairs {
		got := workbench.CompareFoldFast(pr[0], pr[1])
		la, lb := strings.ToLower(pr[0]), strings.ToLower(pr[1])
		want := 0
		if la < lb {
			want = -1
		} else if la > lb {
			want = 1
		}
		if got != want {
			t.Fatalf("CompareFoldFast(%q, %q) = %d, want %d", pr[0], pr[1], got, want)
		}
	}

	ts := time.Date(2026, 5, 9, 8, 4, 59, 0, time.Local)
	if got, want := workbench.FormatMonthDayClockFast(ts), ts.Format("01-02 15:04"); got != want {
		t.Fatalf("FormatMonthDayClockFast = %q, want %q", got, want)
	}
}
