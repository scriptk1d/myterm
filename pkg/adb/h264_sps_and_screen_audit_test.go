// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package adb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

// buildTestHighProfileSPS builds a minimal valid High Profile (100) Level 4.0 H.264 SPS NAL body
// with optional VUI bitstream_restriction parameters for rigorous Annex E.2.1 conformance testing.
func buildTestHighProfileSPS(mbW, mbH, maxRef uint32, withExistingInvalidVUI bool) []byte {
	bw := &expGolombWriter{}
	// profile_idc = 100 (High), constraint_set flags = 0x00, level_idc = 40
	profileHdr := []byte{100, 0x00, 40}
	bw.writeBitsFromSlice(profileHdr, 24)
	bw.writeUE(0)  // seq_parameter_set_id = 0
	bw.writeUE(1)  // chroma_format_idc = 1 (4:2:0)
	bw.writeUE(0)  // bit_depth_luma_minus8 = 0
	bw.writeUE(0)  // bit_depth_chroma_minus8 = 0
	bw.writeBit(0) // qpprime_y_zero_transform_bypass_flag
	bw.writeBit(0) // seq_scaling_matrix_present_flag
	bw.writeUE(0)  // log2_max_frame_num_minus4
	bw.writeUE(0)  // pic_order_cnt_type = 0
	bw.writeUE(0)  // log2_max_pic_order_cnt_lsb_minus4
	bw.writeUE(maxRef)
	bw.writeBit(0)      // gaps_in_frame_num_value_allowed_flag
	bw.writeUE(mbW - 1) // pic_width_in_mbs_minus1
	bw.writeUE(mbH - 1) // pic_height_in_map_units_minus1
	bw.writeBit(1)      // frame_mbs_only_flag = 1
	bw.writeBit(1)      // direct_8x8_inference_flag = 1
	bw.writeBit(0)      // frame_cropping_flag = 0

	if !withExistingInvalidVUI {
		bw.writeBit(0) // vui_parameters_present_flag = 0
	} else {
		bw.writeBit(1) // vui_parameters_present_flag = 1
		for i := 0; i < 8; i++ {
			bw.writeBit(0) // aspect..pic_struct = 0
		}
		bw.writeBit(1) // bitstream_restriction_flag = 1
		bw.writeBit(1) // motion_vectors_over_pic_boundaries_flag
		bw.writeUE(0)  // max_bytes_per_pic_denom
		bw.writeUE(0)  // max_bits_per_mb_denom
		bw.writeUE(16) // out-of-spec (> 15) horizontal mv length
		bw.writeUE(16) // out-of-spec (> 15) vertical mv length
		bw.writeUE(2)  // non-zero max_num_reorder_frames
		bw.writeUE(2)  // max_dec_frame_buffering
	}
	rbsp := bw.finishRBSP()
	out := make([]byte, 0, len(rbsp)+4)
	out = append(out, 0x67) // NAL ref idc = 3, type = 7 (SPS)
	out = append(out, escapeRBSP(rbsp)...)
	return out
}

func decodePatchedVUIRestrictions(t *testing.T, spsBody []byte) (mvHoriz, mvVert, maxReorder, maxDecBuf uint32) {
	t.Helper()
	rbsp := unescapeRBSP(spsBody[1:])
	_, br, ok := parseSPSCore(rbsp)
	if !ok {
		t.Fatalf("parseSPSCore failed on patched SPS (%x)", spsBody)
	}
	if br.readBit() != 1 {
		t.Fatalf("expected vui_parameters_present_flag == 1")
	}
	for i := 0; i < 8; i++ {
		if br.readBit() != 0 {
			t.Fatalf("unexpected VUI optional flag %d set in synthetic SPS", i)
		}
	}
	if br.readBit() != 1 {
		t.Fatalf("expected bitstream_restriction_flag == 1")
	}
	_ = br.readBit() // motion_vectors_over_pic_boundaries_flag
	_ = br.readUE()  // max_bytes_per_pic_denom
	_ = br.readUE()  // max_bits_per_mb_denom
	mvHoriz = br.readUE()
	mvVert = br.readUE()
	maxReorder = br.readUE()
	maxDecBuf = br.readUE()
	if br.err {
		t.Fatalf("bitstream reader error reading VUI bitstream_restriction")
	}
	return mvHoriz, mvVert, maxReorder, maxDecBuf
}

func TestPatchH264SPSZeroReorderVUIAnnexEComplianceAndIdempotence(t *testing.T) {
	// Case 1: SPS without VUI (common Qualcomm/MediaTek c2 hardware AVC encoder output).
	rawNoVUI := buildTestHighProfileSPS(45, 80, 2, false) // 720x1280
	patched1 := PatchH264SPSZeroReorderVUI(rawNoVUI)

	w, h, ok := ParseH264SPSDimensions(patched1)
	if !ok || w != 720 || h != 1280 {
		t.Fatalf("expected 720x1280 dimensions after patch, got %dx%d (ok=%v)", w, h, ok)
	}
	mvH, mvV, reorder, decBuf := decodePatchedVUIRestrictions(t, patched1)
	if mvH > 15 || mvV > 15 {
		t.Fatalf("ITU-T Annex E.2.1 violation: log2_max_mv_length=(%d,%d) exceeds maximum 15", mvH, mvV)
	}
	if mvH != 13 || mvV != 11 || reorder != 0 || decBuf != 2 {
		t.Fatalf("unexpected VUI restriction values: mvH=%d mvV=%d reorder=%d decBuf=%d", mvH, mvV, reorder, decBuf)
	}

	// Idempotence: patching an already-patched SPS must return identical bytes.
	patched1Again := PatchH264SPSZeroReorderVUI(patched1)
	if !bytes.Equal(patched1, patched1Again) {
		t.Fatalf("expected PatchH264SPSZeroReorderVUI to be strictly idempotent")
	}

	// Case 2: SPS with existing out-of-range mv length (16) and non-zero reorder frames (2).
	rawBadVUI := buildTestHighProfileSPS(45, 80, 4, true)
	patched2 := PatchH264SPSZeroReorderVUI(rawBadVUI)
	mvH2, mvV2, reorder2, decBuf2 := decodePatchedVUIRestrictions(t, patched2)
	if mvH2 > 15 || mvV2 > 15 || reorder2 != 0 || decBuf2 < 4 {
		t.Fatalf("expected clamped <=15 MV lengths and reorder=0 decBuf>=4, got mvH=%d mvV=%d reorder=%d decBuf=%d",
			mvH2, mvV2, reorder2, decBuf2)
	}
}

func TestH264AccessUnitReaderCapturesDeviceErrorDiagnostics(t *testing.T) {
	errStream := strings.NewReader("ERROR: unable to configure video/avc codec (err=-38)\n")
	ar := NewH264AccessUnitReader(errStream)
	defer ar.Close()

	au, err := ar.NextAccessUnit()
	if !errors.Is(err, io.EOF) || len(au) != 0 {
		t.Fatalf("expected clean io.EOF with empty AU on device error text, got len=%d err=%v", len(au), err)
	}
	if !ar.IsEOF() {
		t.Fatal("expected ar.IsEOF() == true after stream closed")
	}
	diag := ar.DiagnosticText()
	if !strings.Contains(diag, "err=-38") {
		t.Fatalf("expected DiagnosticText to capture device codec error, got %q", diag)
	}
}

func TestComputeStreamConfigStrideAlignmentFor1216x2640Display(t *testing.T) {
	// Real 1.5K flagship geometry from user screenshot: 1216 x 2640.
	for _, tier := range []string{ScreenQualitySmooth, ScreenQualityHD, ScreenQualityUltra, "std720"} {
		sw, sh, br := computeStreamConfig(1216, 2640, tier)
		if sw <= 0 || sh <= 0 || br <= 0 {
			t.Fatalf("tier %s returned invalid geometry %dx%d @ %d bps", tier, sw, sh, br)
		}
		if tier != "std720" && (sw%32 != 0 || sh%16 != 0) {
			t.Fatalf("tier %s returned unaligned geometry %dx%d (expected width%%32==0, height%%16==0)", tier, sw, sh)
		}
		if sw > 2400 || sh > 2400 {
			t.Fatalf("tier %s exceeded 2400 hardware AVC safety ceiling: %dx%d", tier, sw, sh)
		}
	}
}

func TestReadRawScreencapStream12ByteAnd16ByteAndroidHeaders(t *testing.T) {
	const w, h = 4, 2
	pixels := make([]byte, w*h*4)
	for i := 0; i < len(pixels); i += 4 {
		pixels[i] = 0x11   // R
		pixels[i+1] = 0x22 // G
		pixels[i+2] = 0x33 // B
		pixels[i+3] = 0xff // A
	}

	// 1. Legacy 12-byte header (w, h, format=1 RGBA_8888).
	var buf12 bytes.Buffer
	_ = binary.Write(&buf12, binary.LittleEndian, uint32(w))
	_ = binary.Write(&buf12, binary.LittleEndian, uint32(h))
	_ = binary.Write(&buf12, binary.LittleEndian, uint32(1))
	buf12.Write(pixels)

	img12, n12, err := readRawScreencapStream(&buf12, nil)
	if err != nil || n12 != 12+len(pixels) {
		t.Fatalf("12-byte screencap failed: n=%d err=%v", n12, err)
	}
	if !bytes.Equal(img12.Pix[:len(pixels)], pixels) {
		t.Fatalf("12-byte screencap pixel mismatch: got %x want %x", img12.Pix[:8], pixels[:8])
	}

	// 2. Android 8+ 16-byte header (w, h, format=1, dataspace=0x08810000).
	var buf16 bytes.Buffer
	_ = binary.Write(&buf16, binary.LittleEndian, uint32(w))
	_ = binary.Write(&buf16, binary.LittleEndian, uint32(h))
	_ = binary.Write(&buf16, binary.LittleEndian, uint32(1))
	_ = binary.Write(&buf16, binary.LittleEndian, uint32(0x08810000))
	buf16.Write(pixels)

	img16, n16, err := readRawScreencapStream(&buf16, nil)
	if err != nil || n16 != 16+len(pixels) {
		t.Fatalf("16-byte screencap failed: n=%d err=%v", n16, err)
	}
	if !bytes.Equal(img16.Pix[:len(pixels)], pixels) {
		t.Fatalf("16-byte screencap dataspace shift bug: got %x want %x", img16.Pix[:8], pixels[:8])
	}
}
