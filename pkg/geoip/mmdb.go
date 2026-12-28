// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mmdb.go
 * @brief Zero-dependency pure-Go MaxMind DB (MMDB v2) binary reader supporting IPv4/IPv6
 *        search trees (24/28/32-bit records) and full data-section decoding.
 * @ingroup geoip
 */
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
)

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// MMDBMetadata holds parsed header metadata from an MMDB v2 database.
type MMDBMetadata struct {
	BinaryFormatMajorVersion uint16
	BinaryFormatMinorVersion uint16
	BuildEpoch               uint64
	DatabaseType             string
	Description              map[string]string
	IPVersion                uint16
	Languages                []string
	NodeCount                uint32
	RecordSize               uint16
}

// MMDB is an immutable, concurrency-safe pure-Go MaxMind DB v2 reader.
type MMDB struct {
	buf             []byte
	meta            MMDBMetadata
	nodeSize        uint64
	searchTreeSize  uint64
	dataSectionOff  uint64
	ipv4StartNode   uint32
}

// OpenMMDB reads and validates an MMDB v2 file from disk.
func OpenMMDB(path string) (*MMDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMMDB(data)
}

// ParseMMDB parses and validates an in-memory MMDB v2 byte slice.
func ParseMMDB(data []byte) (*MMDB, error) {
	if len(data) < len(mmdbMetadataMarker)+16 {
		return nil, errors.New("geoip: mmdb file too small")
	}
	// MMDB spec states metadata is within the last 128 KiB of the file.
	searchStart := 0
	if len(data) > 128*1024 {
		searchStart = len(data) - 128*1024
	}
	idx := bytes.LastIndex(data[searchStart:], mmdbMetadataMarker)
	if idx < 0 {
		return nil, errors.New("geoip: mmdb metadata marker not found")
	}
	metaStart := uint64(searchStart + idx + len(mmdbMetadataMarker))
	dec := mmdbDecoder{buf: data[metaStart:]}
	rawMeta, _, err := dec.decodeValue(0, 0)
	if err != nil {
		return nil, fmt.Errorf("geoip: decode mmdb metadata: %w", err)
	}
	metaMap, ok := rawMeta.(map[string]any)
	if !ok {
		return nil, errors.New("geoip: mmdb metadata root is not a map")
	}

	meta := MMDBMetadata{
		BinaryFormatMajorVersion: uint16(asUint64(metaMap["binary_format_major_version"])),
		BinaryFormatMinorVersion: uint16(asUint64(metaMap["binary_format_minor_version"])),
		BuildEpoch:               asUint64(metaMap["build_epoch"]),
		DatabaseType:             asString(metaMap["database_type"]),
		IPVersion:                uint16(asUint64(metaMap["ip_version"])),
		NodeCount:                uint32(asUint64(metaMap["node_count"])),
		RecordSize:               uint16(asUint64(metaMap["record_size"])),
	}
	if meta.BinaryFormatMajorVersion != 2 {
		return nil, fmt.Errorf("geoip: unsupported mmdb major version %d", meta.BinaryFormatMajorVersion)
	}
	if meta.RecordSize != 24 && meta.RecordSize != 28 && meta.RecordSize != 32 {
		return nil, fmt.Errorf("geoip: unsupported mmdb record size %d", meta.RecordSize)
	}
	if meta.NodeCount == 0 {
		return nil, errors.New("geoip: mmdb node_count is 0")
	}
	if desc, ok := metaMap["description"].(map[string]any); ok {
		meta.Description = make(map[string]string, len(desc))
		for k, v := range desc {
			if s, ok := v.(string); ok {
				meta.Description[k] = s
			}
		}
	}
	if langs, ok := metaMap["languages"].([]any); ok {
		for _, lv := range langs {
			if s, ok := lv.(string); ok {
				meta.Languages = append(meta.Languages, s)
			}
		}
	}

	nodeSize := uint64(meta.RecordSize) * 2 / 8
	searchTreeSize := uint64(meta.NodeCount) * nodeSize
	dataSectionOff := searchTreeSize + 16 // 16-byte null separator
	if dataSectionOff >= metaStart {
		return nil, errors.New("geoip: mmdb search tree exceeds file bounds")
	}

	db := &MMDB{
		buf:            data,
		meta:           meta,
		nodeSize:       nodeSize,
		searchTreeSize: searchTreeSize,
		dataSectionOff: dataSectionOff,
	}
	// Precompute IPv4 start node inside IPv6 tree (96 zero bits -> ::/96).
	if meta.IPVersion == 6 {
		node := uint32(0)
		for i := 0; i < 96 && node < meta.NodeCount; i++ {
			node, err = db.readNode(node, 0)
			if err != nil {
				return nil, err
			}
		}
		db.ipv4StartNode = node
	}
	return db, nil
}

// Metadata returns the parsed MMDB header metadata.
func (db *MMDB) Metadata() MMDBMetadata {
	if db == nil {
		return MMDBMetadata{}
	}
	return db.meta
}

// LookupRaw looks up addr in the MMDB search tree and returns the decoded record map (or nil if not found).
func (db *MMDB) LookupRaw(addr netip.Addr) (map[string]any, error) {
	if db == nil || !addr.IsValid() {
		return nil, nil
	}
	addr = addr.Unmap()
	var ipBytes []byte
	var node uint32
	if addr.Is4() {
		a4 := addr.As4()
		ipBytes = a4[:]
		if db.meta.IPVersion == 6 {
			node = db.ipv4StartNode
		}
	} else {
		if db.meta.IPVersion != 6 {
			return nil, nil
		}
		a16 := addr.As16()
		ipBytes = a16[:]
	}

	bitCount := len(ipBytes) * 8
	for i := 0; i < bitCount && node < db.meta.NodeCount; i++ {
		bit := (ipBytes[i>>3] >> uint(7-(i&7))) & 1
		var err error
		node, err = db.readNode(node, bit)
		if err != nil {
			return nil, err
		}
	}

	if node == db.meta.NodeCount {
		return nil, nil // Record not found
	}
	if node < db.meta.NodeCount {
		return nil, errors.New("geoip: mmdb search tree terminated prematurely")
	}

	// Data section offset formula per MMDB v2 spec:
	// resolved = (node - node_count) - 16
	if uint64(node) < uint64(db.meta.NodeCount)+16 {
		return nil, errors.New("geoip: mmdb invalid data pointer")
	}
	relOff := uint64(node) - uint64(db.meta.NodeCount) - 16
	if db.dataSectionOff+relOff >= uint64(len(db.buf)) {
		return nil, errors.New("geoip: mmdb data offset out of range")
	}
	dec := mmdbDecoder{buf: db.buf[db.dataSectionOff:]}
	val, _, err := dec.decodeValue(relOff, 0)
	if err != nil {
		return nil, err
	}
	m, _ := val.(map[string]any)
	return m, nil
}

func (db *MMDB) readNode(nodeNum uint32, bit byte) (uint32, error) {
	off := uint64(nodeNum) * db.nodeSize
	if off+db.nodeSize > db.searchTreeSize {
		return 0, errors.New("geoip: mmdb node offset out of range")
	}
	b := db.buf[off : off+db.nodeSize]
	switch db.meta.RecordSize {
	case 24:
		if bit == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5]), nil
	case 28:
		if bit == 0 {
			return (uint32(b[3]&0xF0) << 20) | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]), nil
		}
		return (uint32(b[3]&0x0F) << 24) | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6]), nil
	case 32:
		if bit == 0 {
			return binary.BigEndian.Uint32(b[0:4]), nil
		}
		return binary.BigEndian.Uint32(b[4:8]), nil
	default:
		return 0, fmt.Errorf("geoip: invalid record size %d", db.meta.RecordSize)
	}
}

type mmdbDecoder struct {
	buf []byte
}

const mmdbMaxDecodeDepth = 32

func (d *mmdbDecoder) decodeValue(offset uint64, depth int) (any, uint64, error) {
	if depth > mmdbMaxDecodeDepth {
		return nil, 0, errors.New("geoip: mmdb max decode depth exceeded")
	}
	if offset >= uint64(len(d.buf)) {
		return nil, 0, errors.New("geoip: mmdb unexpected EOF")
	}
	ctrl := d.buf[offset]
	offset++

	typ := ctrl >> 5
	if typ == 1 {
		// Pointer
		ptr, nextOff, err := d.decodePointer(ctrl, offset)
		if err != nil {
			return nil, 0, err
		}
		val, _, err := d.decodeValue(ptr, depth+1)
		return val, nextOff, err
	}
	if typ == 0 {
		// Extended type
		if offset >= uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb unexpected EOF in extended type")
		}
		typ = d.buf[offset] + 7
		offset++
	}

	size, offset, err := d.decodeSize(ctrl, offset)
	if err != nil {
		return nil, 0, err
	}

	switch typ {
	case 2: // UTF-8 string
		if offset+size > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb string out of bounds")
		}
		return string(d.buf[offset : offset+size]), offset + size, nil
	case 3: // Double (IEEE 754 64-bit)
		if size != 8 || offset+8 > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb invalid double")
		}
		bits := binary.BigEndian.Uint64(d.buf[offset : offset+8])
		return math.Float64frombits(bits), offset + 8, nil
	case 4: // Bytes
		if offset+size > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb bytes out of bounds")
		}
		cp := make([]byte, size)
		copy(cp, d.buf[offset:offset+size])
		return cp, offset + size, nil
	case 5, 6, 9: // uint16, uint32, uint64
		if size > 8 || offset+size > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb uint out of bounds")
		}
		var v uint64
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint64(d.buf[offset+i])
		}
		return v, offset + size, nil
	case 7: // Map
		m := make(map[string]any, min(size, 64))
		for i := uint64(0); i < size; i++ {
			kVal, nextOff, err := d.decodeValue(offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			kStr, ok := kVal.(string)
			if !ok {
				return nil, 0, errors.New("geoip: mmdb map key is not string")
			}
			vVal, nextOff2, err := d.decodeValue(nextOff, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[kStr] = vVal
			offset = nextOff2
		}
		return m, offset, nil
	case 8: // int32
		if size > 4 || offset+size > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb int32 out of bounds")
		}
		var v uint32
		for i := uint64(0); i < size; i++ {
			v = (v << 8) | uint32(d.buf[offset+i])
		}
		return int32(v), offset + size, nil
	case 10: // uint128 (return raw bytes)
		if size > 16 || offset+size > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb uint128 out of bounds")
		}
		cp := make([]byte, size)
		copy(cp, d.buf[offset:offset+size])
		return cp, offset + size, nil
	case 11: // Array
		arr := make([]any, 0, min(size, 64))
		for i := uint64(0); i < size; i++ {
			elem, nextOff, err := d.decodeValue(offset, depth+1)
			if err != nil {
				return nil, 0, err
			}
			arr = append(arr, elem)
			offset = nextOff
		}
		return arr, offset, nil
	case 14: // Boolean
		return size != 0, offset, nil
	case 15: // Float (IEEE 754 32-bit)
		if size != 4 || offset+4 > uint64(len(d.buf)) {
			return nil, 0, errors.New("geoip: mmdb invalid float")
		}
		bits := binary.BigEndian.Uint32(d.buf[offset : offset+4])
		return math.Float32frombits(bits), offset + 4, nil
	default:
		return nil, 0, fmt.Errorf("geoip: unsupported mmdb data type %d", typ)
	}
}

func (d *mmdbDecoder) decodePointer(ctrl byte, offset uint64) (uint64, uint64, error) {
	ptrSize := (ctrl >> 3) & 0x03
	val := uint64(ctrl & 0x07)
	switch ptrSize {
	case 0:
		if offset >= uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb pointer EOF")
		}
		return (val << 8) | uint64(d.buf[offset]), offset + 1, nil
	case 1:
		if offset+2 > uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb pointer EOF")
		}
		p := (val << 16) | uint64(d.buf[offset])<<8 | uint64(d.buf[offset+1])
		return p + 2048, offset + 2, nil
	case 2:
		if offset+3 > uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb pointer EOF")
		}
		p := (val << 24) | uint64(d.buf[offset])<<16 | uint64(d.buf[offset+1])<<8 | uint64(d.buf[offset+2])
		return p + 526336, offset + 3, nil
	case 3:
		if offset+4 > uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb pointer EOF")
		}
		return uint64(binary.BigEndian.Uint32(d.buf[offset : offset+4])), offset + 4, nil
	default:
		return 0, 0, errors.New("geoip: invalid pointer size")
	}
}

func (d *mmdbDecoder) decodeSize(ctrl byte, offset uint64) (uint64, uint64, error) {
	sz := uint64(ctrl & 0x1F)
	switch {
	case sz < 29:
		return sz, offset, nil
	case sz == 29:
		if offset >= uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb size EOF")
		}
		return 29 + uint64(d.buf[offset]), offset + 1, nil
	case sz == 30:
		if offset+2 > uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb size EOF")
		}
		return 285 + uint64(binary.BigEndian.Uint16(d.buf[offset:offset+2])), offset + 2, nil
	default:
		if offset+3 > uint64(len(d.buf)) {
			return 0, 0, errors.New("geoip: mmdb size EOF")
		}
		v := uint64(d.buf[offset])<<16 | uint64(d.buf[offset+1])<<8 | uint64(d.buf[offset+2])
		return 65821 + v, offset + 3, nil
	}
}

func asUint64(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case int32:
		if x >= 0 {
			return uint64(x)
		}
	}
	return 0
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
