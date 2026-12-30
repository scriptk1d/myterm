// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command gen_winres builds complete Windows COFF resource objects
// (rsrc_windows_amd64.syso, rsrc_windows_arm64.syso, rsrc_windows_386.syso)
// embedding multi-resolution application icons (RT_ICON + RT_GROUP_ICON),
// complete PE VS_VERSION_INFO metadata (including MyGoIdentifier), and an
// explicit non-elevated asInvoker Windows 10/11 UAC manifest (RT_MANIFEST).
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type mygoManifestConfig struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Identifier string `json:"identifier"`
	Publisher  string `json:"publisher"`
	Copyright  string `json:"copyright"`
	Windows    struct {
		Icon string `json:"icon"`
	} `json:"windows"`
}

type winLangEntry struct {
	id          uint16
	description string
}

func main() {
	var (
		rootDir = flag.String("root", ".", "Repository root directory")
		verFlag = flag.String("version", "", "Explicit semantic version override (defaults to AppVersion in pkg/workbench/about_view.go)")
	)
	flag.Parse()

	cfgBytes, err := os.ReadFile(filepath.Join(*rootDir, "mygo.json"))
	if err != nil {
		fatalf("read mygo.json: %v", err)
	}
	var cfg mygoManifestConfig
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		fatalf("parse mygo.json: %v", err)
	}

	ver := strings.TrimSpace(*verFlag)
	if ver == "" {
		ver = readAppVersionFromSource(filepath.Join(*rootDir, "pkg", "workbench", "about_view.go"))
	}
	if ver == "" {
		ver = strings.TrimSpace(cfg.Version)
	}
	if ver == "" {
		ver = "2.4.0"
	}
	ver = strings.TrimPrefix(ver, "v")
	cfg.Version = ver

	if strings.TrimSpace(cfg.Name) == "" {
		cfg.Name = "myterm"
	}
	if strings.TrimSpace(cfg.Identifier) == "" {
		cfg.Identifier = "io.github.scriptk1d.myterm"
	}
	if strings.TrimSpace(cfg.Publisher) == "" {
		cfg.Publisher = "scriptk1d"
	}
	if strings.TrimSpace(cfg.Copyright) == "" {
		cfg.Copyright = "Copyright (c) 2026 scriptk1d"
	}

	iconRel := strings.TrimSpace(cfg.Windows.Icon)
	if iconRel == "" {
		iconRel = "assets/icon.ico"
	}
	icoBytes, err := os.ReadFile(filepath.Join(*rootDir, filepath.FromSlash(iconRel)))
	if err != nil {
		fatalf("read %s: %v", iconRel, err)
	}
	groupIcon, iconImages, err := parseICOResources(icoBytes)
	if err != nil {
		fatalf("parse %s: %v", iconRel, err)
	}

	for _, arch := range []string{"amd64", "arm64", "386"} {
		sysoBytes, err := buildCOFFSyso(cfg, arch, groupIcon, iconImages)
		if err != nil {
			fatalf("build %s syso: %v", arch, err)
		}
		outPath := filepath.Join(*rootDir, fmt.Sprintf("rsrc_windows_%s.syso", arch))
		if err := os.WriteFile(outPath, sysoBytes, 0o644); err != nil {
			fatalf("write %s: %v", outPath, err)
		}
		fmt.Printf("generated %s (%d bytes, version=%s)\n", outPath, len(sysoBytes), cfg.Version)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gen_winres: "+format+"\n", args...)
	os.Exit(1)
}

func readAppVersionFromSource(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	re := regexp.MustCompile(`(?m)^var\s+AppVersion\s*=\s*"([^"]+)"`)
	if m := re.FindSubmatch(raw); len(m) == 2 {
		return strings.TrimSpace(string(m[1]))
	}
	return ""
}

func parseICOResources(src []byte) ([]byte, map[uint16][]byte, error) {
	le := binary.LittleEndian
	if len(src) < 6 || le.Uint16(src) != 0 || le.Uint16(src[2:]) != 1 {
		return nil, nil, fmt.Errorf("invalid ICO header")
	}
	count := int(le.Uint16(src[4:]))
	end := 6 + 16*count
	if count == 0 || end > len(src) {
		return nil, nil, fmt.Errorf("invalid ICO directory")
	}
	group := make([]byte, 6, 6+14*count)
	copy(group, src[:6])
	images := make(map[uint16][]byte, count)
	for i := range count {
		entry := src[6+16*i:]
		size := int64(le.Uint32(entry[8:]))
		off := int64(le.Uint32(entry[12:]))
		if size == 0 || off < int64(end) || off+size > int64(len(src)) {
			return nil, nil, fmt.Errorf("invalid ICO entry %d", i+1)
		}
		id := uint16(i + 1)
		images[id] = src[off : off+size]
		group = append(group, entry[:12]...)
		group = le.AppendUint16(group, id)
	}
	return group, images, nil
}

func buildCOFFSyso(cfg mygoManifestConfig, goarch string, groupIcon []byte, iconImages map[uint16][]byte) ([]byte, error) {
	archSpec, ok := map[string]struct{ machine, reloc uint16 }{
		"amd64": {0x8664, 0x0003}, // IMAGE_FILE_MACHINE_AMD64, IMAGE_REL_AMD64_ADDR32NB
		"arm64": {0xAA64, 0x0002}, // IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_ARM64_ADDR32NB
		"386":   {0x014C, 0x0007}, // IMAGE_FILE_MACHINE_I386, IMAGE_REL_I386_DIR32NB
	}[goarch]
	if !ok {
		return nil, fmt.Errorf("unsupported Windows GOARCH %q", goarch)
	}

	const (
		rtIcon      = 3
		rtGroupIcon = 14
		rtVersion   = 16
		rtManifest  = 24
	)

	langs := []winLangEntry{
		{id: 0x0409, description: "myterm Terminal and Remote Desktop Client"},
		{id: 0x0804, description: "myterm 终端与远程桌面客户端"},
	}

	res := map[uint16]map[uint16][]byte{
		rtIcon:      iconImages,
		rtGroupIcon: {1: groupIcon},
		rtVersion:   {1: buildVersionResource(cfg, langs)},
		rtManifest:  {1: []byte(buildWindowsApplicationManifest(cfg))},
	}

	types := sortedUint16Keys(res)
	dirSize := func(n int) int { return 16 + 8*n }
	size := dirSize(len(types))
	for _, t := range types {
		size += dirSize(len(res[t])) + len(res[t])*dirSize(1)
	}
	entriesAt := size
	count := 0
	for _, t := range types {
		count += len(res[t])
	}
	dataAt := entriesAt + 16*count

	raw := make([]byte, dataAt)
	le := binary.LittleEndian
	setDirCount := func(at, n int) {
		le.PutUint16(raw[at+14:], uint16(n))
	}

	var relocs []uint32
	var data bytes.Buffer
	setDirCount(0, len(types))
	next := dirSize(len(types))
	entry := entriesAt

	for i, t := range types {
		le.PutUint32(raw[16+8*i:], uint32(t))
		le.PutUint32(raw[16+8*i+4:], uint32(next)|0x80000000)
		ids := sortedUint16Keys(res[t])
		idDir := next
		setDirCount(idDir, len(ids))
		next += dirSize(len(ids))

		for j, id := range ids {
			le.PutUint32(raw[idDir+16+8*j:], uint32(id))
			le.PutUint32(raw[idDir+16+8*j+4:], uint32(next)|0x80000000)
			setDirCount(next, 1)
			le.PutUint32(raw[next+16:], uint32(langs[0].id))
			le.PutUint32(raw[next+20:], uint32(entry))
			next += dirSize(1)

			for data.Len()%8 != 0 {
				data.WriteByte(0)
			}
			le.PutUint32(raw[entry:], uint32(dataAt+data.Len()))
			le.PutUint32(raw[entry+4:], uint32(len(res[t][id])))
			relocs = append(relocs, uint32(entry))
			entry += 16
			data.Write(res[t][id])
		}
	}

	raw = append(raw, data.Bytes()...)
	for len(raw)%4 != 0 {
		raw = append(raw, 0)
	}

	var out bytes.Buffer
	const headerSize, sectionHeaderSize = 20, 40
	rawAt := headerSize + sectionHeaderSize
	relocAt := rawAt + len(raw)
	symbolsAt := relocAt + 10*len(relocs)

	_ = binary.Write(&out, le, struct {
		Machine, Sections                   uint16
		Time, Symbols, SymbolCount          uint32
		OptionalHeaderSize, Characteristics uint16
	}{archSpec.machine, 1, 0, uint32(symbolsAt), 1, 0, 0})

	_ = binary.Write(&out, le, struct {
		Name                                        [8]byte
		VirtualSize, VirtualAddress, RawSize, RawAt uint32
		RelocAt, LineNumbersAt                      uint32
		Relocs, LineNumbers                         uint16
		Characteristics                             uint32
	}{[8]byte{'.', 'r', 's', 'r', 'c'}, 0, 0, uint32(len(raw)), uint32(rawAt), uint32(relocAt), 0, uint16(len(relocs)), 0, 0x40000040})

	out.Write(raw)
	for _, r := range relocs {
		_ = binary.Write(&out, le, r)
		_ = binary.Write(&out, le, uint32(0))
		_ = binary.Write(&out, le, archSpec.reloc)
	}

	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint16(1))
	_ = binary.Write(&out, le, uint16(0))
	out.Write([]byte{3, 0})
	_ = binary.Write(&out, le, uint32(4))
	return out.Bytes(), nil
}

func sortedUint16Keys[V any](m map[uint16]V) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func parseWindowsQuadVersion(v string) [4]uint16 {
	var out [4]uint16
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "-")
	for i, part := range strings.SplitN(v, ".", 4) {
		n, _ := strconv.Atoi(part)
		if n >= 0 && n <= 65535 {
			out[i] = uint16(n)
		}
	}
	return out
}

func buildWindowsApplicationManifest(cfg mygoManifestConfig) string {
	v := parseWindowsQuadVersion(cfg.Version)
	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return -1
	}, cfg.Identifier)
	if safeName == "" {
		safeName = "io.github.scriptk1d.myterm"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="%s" version="%d.%d.%d.%d" processorArchitecture="*"/>
  <description>myterm Terminal and Remote Desktop Client</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
`, safeName, v[0], v[1], v[2], v[3])
}

type verTreeNode struct {
	key      string
	text     bool
	value    []byte
	valueLen int
	children []verTreeNode
}

func (n verTreeNode) encode() []byte {
	b := make([]byte, 6)
	for _, u := range utf16.Encode([]rune(n.key + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	pad()
	b = append(b, n.value...)
	for _, child := range n.children {
		pad()
		b = append(b, child.encode()...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(n.valueLen))
	if n.text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	return b
}

func buildVersionResource(cfg mygoManifestConfig, langs []winLangEntry) []byte {
	v := parseWindowsQuadVersion(cfg.Version)
	fixed := make([]byte, 52)
	le := binary.LittleEndian
	le.PutUint32(fixed[0:], 0xFEEF04BD) // VS_FFI_SIGNATURE
	le.PutUint32(fixed[4:], 0x00010000) // VS_FFI_STRUCVERSION
	le.PutUint32(fixed[8:], uint32(v[0])<<16|uint32(v[1]))
	le.PutUint32(fixed[12:], uint32(v[2])<<16|uint32(v[3]))
	copy(fixed[16:24], fixed[8:16])
	le.PutUint32(fixed[24:], 0x3F)
	le.PutUint32(fixed[32:], 0x00040004) // VOS_NT_WINDOWS32
	le.PutUint32(fixed[36:], 1)          // VFT_APP

	exeName := cfg.Name + ".exe"
	quadVerStr := fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])

	var tables []verTreeNode
	var translation []byte
	for _, l := range langs {
		var rows []verTreeNode
		for _, kv := range [][2]string{
			{"CompanyName", cfg.Publisher},
			{"FileDescription", l.description},
			{"FileVersion", quadVerStr},
			{"InternalName", cfg.Name},
			{"LegalCopyright", cfg.Copyright},
			{"OriginalFilename", exeName},
			{"ProductName", cfg.Name},
			{"ProductVersion", cfg.Version},
			{"MyGoIdentifier", cfg.Identifier},
		} {
			if kv[1] == "" {
				continue
			}
			u16 := utf16.Encode([]rune(kv[1] + "\x00"))
			val := make([]byte, 2*len(u16))
			for i, u := range u16 {
				le.PutUint16(val[2*i:], u)
			}
			rows = append(rows, verTreeNode{
				key:      kv[0],
				text:     true,
				value:    val,
				valueLen: len(u16),
			})
		}
		tables = append(tables, verTreeNode{
			key:      fmt.Sprintf("%04x%04x", l.id, 1200),
			text:     true,
			children: rows,
		})
		translation = append(translation, byte(l.id), byte(l.id>>8), 0xB0, 0x04)
	}

	root := verTreeNode{
		key:      "VS_VERSION_INFO",
		value:    fixed,
		valueLen: len(fixed),
		children: []verTreeNode{
			{key: "StringFileInfo", text: true, children: tables},
			{key: "VarFileInfo", text: true, children: []verTreeNode{
				{key: "Translation", value: translation, valueLen: len(translation)},
			}},
		},
	}
	return root.encode()
}
