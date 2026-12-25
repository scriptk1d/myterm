// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file xml_model.go
 * @brief Lossless Domain XML token-tree parser & mutator for compute, storage/ISO hot-mount, NICs, VNC/SPICE graphics,
 *        snapshots, storage pools/volumes, and Quick-Create KVM domain XML generation.
 * @ingroup libvirt
 */
package libvirt

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
)

// DomainDisk describes a parsed <disk> element inside a KVM domain XML.
type DomainDisk struct {
	Type       string // "file", "block", "network"
	Device     string // "disk", "cdrom", "floppy"
	DriverName string // "qemu"
	DriverType string // "qcow2", "raw"
	SourceFile string // file=... or dev=...
	TargetDev  string // "vda", "sda", "hdc"
	Bus        string // "virtio", "sata", "scsi", "ide"
	ReadOnly   bool
}

// DomainNIC describes a parsed <interface> element inside a KVM domain XML.
type DomainNIC struct {
	Type      string // "network", "bridge", "direct", "user"
	Source    string // network name, bridge name, or host dev
	Mode      string // e.g. "bridge" for direct/macvtap
	Model     string // "virtio", "e1000e", "e1000", "rtl8139"
	MAC       string // "52:54:00:xx:xx:xx"
	TargetDev string // live tap interface e.g. "vnet0"
	LinkState string // "up" or "down" (empty means up)
}

// DomainGraphics describes a parsed <graphics> element (VNC or SPICE) inside a KVM domain XML.
type DomainGraphics struct {
	Type     string // "vnc", "spice"
	Port     int    // -1 or live TCP port (e.g. 5900, 5901)
	AutoPort bool
	Listen   string // e.g. "127.0.0.1" or "0.0.0.0"
	Socket   string // optional Unix domain socket path
	Passwd   string
}

// DomainConfig holds structured hardware metadata extracted from Domain XML without losing unknown tags.
type DomainConfig struct {
	Type              string // "kvm", "qemu"
	Name              string
	UUID              string
	Title             string
	Description       string
	Arch              string
	Machine           string
	Firmware          string // "bios" or "efi"
	LoaderPath        string
	VCPUCurrent       int
	VCPUMax           int
	CPUMode           string // "host-passthrough", "host-model", "custom", ""
	MemoryKiB         uint64
	CurrentMemoryKiB  uint64
	BootDevs          []string // "hd", "cdrom", "network"
	BootMenu          bool
	Disks             []DomainDisk
	Interfaces        []DomainNIC
	Graphics          []DomainGraphics
	HasSerialConsole  bool
	HasQemuGuestAgent bool
	HasUSBTablet      bool
}

// PreferredVNC returns the active or configured VNC graphics entry if present.
func (c DomainConfig) PreferredVNC() (DomainGraphics, bool) {
	for _, g := range c.Graphics {
		if strings.EqualFold(g.Type, "vnc") {
			return g, true
		}
	}
	return DomainGraphics{}, false
}

// PreferredSPICE returns the active or configured SPICE graphics entry if present.
func (c DomainConfig) PreferredSPICE() (DomainGraphics, bool) {
	for _, g := range c.Graphics {
		if strings.EqualFold(g.Type, "spice") {
			return g, true
		}
	}
	return DomainGraphics{}, false
}

// DomainComputeBootEdit specifies non-destructive edits to compute, metadata, and boot order fields.
type DomainComputeBootEdit struct {
	Title            string
	Description      string
	VCPUCurrent      int
	VCPUMax          int
	CPUMode          string
	MemoryKiB        uint64
	CurrentMemoryKiB uint64
	BootDevs         []string
	BootMenu         bool
}

// QuickCreateVMSpec defines inputs for the Quick-Create KVM Virtual Machine Wizard.
type QuickCreateVMSpec struct {
	Name        string
	UUID        string // Auto-generated if empty
	Hypervisor  string // Default "kvm" (falls back to "qemu" if requested)
	Arch        string // "x86_64" or "aarch64"
	Machine     string // "q35", "pc", or "virt"
	Firmware    string // "bios" or "efi"
	VCPUs       int
	MemoryMiB   uint64
	CPUMode     string // "host-passthrough" or "host-model"
	DiskPath    string // Primary disk path (.qcow2 / .raw)
	DiskFormat  string // "qcow2" or "raw"
	DiskBus     string // "virtio", "sata", "scsi"
	ISOPath     string // Optional installer .iso image path for virtual CD-ROM
	NetworkType string // "network" (default NAT), "bridge", "direct", "user"
	NetworkSrc  string // "default", "br0", "eth0"
	NICModel    string // "virtio", "e1000e"
	MACAddress  string // Auto-generated 52:54:00:xx:xx:xx if empty
	VNCPassword string // Optional VNC password
}

// SnapshotInfo describes a parsed <domainsnapshot> XML record.
type SnapshotInfo struct {
	Name         string
	Description  string
	State        string
	CreationTime int64
	Parent       string
	IsCurrent    bool
}

// xmlTreeNode preserves arbitrary XML elements, attributes, namespaces, comments, and text children losslessly.
type xmlTreeNode struct {
	IsElem   bool
	Name     xml.Name
	Attrs    []xml.Attr
	Text     string
	Comment  string
	Children []*xmlTreeNode
}

func parseXMLTree(raw string) (*xmlTreeNode, error) {
	dec := xml.NewDecoder(strings.NewReader(raw))
	rootHolder := &xmlTreeNode{}
	stack := []*xmlTreeNode{rootHolder}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		cur := stack[len(stack)-1]
		switch t := tok.(type) {
		case xml.StartElement:
			attrs := make([]xml.Attr, len(t.Attr))
			copy(attrs, t.Attr)
			node := &xmlTreeNode{
				IsElem: true,
				Name:   t.Name,
				Attrs:  attrs,
			}
			cur.Children = append(cur.Children, node)
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			s := string(t)
			if len(s) > 0 {
				cur.Children = append(cur.Children, &xmlTreeNode{Text: s})
			}
		case xml.Comment:
			cur.Children = append(cur.Children, &xmlTreeNode{Comment: string(t)})
		}
	}
	for _, ch := range rootHolder.Children {
		if ch.IsElem {
			return ch, nil
		}
	}
	return nil, errors.New("empty xml document")
}

func serializeXMLNode(node *xmlTreeNode) string {
	var buf bytes.Buffer
	writeXMLNode(&buf, node)
	return strings.TrimSpace(buf.String()) + "\n"
}

func writeXMLNode(buf *bytes.Buffer, n *xmlTreeNode) {
	if n == nil {
		return
	}
	if !n.IsElem {
		if n.Comment != "" {
			buf.WriteString("<!--")
			buf.WriteString(n.Comment)
			buf.WriteString("-->")
			return
		}
		_ = xml.EscapeText(buf, []byte(n.Text))
		return
	}

	tagName := n.Name.Local
	hasNSAttr := false
	for _, a := range n.Attrs {
		if a.Name.Local == "xmlns" || a.Name.Space == "xmlns" {
			hasNSAttr = true
		}
	}

	buf.WriteByte('<')
	buf.WriteString(tagName)
	if n.Name.Space != "" && !hasNSAttr && !strings.Contains(tagName, ":") {
		// Preserve default namespace if needed on root
		if tagName == "domain" && strings.Contains(n.Name.Space, "libvirt.org/schemas/domain/qemu") {
			buf.WriteString(` xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0"`)
		}
	}
	for _, a := range n.Attrs {
		buf.WriteByte(' ')
		if a.Name.Space != "" && a.Name.Space != "xmlns" && !strings.HasPrefix(a.Name.Space, "http") {
			buf.WriteString(a.Name.Space)
			buf.WriteByte(':')
		} else if a.Name.Space == "xmlns" {
			buf.WriteString("xmlns:")
		}
		buf.WriteString(a.Name.Local)
		buf.WriteString(`="`)
		var attrBuf bytes.Buffer
		_ = xml.EscapeText(&attrBuf, []byte(a.Value))
		buf.WriteString(strings.ReplaceAll(attrBuf.String(), `"`, "&quot;"))
		buf.WriteByte('"')
	}

	if len(n.Children) == 0 {
		buf.WriteString("/>")
		return
	}
	buf.WriteByte('>')
	for _, ch := range n.Children {
		writeXMLNode(buf, ch)
	}
	buf.WriteString("</")
	buf.WriteString(tagName)
	buf.WriteByte('>')
}

func (n *xmlTreeNode) attr(local string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

func (n *xmlTreeNode) setAttr(local, val string) {
	for i := range n.Attrs {
		if n.Attrs[i].Name.Local == local {
			n.Attrs[i].Value = val
			return
		}
	}
	n.Attrs = append(n.Attrs, xml.Attr{Name: xml.Name{Local: local}, Value: val})
}

func (n *xmlTreeNode) removeAttr(local string) {
	out := n.Attrs[:0]
	for _, a := range n.Attrs {
		if a.Name.Local != local {
			out = append(out, a)
		}
	}
	n.Attrs = out
}

func (n *xmlTreeNode) firstChild(local string) *xmlTreeNode {
	for _, ch := range n.Children {
		if ch.IsElem && ch.Name.Local == local {
			return ch
		}
	}
	return nil
}

func (n *xmlTreeNode) ensureChild(local string) *xmlTreeNode {
	if c := n.firstChild(local); c != nil {
		return c
	}
	c := &xmlTreeNode{IsElem: true, Name: xml.Name{Local: local}}
	n.Children = append(n.Children, &xmlTreeNode{Text: "\n  "}, c)
	return c
}

func (n *xmlTreeNode) childrenNamed(local string) []*xmlTreeNode {
	var out []*xmlTreeNode
	for _, ch := range n.Children {
		if ch.IsElem && ch.Name.Local == local {
			out = append(out, ch)
		}
	}
	return out
}

func (n *xmlTreeNode) textContent() string {
	var sb strings.Builder
	for _, ch := range n.Children {
		if !ch.IsElem && ch.Comment == "" {
			sb.WriteString(ch.Text)
		}
	}
	return strings.TrimSpace(sb.String())
}

func (n *xmlTreeNode) setTextContent(val string) {
	n.Children = []*xmlTreeNode{{Text: val}}
}

func parseMemoryToKiB(valStr, unit string) uint64 {
	v, err := strconv.ParseUint(strings.TrimSpace(valStr), 10, 64)
	if err != nil {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "b", "bytes":
		return v / 1024
	case "", "k", "kib":
		return v
	case "kb":
		return (v * 1000) / 1024
	case "m", "mib":
		return v * 1024
	case "mb":
		return (v * 1000 * 1000) / 1024
	case "g", "gib":
		return v * 1024 * 1024
	case "gb":
		return (v * 1000 * 1000 * 1000) / 1024
	default:
		return v
	}
}

// ParseDomainXML extracts structured hardware and configuration fields from a libvirt Domain XML string.
func ParseDomainXML(rawXML string) (DomainConfig, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return DomainConfig{}, err
	}
	if root.Name.Local != "domain" {
		return DomainConfig{}, fmt.Errorf("expected <domain> root, got <%s>", root.Name.Local)
	}
	cfg := DomainConfig{
		Type:     root.attr("type"),
		Firmware: "bios",
	}
	if n := root.firstChild("name"); n != nil {
		cfg.Name = n.textContent()
	}
	if n := root.firstChild("uuid"); n != nil {
		cfg.UUID = n.textContent()
	}
	if n := root.firstChild("title"); n != nil {
		cfg.Title = n.textContent()
	}
	if n := root.firstChild("description"); n != nil {
		cfg.Description = n.textContent()
	}
	if n := root.firstChild("vcpu"); n != nil {
		maxV, _ := strconv.Atoi(n.textContent())
		curV, _ := strconv.Atoi(n.attr("current"))
		if maxV <= 0 {
			maxV = 1
		}
		if curV <= 0 {
			curV = maxV
		}
		cfg.VCPUMax = maxV
		cfg.VCPUCurrent = curV
	}
	if n := root.firstChild("memory"); n != nil {
		cfg.MemoryKiB = parseMemoryToKiB(n.textContent(), n.attr("unit"))
	}
	if n := root.firstChild("currentMemory"); n != nil {
		cfg.CurrentMemoryKiB = parseMemoryToKiB(n.textContent(), n.attr("unit"))
	} else {
		cfg.CurrentMemoryKiB = cfg.MemoryKiB
	}
	if cpuNode := root.firstChild("cpu"); cpuNode != nil {
		cfg.CPUMode = cpuNode.attr("mode")
	}

	if osNode := root.firstChild("os"); osNode != nil {
		if strings.EqualFold(osNode.attr("firmware"), "efi") {
			cfg.Firmware = "efi"
		}
		if tNode := osNode.firstChild("type"); tNode != nil {
			cfg.Arch = tNode.attr("arch")
			cfg.Machine = tNode.attr("machine")
		}
		if loader := osNode.firstChild("loader"); loader != nil {
			cfg.LoaderPath = loader.textContent()
			if strings.EqualFold(loader.attr("type"), "pflash") || strings.Contains(strings.ToUpper(cfg.LoaderPath), "OVMF") || strings.Contains(strings.ToUpper(cfg.LoaderPath), "AAVMF") || strings.Contains(strings.ToUpper(cfg.LoaderPath), "EFI") {
				cfg.Firmware = "efi"
			}
		}
		for _, b := range osNode.childrenNamed("boot") {
			if dev := strings.TrimSpace(b.attr("dev")); dev != "" {
				cfg.BootDevs = append(cfg.BootDevs, dev)
			}
		}
		if bm := osNode.firstChild("bootmenu"); bm != nil {
			cfg.BootMenu = strings.EqualFold(bm.attr("enable"), "yes")
		}
	}

	if devs := root.firstChild("devices"); devs != nil {
		for _, d := range devs.childrenNamed("disk") {
			dk := DomainDisk{
				Type:   d.attr("type"),
				Device: d.attr("device"),
			}
			if dk.Device == "" {
				dk.Device = "disk"
			}
			if drv := d.firstChild("driver"); drv != nil {
				dk.DriverName = drv.attr("name")
				dk.DriverType = drv.attr("type")
			}
			if src := d.firstChild("source"); src != nil {
				if f := src.attr("file"); f != "" {
					dk.SourceFile = f
				} else if dv := src.attr("dev"); dv != "" {
					dk.SourceFile = dv
				} else if nm := src.attr("name"); nm != "" {
					dk.SourceFile = nm
				}
			}
			if tgt := d.firstChild("target"); tgt != nil {
				dk.TargetDev = tgt.attr("dev")
				dk.Bus = tgt.attr("bus")
			}
			if d.firstChild("readonly") != nil || dk.Device == "cdrom" {
				dk.ReadOnly = true
			}
			cfg.Disks = append(cfg.Disks, dk)
		}

		for _, nic := range devs.childrenNamed("interface") {
			in := DomainNIC{
				Type: nic.attr("type"),
			}
			if src := nic.firstChild("source"); src != nil {
				switch in.Type {
				case "bridge":
					in.Source = src.attr("bridge")
				case "direct":
					in.Source = src.attr("dev")
					in.Mode = src.attr("mode")
				default:
					if nw := src.attr("network"); nw != "" {
						in.Source = nw
					} else if br := src.attr("bridge"); br != "" {
						in.Source = br
					}
				}
			}
			if mdl := nic.firstChild("model"); mdl != nil {
				in.Model = mdl.attr("type")
			}
			if mac := nic.firstChild("mac"); mac != nil {
				in.MAC = mac.attr("address")
			}
			if tgt := nic.firstChild("target"); tgt != nil {
				in.TargetDev = tgt.attr("dev")
			}
			if lnk := nic.firstChild("link"); lnk != nil {
				in.LinkState = lnk.attr("state")
			}
			cfg.Interfaces = append(cfg.Interfaces, in)
		}

		for _, g := range devs.childrenNamed("graphics") {
			gr := DomainGraphics{
				Type:     g.attr("type"),
				AutoPort: strings.EqualFold(g.attr("autoport"), "yes"),
				Listen:   g.attr("listen"),
				Socket:   g.attr("socket"),
				Passwd:   g.attr("passwd"),
				Port:     -1,
			}
			if pStr := g.attr("port"); pStr != "" {
				if p, pErr := strconv.Atoi(pStr); pErr == nil {
					gr.Port = p
				}
			}
			if gr.Listen == "" {
				if lNode := g.firstChild("listen"); lNode != nil {
					if addr := lNode.attr("address"); addr != "" {
						gr.Listen = addr
					}
					if sock := lNode.attr("socket"); sock != "" && gr.Socket == "" {
						gr.Socket = sock
					}
				}
			}
			cfg.Graphics = append(cfg.Graphics, gr)
		}

		if len(devs.childrenNamed("console")) > 0 || len(devs.childrenNamed("serial")) > 0 {
			cfg.HasSerialConsole = true
		}
		for _, ch := range devs.childrenNamed("channel") {
			if tgt := ch.firstChild("target"); tgt != nil && strings.Contains(tgt.attr("name"), "org.qemu.guest_agent") {
				cfg.HasQemuGuestAgent = true
			}
		}
		for _, inp := range devs.childrenNamed("input") {
			if inp.attr("type") == "tablet" {
				cfg.HasUSBTablet = true
			}
		}
	}
	return cfg, nil
}

// ApplyDomainComputeAndBootEdit losslessly updates compute, title/description, and boot order fields in rawXML.
func ApplyDomainComputeAndBootEdit(rawXML string, edit DomainComputeBootEdit) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	if edit.Title != "" || root.firstChild("title") != nil {
		root.ensureChild("title").setTextContent(edit.Title)
	}
	if edit.Description != "" || root.firstChild("description") != nil {
		root.ensureChild("description").setTextContent(edit.Description)
	}
	if edit.VCPUMax > 0 {
		cur := edit.VCPUCurrent
		if cur <= 0 || cur > edit.VCPUMax {
			cur = edit.VCPUMax
		}
		vNode := root.ensureChild("vcpu")
		if vNode.attr("placement") == "" {
			vNode.setAttr("placement", "static")
		}
		if cur < edit.VCPUMax {
			vNode.setAttr("current", strconv.Itoa(cur))
		} else {
			vNode.removeAttr("current")
		}
		vNode.setTextContent(strconv.Itoa(edit.VCPUMax))
	}
	if edit.MemoryKiB > 0 {
		mNode := root.ensureChild("memory")
		mNode.setAttr("unit", "KiB")
		mNode.setTextContent(strconv.FormatUint(edit.MemoryKiB, 10))

		curMem := edit.CurrentMemoryKiB
		if curMem == 0 || curMem > edit.MemoryKiB {
			curMem = edit.MemoryKiB
		}
		cmNode := root.ensureChild("currentMemory")
		cmNode.setAttr("unit", "KiB")
		cmNode.setTextContent(strconv.FormatUint(curMem, 10))
	}
	if edit.CPUMode != "" {
		cpuNode := root.ensureChild("cpu")
		cpuNode.setAttr("mode", edit.CPUMode)
	}

	if len(edit.BootDevs) > 0 {
		// Remove per-device <boot order=.../> if present because libvirt forbids mixing <os><boot> with device boot order.
		if devs := root.firstChild("devices"); devs != nil {
			for _, devElem := range devs.Children {
				if devElem.IsElem {
					filtered := devElem.Children[:0]
					for _, sub := range devElem.Children {
						if sub.IsElem && sub.Name.Local == "boot" {
							continue
						}
						filtered = append(filtered, sub)
					}
					devElem.Children = filtered
				}
			}
		}
		osNode := root.ensureChild("os")
		filtered := make([]*xmlTreeNode, 0, len(osNode.Children)+len(edit.BootDevs)+2)
		for _, sub := range osNode.Children {
			if sub.IsElem && (sub.Name.Local == "boot" || sub.Name.Local == "bootmenu") {
				continue
			}
			filtered = append(filtered, sub)
		}
		for _, bd := range edit.BootDevs {
			bd = strings.TrimSpace(bd)
			if bd == "" {
				continue
			}
			bNode := &xmlTreeNode{
				IsElem: true,
				Name:   xml.Name{Local: "boot"},
				Attrs:  []xml.Attr{{Name: xml.Name{Local: "dev"}, Value: bd}},
			}
			filtered = append(filtered, bNode)
		}
		bmVal := "no"
		if edit.BootMenu {
			bmVal = "yes"
		}
		filtered = append(filtered, &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "bootmenu"},
			Attrs:  []xml.Attr{{Name: xml.Name{Local: "enable"}, Value: bmVal}},
		})
		osNode.Children = filtered
	}
	return serializeXMLNode(root), nil
}

// ExtractAndMutateCDROMDeviceXML locates the CD-ROM <disk> matching targetDev (or the first CD-ROM / creates sda SATA CD-ROM),
// mutates its <source file=.../> for ISO swap or strips <source> + cache/aio attributes on eject,
// and returns BOTH the standalone <disk> XML (for live virDomainUpdateDeviceFlags) and the full updated Domain XML.
func ExtractAndMutateCDROMDeviceXML(rawXML, targetDev, newISOPath string) (deviceXML string, updatedDomainXML string, err error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", "", err
	}
	devs := root.ensureChild("devices")
	var cdNode *xmlTreeNode
	for _, d := range devs.childrenNamed("disk") {
		if d.attr("device") != "cdrom" {
			continue
		}
		tgt := d.firstChild("target")
		if targetDev == "" || (tgt != nil && tgt.attr("dev") == targetDev) {
			cdNode = d
			break
		}
	}
	isoClean := strings.TrimSpace(newISOPath)
	if cdNode == nil {
		if targetDev == "" {
			targetDev = "sda"
		}
		cdNode = &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "disk"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "type"}, Value: "file"},
				{Name: xml.Name{Local: "device"}, Value: "cdrom"},
			},
		}
		drv := &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "driver"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "name"}, Value: "qemu"},
				{Name: xml.Name{Local: "type"}, Value: "raw"},
			},
		}
		tgt := &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "target"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "dev"}, Value: targetDev},
				{Name: xml.Name{Local: "bus"}, Value: "sata"},
			},
		}
		ro := &xmlTreeNode{IsElem: true, Name: xml.Name{Local: "readonly"}}
		cdNode.Children = append(cdNode.Children, drv, tgt, ro)
		devs.Children = append(devs.Children, cdNode)
	}

	cdNode.setAttr("type", "file")
	cdNode.setAttr("device", "cdrom")
	drv := cdNode.ensureChild("driver")
	if drv.attr("name") == "" {
		drv.setAttr("name", "qemu")
	}
	drv.setAttr("type", "raw")
	if isoClean == "" {
		// QEMU rejects cache/aio attributes on empty CD-ROM drives during live eject.
		drv.removeAttr("cache")
		drv.removeAttr("aio")
		filtered := make([]*xmlTreeNode, 0, len(cdNode.Children))
		for _, sub := range cdNode.Children {
			if sub.IsElem && sub.Name.Local == "source" {
				continue
			}
			filtered = append(filtered, sub)
		}
		cdNode.Children = filtered
	} else {
		src := cdNode.ensureChild("source")
		src.removeAttr("dev")
		src.setAttr("file", isoClean)
	}
	if cdNode.firstChild("readonly") == nil {
		cdNode.Children = append(cdNode.Children, &xmlTreeNode{IsElem: true, Name: xml.Name{Local: "readonly"}})
	}
	return serializeXMLNode(cdNode), serializeXMLNode(root), nil
}

// AttachDiskToDomainXML appends a new virtual disk (<disk type='file' device='disk'>) to <devices> in rawXML.
func AttachDiskToDomainXML(rawXML string, disk DomainDisk) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(disk.SourceFile) == "" {
		return "", errors.New("disk source file path is required")
	}
	devs := root.ensureChild("devices")
	bus := strings.TrimSpace(disk.Bus)
	if bus == "" {
		bus = "virtio"
	}
	drvType := strings.TrimSpace(disk.DriverType)
	if drvType == "" {
		if strings.HasSuffix(strings.ToLower(disk.SourceFile), ".raw") || strings.HasSuffix(strings.ToLower(disk.SourceFile), ".img") {
			drvType = "raw"
		} else {
			drvType = "qcow2"
		}
	}
	used := make(map[string]bool)
	for _, existing := range devs.childrenNamed("disk") {
		if t := existing.firstChild("target"); t != nil {
			used[t.attr("dev")] = true
		}
	}
	targetDev := strings.TrimSpace(disk.TargetDev)
	if targetDev == "" {
		prefix := "vd"
		if bus == "sata" || bus == "scsi" {
			prefix = "sd"
		}
		for ch := byte('a'); ch <= byte('z'); ch++ {
			cand := prefix + string(ch)
			if !used[cand] {
				targetDev = cand
				break
			}
		}
	}
	dNode := &xmlTreeNode{
		IsElem: true,
		Name:   xml.Name{Local: "disk"},
		Attrs: []xml.Attr{
			{Name: xml.Name{Local: "type"}, Value: "file"},
			{Name: xml.Name{Local: "device"}, Value: "disk"},
		},
		Children: []*xmlTreeNode{
			{
				IsElem: true,
				Name:   xml.Name{Local: "driver"},
				Attrs: []xml.Attr{
					{Name: xml.Name{Local: "name"}, Value: "qemu"},
					{Name: xml.Name{Local: "type"}, Value: drvType},
				},
			},
			{
				IsElem: true,
				Name:   xml.Name{Local: "source"},
				Attrs:  []xml.Attr{{Name: xml.Name{Local: "file"}, Value: strings.TrimSpace(disk.SourceFile)}},
			},
			{
				IsElem: true,
				Name:   xml.Name{Local: "target"},
				Attrs: []xml.Attr{
					{Name: xml.Name{Local: "dev"}, Value: targetDev},
					{Name: xml.Name{Local: "bus"}, Value: bus},
				},
			},
		},
	}
	devs.Children = append(devs.Children, dNode)
	return serializeXMLNode(root), nil
}

// DetachDiskFromDomainXML removes the <disk> with matching targetDev (e.g. "vdb") from rawXML.
func DetachDiskFromDomainXML(rawXML, targetDev string) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return rawXML, nil
	}
	out := make([]*xmlTreeNode, 0, len(devs.Children))
	for _, ch := range devs.Children {
		if ch.IsElem && ch.Name.Local == "disk" {
			if tgt := ch.firstChild("target"); tgt != nil && tgt.attr("dev") == targetDev {
				continue
			}
		}
		out = append(out, ch)
	}
	devs.Children = out
	return serializeXMLNode(root), nil
}

// GenerateRandomKVMGuestMAC produces a locally administered QEMU/KVM 52:54:00:xx:xx:xx MAC address.
func GenerateRandomKVMGuestMAC() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", b[0], b[1], b[2])
}

// AttachNICToDomainXML appends a new <interface> element to <devices> in rawXML.
func AttachNICToDomainXML(rawXML string, nic DomainNIC) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.ensureChild("devices")
	nicType := strings.TrimSpace(nic.Type)
	if nicType == "" {
		nicType = "network"
	}
	model := strings.TrimSpace(nic.Model)
	if model == "" {
		model = "virtio"
	}
	mac := strings.TrimSpace(nic.MAC)
	if mac == "" {
		mac = GenerateRandomKVMGuestMAC()
	}
	src := strings.TrimSpace(nic.Source)
	if src == "" && nicType == "network" {
		src = "default"
	}

	var srcAttrs []xml.Attr
	switch nicType {
	case "bridge":
		srcAttrs = []xml.Attr{{Name: xml.Name{Local: "bridge"}, Value: src}}
	case "direct":
		mode := nic.Mode
		if mode == "" {
			mode = "bridge"
		}
		srcAttrs = []xml.Attr{
			{Name: xml.Name{Local: "dev"}, Value: src},
			{Name: xml.Name{Local: "mode"}, Value: mode},
		}
	case "network":
		srcAttrs = []xml.Attr{{Name: xml.Name{Local: "network"}, Value: src}}
	}

	iNode := &xmlTreeNode{
		IsElem: true,
		Name:   xml.Name{Local: "interface"},
		Attrs:  []xml.Attr{{Name: xml.Name{Local: "type"}, Value: nicType}},
		Children: []*xmlTreeNode{
			{
				IsElem: true,
				Name:   xml.Name{Local: "mac"},
				Attrs:  []xml.Attr{{Name: xml.Name{Local: "address"}, Value: mac}},
			},
			{
				IsElem: true,
				Name:   xml.Name{Local: "model"},
				Attrs:  []xml.Attr{{Name: xml.Name{Local: "type"}, Value: model}},
			},
		},
	}
	if len(srcAttrs) > 0 {
		iNode.Children = append([]*xmlTreeNode{{
			IsElem: true,
			Name:   xml.Name{Local: "source"},
			Attrs:  srcAttrs,
		}}, iNode.Children...)
	}
	if nic.LinkState == "down" || nic.LinkState == "up" {
		iNode.Children = append(iNode.Children, &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "link"},
			Attrs:  []xml.Attr{{Name: xml.Name{Local: "state"}, Value: nic.LinkState}},
		})
	}
	devs.Children = append(devs.Children, iNode)
	return serializeXMLNode(root), nil
}

// DetachNICFromDomainXML removes the <interface> matching macAddr from rawXML.
func DetachNICFromDomainXML(rawXML, macAddr string) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return rawXML, nil
	}
	out := make([]*xmlTreeNode, 0, len(devs.Children))
	for _, ch := range devs.Children {
		if ch.IsElem && ch.Name.Local == "interface" {
			if m := ch.firstChild("mac"); m != nil && strings.EqualFold(m.attr("address"), macAddr) {
				continue
			}
		}
		out = append(out, ch)
	}
	devs.Children = out
	return serializeXMLNode(root), nil
}

// SetNICLinkStateXML updates <link state='up|down'/> on the NIC matching macAddr, returning BOTH
// the standalone <interface> XML (for live virDomainUpdateDeviceFlags) and the updated Domain XML.
func SetNICLinkStateXML(rawXML, macAddr string, up bool) (ifaceXML string, updatedDomainXML string, err error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return "", "", errors.New("domain has no <devices> section")
	}
	stateVal := "down"
	if up {
		stateVal = "up"
	}
	for _, nic := range devs.childrenNamed("interface") {
		if m := nic.firstChild("mac"); m != nil && strings.EqualFold(m.attr("address"), macAddr) {
			nic.ensureChild("link").setAttr("state", stateVal)
			return serializeXMLNode(nic), serializeXMLNode(root), nil
		}
	}
	return "", "", fmt.Errorf("interface with MAC %s not found", macAddr)
}

// EnsureEmbeddedVNCInDomainXML adds or updates <graphics type='vnc' port='-1' autoport='yes' listen='127.0.0.1'/>
// in rawXML so SPICE-only or headless VMs can be opened directly inside myterm's GPU VNC canvas.
// When keepSPICE is true, existing <graphics type='spice'> devices remain intact alongside VNC.
func EnsureEmbeddedVNCInDomainXML(rawXML string, password string, keepSPICE bool) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.ensureChild("devices")
	if !keepSPICE {
		out := make([]*xmlTreeNode, 0, len(devs.Children))
		for _, ch := range devs.Children {
			if ch.IsElem && ch.Name.Local == "graphics" && strings.EqualFold(ch.attr("type"), "spice") {
				continue
			}
			out = append(out, ch)
		}
		devs.Children = out
	}

	var vncNode *xmlTreeNode
	for _, g := range devs.childrenNamed("graphics") {
		if strings.EqualFold(g.attr("type"), "vnc") {
			vncNode = g
			break
		}
	}
	if vncNode == nil {
		vncNode = &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "graphics"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "type"}, Value: "vnc"},
				{Name: xml.Name{Local: "port"}, Value: "-1"},
				{Name: xml.Name{Local: "autoport"}, Value: "yes"},
				{Name: xml.Name{Local: "listen"}, Value: "127.0.0.1"},
			},
			Children: []*xmlTreeNode{
				{
					IsElem: true,
					Name:   xml.Name{Local: "listen"},
					Attrs: []xml.Attr{
						{Name: xml.Name{Local: "type"}, Value: "address"},
						{Name: xml.Name{Local: "address"}, Value: "127.0.0.1"},
					},
				},
			},
		}
		devs.Children = append(devs.Children, vncNode)
	}
	if password != "" {
		vncNode.setAttr("passwd", password)
	}
	// Ensure USB tablet exists so VNC pointer is absolute with zero cursor drift.
	hasTablet := false
	for _, inp := range devs.childrenNamed("input") {
		if inp.attr("type") == "tablet" {
			hasTablet = true
			break
		}
	}
	if !hasTablet {
		devs.Children = append(devs.Children, &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "input"},
			Attrs: []xml.Attr{
				{Name: xml.Name{Local: "type"}, Value: "tablet"},
				{Name: xml.Name{Local: "bus"}, Value: "usb"},
			},
		})
	}
	return serializeXMLNode(root), nil
}

func generateRandomUUIDv4() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return FormatUUID(u)
}

func xmlEscAttr(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return strings.ReplaceAll(buf.String(), `"`, "&quot;")
}

// BuildQuickCreateDomainXML generates a complete, virt-manager-compatible KVM/QEMU Domain XML
// with VirtIO storage/network/balloon/rng, USB tablet pointer, VNC graphics, PTY serial console, and QEMU Guest Agent channel.
func BuildQuickCreateDomainXML(spec QuickCreateVMSpec) (string, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return "", errors.New("virtual machine name is required")
	}
	hv := strings.TrimSpace(spec.Hypervisor)
	if hv == "" {
		hv = "kvm"
	}
	arch := strings.TrimSpace(spec.Arch)
	if arch == "" {
		arch = "x86_64"
	}
	machine := strings.TrimSpace(spec.Machine)
	if machine == "" {
		if arch == "aarch64" {
			machine = "virt"
		} else {
			machine = "q35"
		}
	}
	firmware := strings.ToLower(strings.TrimSpace(spec.Firmware))
	if arch == "aarch64" && firmware == "" {
		firmware = "efi"
	}
	uuidStr := strings.TrimSpace(spec.UUID)
	if uuidStr == "" {
		uuidStr = generateRandomUUIDv4()
	}
	vcpus := spec.VCPUs
	if vcpus <= 0 {
		vcpus = 2
	}
	memMiB := spec.MemoryMiB
	if memMiB < 128 {
		memMiB = 2048
	}
	memKiB := memMiB * 1024
	cpuMode := strings.TrimSpace(spec.CPUMode)
	if cpuMode == "" {
		cpuMode = "host-passthrough"
	}

	osAttr := ""
	if firmware == "efi" {
		osAttr = ` firmware="efi"`
	}

	isoClean := strings.TrimSpace(spec.ISOPath)
	diskClean := strings.TrimSpace(spec.DiskPath)
	if diskClean == "" && isoClean == "" {
		return "", errors.New("at least a primary disk path or installer ISO path is required")
	}

	var bootLines strings.Builder
	if isoClean != "" {
		bootLines.WriteString("    <boot dev=\"cdrom\"/>\n")
	}
	bootLines.WriteString("    <boot dev=\"hd\"/>\n")
	bootLines.WriteString("    <bootmenu enable=\"yes\"/>")

	var diskBlocks strings.Builder
	if diskClean != "" {
		fmtType := strings.TrimSpace(spec.DiskFormat)
		if fmtType == "" {
			ext := strings.ToLower(filepath.Ext(diskClean))
			if ext == ".raw" || ext == ".img" {
				fmtType = "raw"
			} else {
				fmtType = "qcow2"
			}
		}
		bus := strings.TrimSpace(spec.DiskBus)
		if bus == "" {
			bus = "virtio"
		}
		tgtDev := "vda"
		if bus == "sata" || bus == "scsi" {
			tgtDev = "sda"
		}
		fmt.Fprintf(&diskBlocks, `    <disk type="file" device="disk">
      <driver name="qemu" type="%s"/>
      <source file="%s"/>
      <target dev="%s" bus="%s"/>
    </disk>
`, xmlEscAttr(fmtType), xmlEscAttr(diskClean), tgtDev, xmlEscAttr(bus))
	}
	if isoClean != "" {
		cdBus := "sata"
		cdDev := "sda"
		if strings.Contains(diskBlocks.String(), `dev="sda"`) {
			cdDev = "sdb"
		}
		if arch == "aarch64" {
			cdBus = "scsi"
		}
		fmt.Fprintf(&diskBlocks, `    <disk type="file" device="cdrom">
      <driver name="qemu" type="raw"/>
      <source file="%s"/>
      <target dev="%s" bus="%s"/>
      <readonly/>
    </disk>
`, xmlEscAttr(isoClean), cdDev, cdBus)
	}

	netType := strings.TrimSpace(spec.NetworkType)
	if netType == "" {
		netType = "network"
	}
	netSrc := strings.TrimSpace(spec.NetworkSrc)
	if netSrc == "" {
		netSrc = "default"
	}
	nicModel := strings.TrimSpace(spec.NICModel)
	if nicModel == "" {
		nicModel = "virtio"
	}
	mac := strings.TrimSpace(spec.MACAddress)
	if mac == "" {
		mac = GenerateRandomKVMGuestMAC()
	}

	var netSourceLine string
	switch netType {
	case "bridge":
		netSourceLine = fmt.Sprintf(`      <source bridge="%s"/>`+"\n", xmlEscAttr(netSrc))
	case "direct":
		netSourceLine = fmt.Sprintf(`      <source dev="%s" mode="bridge"/>`+"\n", xmlEscAttr(netSrc))
	case "user":
		netSourceLine = ""
	default:
		netType = "network"
		netSourceLine = fmt.Sprintf(`      <source network="%s"/>`+"\n", xmlEscAttr(netSrc))
	}

	vncPassAttr := ""
	if spec.VNCPassword != "" {
		vncPassAttr = fmt.Sprintf(` passwd="%s"`, xmlEscAttr(spec.VNCPassword))
	}

	out := fmt.Sprintf(`<domain type="%s">
  <name>%s</name>
  <uuid>%s</uuid>
  <memory unit="KiB">%d</memory>
  <currentMemory unit="KiB">%d</currentMemory>
  <vcpu placement="static">%d</vcpu>
  <os%s>
    <type arch="%s" machine="%s">hvm</type>
%s
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode="%s"/>
  <clock offset="utc"/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
%s    <interface type="%s">
%s      <mac address="%s"/>
      <model type="%s"/>
    </interface>
    <serial type="pty">
      <target port="0"/>
    </serial>
    <console type="pty">
      <target type="serial" port="0"/>
    </console>
    <channel type="unix">
      <target type="virtio" name="org.qemu.guest_agent.0"/>
    </channel>
    <input type="tablet" bus="usb"/>
    <input type="keyboard" bus="usb"/>
    <graphics type="vnc" port="-1" autoport="yes" listen="127.0.0.1"%s>
      <listen type="address" address="127.0.0.1"/>
    </graphics>
    <video>
      <model type="virtio" heads="1"/>
    </video>
    <memballoon model="virtio"/>
    <rng model="virtio">
      <backend model="random">/dev/urandom</backend>
    </rng>
  </devices>
</domain>
`,
		xmlEscAttr(hv),
		xmlEscAttr(name),
		xmlEscAttr(uuidStr),
		memKiB,
		memKiB,
		vcpus,
		osAttr,
		xmlEscAttr(arch),
		xmlEscAttr(machine),
		bootLines.String(),
		xmlEscAttr(cpuMode),
		diskBlocks.String(),
		xmlEscAttr(netType),
		netSourceLine,
		xmlEscAttr(mac),
		xmlEscAttr(nicModel),
		vncPassAttr,
	)
	return out, nil
}

// BuildSnapshotCreateXML builds a <domainsnapshot> creation XML descriptor.
func BuildSnapshotCreateXML(name, description string) string {
	var sb strings.Builder
	sb.WriteString("<domainsnapshot>\n")
	if strings.TrimSpace(name) != "" {
		fmt.Fprintf(&sb, "  <name>%s</name>\n", xmlEscAttr(strings.TrimSpace(name)))
	}
	if strings.TrimSpace(description) != "" {
		fmt.Fprintf(&sb, "  <description>%s</description>\n", xmlEscAttr(strings.TrimSpace(description)))
	}
	sb.WriteString("</domainsnapshot>\n")
	return sb.String()
}

// ParseSnapshotXML extracts name, description, state, creationTime, and parent from <domainsnapshot> XML.
func ParseSnapshotXML(rawXML string) SnapshotInfo {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return SnapshotInfo{}
	}
	var info SnapshotInfo
	if n := root.firstChild("name"); n != nil {
		info.Name = n.textContent()
	}
	if n := root.firstChild("description"); n != nil {
		info.Description = n.textContent()
	}
	if n := root.firstChild("state"); n != nil {
		info.State = n.textContent()
	}
	if n := root.firstChild("creationTime"); n != nil {
		info.CreationTime, _ = strconv.ParseInt(n.textContent(), 10, 64)
	}
	if n := root.firstChild("parent"); n != nil {
		if pn := n.firstChild("name"); pn != nil {
			info.Parent = pn.textContent()
		}
	}
	if n := root.firstChild("active"); n != nil && n.textContent() == "1" {
		info.IsCurrent = true
	}
	return info
}

// ParseStoragePoolTargetPath extracts <target><path>...</path></target> from a storage pool XML.
func ParseStoragePoolTargetPath(rawXML string) string {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return ""
	}
	if tgt := root.firstChild("target"); tgt != nil {
		if p := tgt.firstChild("path"); p != nil {
			return p.textContent()
		}
	}
	return ""
}

// ParseStorageVolTargetPath extracts <target><path>...</path></target> and <format type=.../> from a storage volume XML.
func ParseStorageVolTargetPath(rawXML string) (path string, format string) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", ""
	}
	if tgt := root.firstChild("target"); tgt != nil {
		if p := tgt.firstChild("path"); p != nil {
			path = p.textContent()
		}
		if f := tgt.firstChild("format"); f != nil {
			format = f.attr("type")
		}
	}
	return path, format
}

// BuildStorageVolCreateXML constructs a <volume type='file'> XML payload for storage pool volume allocation.
func BuildStorageVolCreateXML(volName string, capacityGB uint64, format string) string {
	if capacityGB == 0 {
		capacityGB = 20
	}
	if format == "" {
		format = "qcow2"
	}
	return fmt.Sprintf(`<volume type="file">
  <name>%s</name>
  <capacity unit="G">%d</capacity>
  <target>
    <format type="%s"/>
  </target>
</volume>
`, xmlEscAttr(strings.TrimSpace(volName)), capacityGB, xmlEscAttr(format))
}
