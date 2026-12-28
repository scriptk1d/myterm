// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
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
	"net"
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
	Type            string // "network", "bridge", "direct", "user"
	Source          string // network name, bridge name, or host dev
	Mode            string // "bridge", "vepa", "private", "passthrough" for direct/macvtap
	PortGroup       string // optional <source portgroup="..."/> for trunked/OVS libvirt networks
	VirtualPortType string // optional <virtualport type="openvswitch"/>
	Model           string // "virtio", "e1000e", "e1000", "igb", "rtl8139", "vmxnet3"
	MAC             string // "52:54:00:xx:xx:xx"
	TargetDev       string // live tap interface e.g. "vnet0"
	LinkState       string // "up" or "down" (empty means up)
	DriverQueues    int    // optional <driver name="vhost" queues="N"/>
	MTU             int    // optional <mtu size="9000"/>
	BootOrder       int    // optional <boot order="N"/>
	Alias           string // optional <alias name="net0"/>
}

// DomainConsoleDevice describes a parsed <serial> or <console> character device in a KVM domain XML.
type DomainConsoleDevice struct {
	DevName    string // libvirt virDomainOpenConsole dev_name alias (e.g. "serial0", "serial1", "console0")
	Kind       string // "serial" or "console"
	SourceType string // "pty", "unix", "tcp", "file", "null"
	TTYPath    string // live host PTY path (e.g. "/dev/pts/3")
	TargetType string // "isa-serial", "pci-serial", "system-serial", "virtio", "serial"
	Port       int    // 0-based port number
}

// GuestDeviceHint returns the conventional guest tty device node (e.g. "ttyS0", "ttyS1", "hvc0").
func (c DomainConsoleDevice) GuestDeviceHint() string {
	if strings.EqualFold(c.TargetType, "virtio") {
		return fmt.Sprintf("hvc%d", max(0, c.Port))
	}
	if strings.EqualFold(c.TargetType, "system-serial") {
		return fmt.Sprintf("ttyAMA%d", max(0, c.Port))
	}
	return fmt.Sprintf("ttyS%d", max(0, c.Port))
}

// DisplayLabel formats a compact human-readable console label such as "serial0 · ttyS0" or "console0 · hvc0 (virtio)".
func (c DomainConsoleDevice) DisplayLabel() string {
	dev := c.DevName
	if dev == "" {
		dev = fmt.Sprintf("%s%d", c.Kind, max(0, c.Port))
	}
	hint := c.GuestDeviceHint()
	if strings.EqualFold(c.TargetType, "virtio") {
		return fmt.Sprintf("%s · %s (virtio)", dev, hint)
	}
	if c.TTYPath != "" {
		return fmt.Sprintf("%s · %s (%s)", dev, hint, c.TTYPath)
	}
	return fmt.Sprintf("%s · %s", dev, hint)
}

// NetworkSummary describes a parsed libvirt virtual <network> definition.
type NetworkSummary struct {
	Ref         NetworkRef
	Active      bool
	Bridge      string // e.g. "virbr0"
	ForwardMode string // "nat", "route", "bridge", "open", "hostdev", or "isolated"
	ForwardDev  string // optional physical forward interface
	IPv4Address string // e.g. "192.168.122.1"
	IPv4Prefix  int    // e.g. 24
}

// DomainGraphics describes a parsed <graphics> element (VNC or SPICE) inside a KVM domain XML.
type DomainGraphics struct {
	Type     string // "vnc", "spice"
	Port     int    // -1 or live TCP port (e.g. 5900, 5901)
	AutoPort bool
	Listen   string // e.g. "127.0.0.1" or "0.0.0.0"
	Socket   string // optional Unix domain socket path
	Passwd   string
	Keymap   string // optional QEMU VNC keymap (e.g. "en-us", "ja", "de"; empty = auto/raw scancodes)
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
	Consoles          []DomainConsoleDevice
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
	NetworkMode string // "bridge", "vepa", "private", "passthrough" (for direct/macvtap)
	NICModel    string // "virtio", "e1000e", "e1000", "igb", "rtl8139", "vmxnet3"
	MACAddress  string // Auto-generated 52:54:00:xx:xx:xx if empty
	VNCPassword string // Optional VNC password
	VNCKeymap   string // Optional VNC keymap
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
				in.PortGroup = src.attr("portgroup")
				switch in.Type {
				case "bridge":
					in.Source = src.attr("bridge")
				case "direct":
					in.Source = src.attr("dev")
					in.Mode = src.attr("mode")
				case "user":
					in.Source = ""
				default:
					if nw := src.attr("network"); nw != "" {
						in.Source = nw
					} else if br := src.attr("bridge"); br != "" {
						in.Source = br
					} else if dv := src.attr("dev"); dv != "" {
						in.Source = dv
					}
				}
			}
			if vp := nic.firstChild("virtualport"); vp != nil {
				in.VirtualPortType = vp.attr("type")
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
			if drv := nic.firstChild("driver"); drv != nil {
				if q, qErr := strconv.Atoi(drv.attr("queues")); qErr == nil && q > 0 {
					in.DriverQueues = q
				}
			}
			if mtu := nic.firstChild("mtu"); mtu != nil {
				if mVal, mErr := strconv.Atoi(mtu.attr("size")); mErr == nil && mVal > 0 {
					in.MTU = mVal
				}
			}
			if bt := nic.firstChild("boot"); bt != nil {
				if bOrd, bErr := strconv.Atoi(bt.attr("order")); bErr == nil && bOrd > 0 {
					in.BootOrder = bOrd
				}
			}
			if al := nic.firstChild("alias"); al != nil {
				in.Alias = al.attr("name")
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
				Keymap:   g.attr("keymap"),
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

		serialNodes := devs.childrenNamed("serial")
		consoleNodes := devs.childrenNamed("console")
		if len(consoleNodes) > 0 || len(serialNodes) > 0 {
			cfg.HasSerialConsole = true
		}
		hasSerialPortZero := false
		for idx, sn := range serialNodes {
			port := idx
			tType := ""
			if tgt := sn.firstChild("target"); tgt != nil {
				tType = tgt.attr("type")
				if pStr := tgt.attr("port"); pStr != "" {
					if pVal, pErr := strconv.Atoi(pStr); pErr == nil && pVal >= 0 {
						port = pVal
					}
				}
			}
			devName := fmt.Sprintf("serial%d", port)
			if al := sn.firstChild("alias"); al != nil && al.attr("name") != "" {
				devName = al.attr("name")
			}
			ttyPath := ""
			if src := sn.firstChild("source"); src != nil {
				ttyPath = src.attr("path")
			}
			srcType := sn.attr("type")
			if srcType == "" {
				srcType = "pty"
			}
			if port == 0 {
				hasSerialPortZero = true
			}
			cfg.Consoles = append(cfg.Consoles, DomainConsoleDevice{
				DevName:    devName,
				Kind:       "serial",
				SourceType: srcType,
				TTYPath:    ttyPath,
				TargetType: tType,
				Port:       port,
			})
		}
		for idx, cn := range consoleNodes {
			port := idx
			tType := ""
			if tgt := cn.firstChild("target"); tgt != nil {
				tType = tgt.attr("type")
				if pStr := tgt.attr("port"); pStr != "" {
					if pVal, pErr := strconv.Atoi(pStr); pErr == nil && pVal >= 0 {
						port = pVal
					}
				}
			}
			ttyPath := ""
			if src := cn.firstChild("source"); src != nil {
				ttyPath = src.attr("path")
			}
			// In QEMU/libvirt, <console><target type='serial' port='0'/> mirrors serial0 rather than creating a distinct port.
			if hasSerialPortZero && port == 0 && (tType == "" || strings.EqualFold(tType, "serial")) {
				if ttyPath != "" && len(cfg.Consoles) > 0 && cfg.Consoles[0].TTYPath == "" {
					cfg.Consoles[0].TTYPath = ttyPath
				}
				continue
			}
			devName := fmt.Sprintf("console%d", port)
			if al := cn.firstChild("alias"); al != nil && al.attr("name") != "" {
				devName = al.attr("name")
			}
			srcType := cn.attr("type")
			if srcType == "" {
				srcType = "pty"
			}
			cfg.Consoles = append(cfg.Consoles, DomainConsoleDevice{
				DevName:    devName,
				Kind:       "console",
				SourceType: srcType,
				TTYPath:    ttyPath,
				TargetType: tType,
				Port:       port,
			})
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

func normalizeAndValidateNIC(nic DomainNIC) (DomainNIC, error) {
	nic.Type = strings.ToLower(strings.TrimSpace(nic.Type))
	if nic.Type == "" {
		nic.Type = "network"
	}
	nic.Model = strings.TrimSpace(nic.Model)
	if nic.Model == "" {
		nic.Model = "virtio"
	}
	nic.MAC = strings.ToLower(strings.TrimSpace(nic.MAC))
	if nic.MAC == "" {
		nic.MAC = GenerateRandomKVMGuestMAC()
	} else {
		hw, err := net.ParseMAC(nic.MAC)
		if err != nil || len(hw) != 6 {
			return nic, fmt.Errorf("invalid MAC address %q (expected xx:xx:xx:xx:xx:xx)", nic.MAC)
		}
		nic.MAC = hw.String()
	}
	nic.Source = strings.TrimSpace(nic.Source)
	nic.PortGroup = strings.TrimSpace(nic.PortGroup)
	nic.VirtualPortType = strings.TrimSpace(nic.VirtualPortType)
	nic.Mode = strings.ToLower(strings.TrimSpace(nic.Mode))
	switch nic.Type {
	case "network":
		if nic.Source == "" {
			nic.Source = "default"
		}
	case "bridge":
		if nic.Source == "" {
			return nic, errors.New("bridge device name is required for bridge mode (e.g. br0)")
		}
	case "direct":
		if nic.Source == "" {
			return nic, errors.New("host physical interface is required for Macvtap direct mode (e.g. eth0)")
		}
		switch nic.Mode {
		case "bridge", "vepa", "private", "passthrough":
		default:
			nic.Mode = "bridge"
		}
	case "user":
		nic.Source = ""
		nic.PortGroup = ""
		nic.Mode = ""
	}
	nic.LinkState = strings.ToLower(strings.TrimSpace(nic.LinkState))
	if nic.LinkState != "" && nic.LinkState != "up" && nic.LinkState != "down" {
		nic.LinkState = "up"
	}
	return nic, nil
}

func applyNICFieldsOntoXMLNode(iNode *xmlTreeNode, nic DomainNIC) {
	iNode.setAttr("type", nic.Type)
	iNode.ensureChild("mac").setAttr("address", nic.MAC)
	iNode.ensureChild("model").setAttr("type", nic.Model)

	removeChild := func(tag string) {
		filtered := iNode.Children[:0]
		for _, ch := range iNode.Children {
			if ch.IsElem && ch.Name.Local == tag {
				continue
			}
			filtered = append(filtered, ch)
		}
		iNode.Children = filtered
	}

	switch nic.Type {
	case "user":
		removeChild("source")
	case "bridge":
		src := iNode.ensureChild("source")
		src.Attrs = []xml.Attr{{Name: xml.Name{Local: "bridge"}, Value: nic.Source}}
	case "direct":
		src := iNode.ensureChild("source")
		src.Attrs = []xml.Attr{
			{Name: xml.Name{Local: "dev"}, Value: nic.Source},
			{Name: xml.Name{Local: "mode"}, Value: nic.Mode},
		}
	default: // "network"
		src := iNode.ensureChild("source")
		attrs := []xml.Attr{{Name: xml.Name{Local: "network"}, Value: nic.Source}}
		if nic.PortGroup != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "portgroup"}, Value: nic.PortGroup})
		}
		src.Attrs = attrs
	}

	if nic.VirtualPortType != "" {
		iNode.ensureChild("virtualport").setAttr("type", nic.VirtualPortType)
	} else {
		removeChild("virtualport")
	}

	if nic.DriverQueues > 1 && strings.EqualFold(nic.Model, "virtio") {
		drv := iNode.ensureChild("driver")
		if drv.attr("name") == "" {
			drv.setAttr("name", "vhost")
		}
		drv.setAttr("queues", strconv.Itoa(nic.DriverQueues))
	} else if nic.DriverQueues <= 1 {
		if drv := iNode.firstChild("driver"); drv != nil {
			drv.removeAttr("queues")
			if len(drv.Attrs) == 0 || (len(drv.Attrs) == 1 && drv.attr("name") == "vhost") {
				removeChild("driver")
			}
		}
	}

	if nic.MTU > 0 {
		iNode.ensureChild("mtu").setAttr("size", strconv.Itoa(nic.MTU))
	} else {
		removeChild("mtu")
	}

	if nic.LinkState == "down" || nic.LinkState == "up" {
		iNode.ensureChild("link").setAttr("state", nic.LinkState)
	}
}

// BuildNICDeviceXML generates a standalone <interface> XML payload suitable for live virDomainAttachDeviceFlags.
func BuildNICDeviceXML(nic DomainNIC) (string, DomainNIC, error) {
	norm, err := normalizeAndValidateNIC(nic)
	if err != nil {
		return "", norm, err
	}
	iNode := &xmlTreeNode{
		IsElem: true,
		Name:   xml.Name{Local: "interface"},
	}
	applyNICFieldsOntoXMLNode(iNode, norm)
	return serializeXMLNode(iNode), norm, nil
}

// FindNICDeviceXML locates the existing <interface> XML fragment by MAC address (or 0-based index fallback) for hot-unplug.
func FindNICDeviceXML(rawXML, macAddr string, fallbackIndex int) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return "", errors.New("domain has no <devices> section")
	}
	nics := devs.childrenNamed("interface")
	for _, ch := range nics {
		if m := ch.firstChild("mac"); m != nil && macAddr != "" && strings.EqualFold(m.attr("address"), macAddr) {
			return serializeXMLNode(ch), nil
		}
	}
	if fallbackIndex >= 0 && fallbackIndex < len(nics) {
		return serializeXMLNode(nics[fallbackIndex]), nil
	}
	return "", fmt.Errorf("interface %q not found", macAddr)
}

// UpdateNICInDomainXML modifies an existing <interface> in-place while preserving PCI <address>, <alias>, and <target>,
// returning both the standalone <interface> XML (for live virDomainUpdateDeviceFlags) and the updated Domain XML.
func UpdateNICInDomainXML(rawXML, origMAC string, fallbackIndex int, updated DomainNIC) (ifaceXML string, updatedDomainXML string, err error) {
	norm, err := normalizeAndValidateNIC(updated)
	if err != nil {
		return "", "", err
	}
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return "", "", errors.New("domain has no <devices> section")
	}
	nics := devs.childrenNamed("interface")
	var target *xmlTreeNode
	for _, ch := range nics {
		if m := ch.firstChild("mac"); m != nil && origMAC != "" && strings.EqualFold(m.attr("address"), origMAC) {
			target = ch
			break
		}
	}
	if target == nil && fallbackIndex >= 0 && fallbackIndex < len(nics) {
		target = nics[fallbackIndex]
	}
	if target == nil {
		return "", "", fmt.Errorf("interface %q not found", origMAC)
	}
	applyNICFieldsOntoXMLNode(target, norm)
	return serializeXMLNode(target), serializeXMLNode(root), nil
}

// AttachNICToDomainXML appends a new <interface> element to <devices> in rawXML.
func AttachNICToDomainXML(rawXML string, nic DomainNIC) (string, error) {
	norm, err := normalizeAndValidateNIC(nic)
	if err != nil {
		return "", err
	}
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.ensureChild("devices")
	iNode := &xmlTreeNode{
		IsElem: true,
		Name:   xml.Name{Local: "interface"},
	}
	applyNICFieldsOntoXMLNode(iNode, norm)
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

// ConfigureVNCGraphicsInDomainXML updates VNC graphics password and optional QEMU keymap (clearing attributes when empty).
func ConfigureVNCGraphicsInDomainXML(rawXML, password, keymap string, keepSPICE bool) (string, error) {
	updated, err := EnsureEmbeddedVNCInDomainXML(rawXML, password, keepSPICE)
	if err != nil {
		return "", err
	}
	root, err := parseXMLTree(updated)
	if err != nil {
		return "", err
	}
	devs := root.ensureChild("devices")
	for _, g := range devs.childrenNamed("graphics") {
		if strings.EqualFold(g.attr("type"), "vnc") {
			if password == "" {
				g.removeAttr("passwd")
			} else {
				g.setAttr("passwd", password)
			}
			km := strings.TrimSpace(keymap)
			if km == "" || km == "auto" {
				g.removeAttr("keymap")
			} else {
				g.setAttr("keymap", km)
			}
		}
	}
	return serializeXMLNode(root), nil
}

// AttachSerialConsoleToDomainXML adds a new PTY <serial> or VirtIO <console> device to rawXML,
// returning the standalone device XML, the updated Domain XML, and the assigned devName (e.g. "serial1" or "console1").
func AttachSerialConsoleToDomainXML(rawXML string, consoleKind string) (devXML string, updatedDomainXML string, devName string, err error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", "", "", err
	}
	devs := root.ensureChild("devices")
	kind := strings.ToLower(strings.TrimSpace(consoleKind))
	if kind == "virtio" {
		maxPort := -1
		for idx, cn := range devs.childrenNamed("console") {
			p := idx
			if tgt := cn.firstChild("target"); tgt != nil {
				if pVal, pErr := strconv.Atoi(tgt.attr("port")); pErr == nil && pVal >= 0 {
					p = pVal
				}
			}
			if p > maxPort {
				maxPort = p
			}
		}
		nextPort := maxPort + 1
		devName = fmt.Sprintf("console%d", nextPort)
		cNode := &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "console"},
			Attrs:  []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "pty"}},
			Children: []*xmlTreeNode{
				{
					IsElem: true,
					Name:   xml.Name{Local: "target"},
					Attrs: []xml.Attr{
						{Name: xml.Name{Local: "type"}, Value: "virtio"},
						{Name: xml.Name{Local: "port"}, Value: strconv.Itoa(nextPort)},
					},
				},
				{
					IsElem: true,
					Name:   xml.Name{Local: "alias"},
					Attrs:  []xml.Attr{{Name: xml.Name{Local: "name"}, Value: devName}},
				},
			},
		}
		devs.Children = append(devs.Children, cNode)
		return serializeXMLNode(cNode), serializeXMLNode(root), devName, nil
	}

	maxPort := -1
	serials := devs.childrenNamed("serial")
	for idx, sn := range serials {
		p := idx
		if tgt := sn.firstChild("target"); tgt != nil {
			if pVal, pErr := strconv.Atoi(tgt.attr("port")); pErr == nil && pVal >= 0 {
				p = pVal
			}
		}
		if p > maxPort {
			maxPort = p
		}
	}
	nextPort := maxPort + 1
	devName = fmt.Sprintf("serial%d", nextPort)
	tgtAttrs := []xml.Attr{{Name: xml.Name{Local: "port"}, Value: strconv.Itoa(nextPort)}}
	if kind == "isa-serial" || kind == "pci-serial" || kind == "system-serial" {
		tgtAttrs = append([]xml.Attr{{Name: xml.Name{Local: "type"}, Value: kind}}, tgtAttrs...)
	}
	sNode := &xmlTreeNode{
		IsElem: true,
		Name:   xml.Name{Local: "serial"},
		Attrs:  []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "pty"}},
		Children: []*xmlTreeNode{
			{
				IsElem: true,
				Name:   xml.Name{Local: "target"},
				Attrs:  tgtAttrs,
			},
			{
				IsElem: true,
				Name:   xml.Name{Local: "alias"},
				Attrs:  []xml.Attr{{Name: xml.Name{Local: "name"}, Value: devName}},
			},
		},
	}
	devs.Children = append(devs.Children, sNode)
	if nextPort == 0 && len(devs.childrenNamed("console")) == 0 {
		devs.Children = append(devs.Children, &xmlTreeNode{
			IsElem: true,
			Name:   xml.Name{Local: "console"},
			Attrs:  []xml.Attr{{Name: xml.Name{Local: "type"}, Value: "pty"}},
			Children: []*xmlTreeNode{{
				IsElem: true,
				Name:   xml.Name{Local: "target"},
				Attrs: []xml.Attr{
					{Name: xml.Name{Local: "type"}, Value: "serial"},
					{Name: xml.Name{Local: "port"}, Value: "0"},
				},
			}},
		})
	}
	return serializeXMLNode(sNode), serializeXMLNode(root), devName, nil
}

// DetachSerialConsoleFromDomainXML removes the <serial> or <console> matching devName (e.g. "serial1" or "console1").
func DetachSerialConsoleFromDomainXML(rawXML string, devName string) (string, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return "", err
	}
	devs := root.firstChild("devices")
	if devs == nil {
		return rawXML, nil
	}
	want := strings.TrimSpace(devName)
	if want == "" {
		return rawXML, nil
	}
	serialIdx := 0
	consoleIdx := 0
	out := make([]*xmlTreeNode, 0, len(devs.Children))
	for _, ch := range devs.Children {
		if ch.IsElem && (ch.Name.Local == "serial" || ch.Name.Local == "console") {
			port := 0
			tType := ""
			if ch.Name.Local == "serial" {
				port = serialIdx
				serialIdx++
			} else {
				port = consoleIdx
				consoleIdx++
			}
			if tgt := ch.firstChild("target"); tgt != nil {
				tType = tgt.attr("type")
				if pVal, pErr := strconv.Atoi(tgt.attr("port")); pErr == nil && pVal >= 0 {
					port = pVal
				}
			}
			curName := fmt.Sprintf("%s%d", ch.Name.Local, port)
			if al := ch.firstChild("alias"); al != nil && al.attr("name") != "" {
				curName = al.attr("name")
			}
			if strings.EqualFold(curName, want) {
				continue
			}
			// Also drop mirrored <console type='serial' port='0'/> when serial0 itself is removed.
			if strings.EqualFold(want, "serial0") && ch.Name.Local == "console" && port == 0 && (tType == "" || strings.EqualFold(tType, "serial")) {
				continue
			}
		}
		out = append(out, ch)
	}
	devs.Children = out
	return serializeXMLNode(root), nil
}

// ParseNetworkXML parses a libvirt <network> XML descriptor into a NetworkSummary.
func ParseNetworkXML(rawXML string) NetworkSummary {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return NetworkSummary{ForwardMode: "isolated"}
	}
	var ns NetworkSummary
	if n := root.firstChild("name"); n != nil {
		ns.Ref.Name = strings.TrimSpace(n.textContent())
	}
	if u := root.firstChild("uuid"); u != nil {
		if parsedU, uErr := ParseUUID(u.textContent()); uErr == nil {
			ns.Ref.UUID = parsedU
		}
	}
	if br := root.firstChild("bridge"); br != nil {
		ns.Bridge = br.attr("name")
	}
	if fwd := root.firstChild("forward"); fwd != nil {
		ns.ForwardMode = strings.ToLower(strings.TrimSpace(fwd.attr("mode")))
		if ns.ForwardMode == "" {
			ns.ForwardMode = "nat"
		}
		ns.ForwardDev = fwd.attr("dev")
	} else {
		ns.ForwardMode = "isolated"
	}
	for _, ipNode := range root.childrenNamed("ip") {
		fam := strings.ToLower(ipNode.attr("family"))
		if fam == "" || fam == "ipv4" {
			ns.IPv4Address = ipNode.attr("address")
			if pfx, pErr := strconv.Atoi(ipNode.attr("prefix")); pErr == nil && pfx > 0 {
				ns.IPv4Prefix = pfx
			} else if mask := ipNode.attr("netmask"); mask != "" {
				if ipMask := net.IPMask(net.ParseIP(mask).To4()); len(ipMask) == 4 {
					ones, _ := ipMask.Size()
					ns.IPv4Prefix = ones
				}
			}
			break
		}
	}
	return ns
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
		dMode := strings.ToLower(strings.TrimSpace(spec.NetworkMode))
		switch dMode {
		case "bridge", "vepa", "private", "passthrough":
		default:
			dMode = "bridge"
		}
		netSourceLine = fmt.Sprintf(`      <source dev="%s" mode="%s"/>`+"\n", xmlEscAttr(netSrc), xmlEscAttr(dMode))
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
	if km := strings.TrimSpace(spec.VNCKeymap); km != "" && km != "auto" {
		vncPassAttr += fmt.Sprintf(` keymap="%s"`, xmlEscAttr(km))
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
