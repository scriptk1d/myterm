// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mock_daemon.go
 * @brief Stateful wire-accurate XDR libvirtd mock server supporting domains, XML updates, live ISO swap,
 *        DHCP/QGA IP leases, snapshots, storage pools/volumes, and interactive VIR_NET_STREAM serial consoles.
 * @ingroup libvirt
 */
package libvirt

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// MockDomainRecord holds mutable server-side state for one domain inside MockDaemon.
type MockDomainRecord struct {
	Ref            DomainRef
	State          DomainState
	XML            string
	Autostart      bool
	HasManagedSave bool
	LeaseIPs       []string
	Snapshots      map[string]string // name -> snapshot XML
	CurrentSnap    string
	VNCPort        int
}

// MockPoolRecord holds mutable server-side state for one storage pool inside MockDaemon.
type MockPoolRecord struct {
	Ref        StoragePoolRef
	TargetPath string
	CapacityB  uint64
	AllocB     uint64
	Volumes    map[string]StorageVolSummary
}

// MockDaemon implements an in-process wire-level XDR libvirtd server over Unix or TCP sockets.
type MockDaemon struct {
	ln       net.Listener
	sockPath string
	hostname string

	mu      sync.Mutex
	nextID  int32
	domains map[string]*MockDomainRecord
	pools   map[string]*MockPoolRecord
	nets    []NetworkRef
	netXMLs map[string]string
	conns   map[net.Conn]struct{}
	closed  bool

	ConsolePrompt  string
	ConsolePrompts map[string]string
}

// NewMockDaemon starts a wire-level XDR libvirtd mock server listening on sockPath (or TCP if sockPath == "tcp").
func NewMockDaemon(sockPath string) (*MockDaemon, error) {
	var ln net.Listener
	var err error
	if sockPath == "tcp" {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		sockPath = ln.Addr().String()
	} else {
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return nil, err
		}
	}
	poolUUID, _ := ParseUUID("11111111-2222-3333-4444-555555555555")
	netUUID, _ := ParseUUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	poolDir := filepath.Join(os.TempDir(), "myterm-mock-libvirt-images")
	_ = os.MkdirAll(poolDir, 0o755)

	m := &MockDaemon{
		ln:            ln,
		sockPath:      sockPath,
		hostname:      "kvm-hypervisor-01",
		nextID:        1,
		domains:       make(map[string]*MockDomainRecord),
		pools:         make(map[string]*MockPoolRecord),
		conns:         make(map[net.Conn]struct{}),
		ConsolePrompt: "Ubuntu 24.04 LTS ttyS0\r\nkvm-guest login: ",
	}
	m.pools["default"] = &MockPoolRecord{
		Ref:        StoragePoolRef{Name: "default", UUID: poolUUID},
		TargetPath: poolDir,
		CapacityB:  500 * 1024 * 1024 * 1024,
		AllocB:     80 * 1024 * 1024 * 1024,
		Volumes:    make(map[string]StorageVolSummary),
	}
	m.nets = []NetworkRef{{Name: "default", UUID: netUUID}}
	m.netXMLs = map[string]string{
		"default": "<network><name>default</name><uuid>" + FormatUUID(netUUID) + "</uuid><forward mode='nat'/><bridge name='virbr0' stp='on'/><ip address='192.168.122.1' netmask='255.255.255.0'/></network>",
	}
	m.ConsolePrompts = make(map[string]string)
	go m.acceptLoop()
	return m, nil
}

func (m *MockDaemon) Addr() string { return m.sockPath }

func (m *MockDaemon) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	conns := make([]net.Conn, 0, len(m.conns))
	for c := range m.conns {
		conns = append(conns, c)
	}
	m.mu.Unlock()
	_ = m.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}

// SeedNetwork registers or updates a virtual network inside MockDaemon.
func (m *MockDaemon) SeedNetwork(name, forwardMode, bridge, ipv4Addr string) {
	u, _ := ParseUUID(generateRandomUUIDv4())
	m.mu.Lock()
	defer m.mu.Unlock()
	found := false
	for i := range m.nets {
		if m.nets[i].Name == name {
			u = m.nets[i].UUID
			found = true
			break
		}
	}
	if !found {
		m.nets = append(m.nets, NetworkRef{Name: name, UUID: u})
	}
	fwdTag := ""
	if forwardMode != "" && forwardMode != "isolated" {
		fwdTag = fmt.Sprintf("<forward mode='%s'/>", xmlEscAttr(forwardMode))
	}
	brTag := ""
	if bridge != "" {
		brTag = fmt.Sprintf("<bridge name='%s'/>", xmlEscAttr(bridge))
	}
	ipTag := ""
	if ipv4Addr != "" {
		ipTag = fmt.Sprintf("<ip address='%s' prefix='24'/>", xmlEscAttr(ipv4Addr))
	}
	if m.netXMLs == nil {
		m.netXMLs = make(map[string]string)
	}
	m.netXMLs[name] = fmt.Sprintf("<network><name>%s</name><uuid>%s</uuid>%s%s%s</network>",
		xmlEscAttr(name), FormatUUID(u), fwdTag, brTag, ipTag)
}

// SeedDomain registers or updates a domain inside MockDaemon.
func (m *MockDaemon) SeedDomain(domainXML string, state DomainState, vncPort int, leaseIPs []string) error {
	cfg, err := ParseDomainXML(domainXML)
	if err != nil {
		return err
	}
	u, err := ParseUUID(cfg.UUID)
	if err != nil {
		u, _ = ParseUUID(generateRandomUUIDv4())
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := int32(-1)
	if state.IsActive() {
		id = m.nextID
		m.nextID++
	}
	m.domains[cfg.Name] = &MockDomainRecord{
		Ref:       DomainRef{Name: cfg.Name, UUID: u, ID: id},
		State:     state,
		XML:       domainXML,
		Autostart: false,
		LeaseIPs:  append([]string(nil), leaseIPs...),
		Snapshots: make(map[string]string),
		VNCPort:   vncPort,
	}
	return nil
}

func (m *MockDaemon) acceptLoop() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			_ = c.Close()
			return
		}
		m.conns[c] = struct{}{}
		m.mu.Unlock()
		go m.serveConn(c)
	}
}

func (m *MockDaemon) serveConn(c net.Conn) {
	var writeMu sync.Mutex
	sendFrame := func(h MessageHeader, body []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := c.Write(EncodeFrame(h, body))
		return err
	}
	sendReplyOK := func(req MessageHeader, body []byte) {
		_ = sendFrame(MessageHeader{
			Program: RemoteProgram,
			Version: RemoteProtocolVersion,
			Proc:    req.Proc,
			Type:    MsgReply,
			Serial:  req.Serial,
			Status:  StatusOK,
		}, body)
	}
	sendReplyErr := func(req MessageHeader, msg string) {
		enc := NewEncoder(128)
		enc.WriteInt32(1)
		enc.WriteInt32(10)
		enc.WriteOptString(&msg)
		enc.WriteInt32(2)
		enc.WriteBool(false) // dom
		enc.WriteOptString(&msg)
		enc.WriteOptString(nil)
		enc.WriteOptString(nil)
		enc.WriteInt32(0)
		enc.WriteInt32(0)
		enc.WriteBool(false) // net
		_ = sendFrame(MessageHeader{
			Program: RemoteProgram,
			Version: RemoteProtocolVersion,
			Proc:    req.Proc,
			Type:    MsgReply,
			Serial:  req.Serial,
			Status:  StatusError,
		}, enc.Bytes())
	}

	activeStreams := make(map[uint32]bool)
	defer func() {
		m.mu.Lock()
		delete(m.conns, c)
		m.mu.Unlock()
		_ = c.Close()
	}()

	for {
		hdr, body, err := ReadFrame(c)
		if err != nil {
			return
		}
		if hdr.Type == MsgStream {
			if !activeStreams[hdr.Serial] {
				continue
			}
			if hdr.Status == StatusOK || hdr.Status == StatusError {
				delete(activeStreams, hdr.Serial)
				_ = sendFrame(MessageHeader{
					Program: RemoteProgram,
					Version: RemoteProtocolVersion,
					Proc:    hdr.Proc,
					Type:    MsgStream,
					Serial:  hdr.Serial,
					Status:  StatusOK,
				}, nil)
				continue
			}
			// Echo guest serial input back so automated console tests verify bidirectional VIR_NET_STREAM I/O.
			replyBytes := []byte("echo:" + string(body))
			_ = sendFrame(MessageHeader{
				Program: RemoteProgram,
				Version: RemoteProtocolVersion,
				Proc:    hdr.Proc,
				Type:    MsgStream,
				Serial:  hdr.Serial,
				Status:  StatusContinue,
			}, replyBytes)
			continue
		}

		dec := NewDecoder(body)
		switch hdr.Proc {
		case ProcAuthList:
			enc := NewEncoder(16)
			enc.WriteUint32(1)
			enc.WriteInt32(int32(AuthNone))
			sendReplyOK(hdr, enc.Bytes())

		case ProcConnectOpen, ProcConnectClose:
			sendReplyOK(hdr, nil)

		case ProcConnectGetHostname:
			enc := NewEncoder(32)
			enc.WriteString(m.hostname)
			sendReplyOK(hdr, enc.Bytes())

		case ProcConnectGetVersion, ProcConnectGetLibVersion:
			enc := NewEncoder(16)
			enc.WriteUint64(10002000)
			sendReplyOK(hdr, enc.Bytes())

		case ProcNodeGetInfo:
			enc := NewEncoder(160)
			var model [32]byte
			copy(model[:], "x86_64")
			for _, b := range model {
				enc.WriteUint32(uint32(b))
			}
			enc.WriteUint64(64 * 1024 * 1024)
			enc.WriteInt32(16)
			enc.WriteInt32(3600)
			enc.WriteInt32(1)
			enc.WriteInt32(1)
			enc.WriteInt32(8)
			enc.WriteInt32(2)
			sendReplyOK(hdr, enc.Bytes())

		case ProcConnectGetCapabilities:
			enc := NewEncoder(128)
			enc.WriteString("<capabilities><host><cpu><arch>x86_64</arch></cpu></host></capabilities>")
			sendReplyOK(hdr, enc.Bytes())

		case ProcConnectListAllDomains:
			_, _ = dec.ReadInt32()
			flags, _ := dec.ReadUint32()
			m.mu.Lock()
			var list []DomainRef
			for _, d := range m.domains {
				if flags&ListDomainsActive != 0 && flags&ListDomainsInactive == 0 && !d.State.IsActive() {
					continue
				}
				if flags&ListDomainsInactive != 0 && flags&ListDomainsActive == 0 && d.State.IsActive() {
					continue
				}
				list = append(list, d.Ref)
			}
			m.mu.Unlock()
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			enc := NewEncoder(64 * (len(list) + 1))
			enc.WriteUint32(uint32(len(list)))
			for _, r := range list {
				enc.WriteDomainRef(r)
			}
			enc.WriteUint32(uint32(len(list)))
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainLookupByName:
			name, _ := dec.ReadString()
			m.mu.Lock()
			rec := m.domains[name]
			m.mu.Unlock()
			if rec == nil {
				sendReplyErr(hdr, "domain not found: "+name)
				continue
			}
			enc := NewEncoder(64)
			enc.WriteDomainRef(rec.Ref)
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainGetInfo:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			cfg, _ := ParseDomainXML(rec.XML)
			st := rec.State
			m.mu.Unlock()
			mem := cfg.MemoryKiB
			if mem == 0 {
				mem = 2048 * 1024
			}
			vcpus := cfg.VCPUCurrent
			if vcpus <= 0 {
				vcpus = 2
			}
			enc := NewEncoder(48)
			enc.WriteUint32(uint32(st))
			enc.WriteUint64(mem)
			enc.WriteUint64(mem)
			enc.WriteUint32(uint32(vcpus))
			enc.WriteUint64(1250000000)
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainGetXMLDesc:
			dom, _ := dec.ReadDomainRef()
			flags, _ := dec.ReadUint32()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			raw := rec.XML
			if rec.State.IsActive() && flags&DomainXMLInactive == 0 && rec.VNCPort > 0 {
				raw = strings.Replace(raw, `port="-1"`, fmt.Sprintf(`port="%d"`, rec.VNCPort), 1)
				raw = strings.Replace(raw, `port='-1'`, fmt.Sprintf(`port='%d'`, rec.VNCPort), 1)
			}
			m.mu.Unlock()
			enc := NewEncoder(len(raw) + 16)
			enc.WriteString(raw)
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainGetAutostart:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			auto := rec != nil && rec.Autostart
			m.mu.Unlock()
			enc := NewEncoder(8)
			if auto {
				enc.WriteInt32(1)
			} else {
				enc.WriteInt32(0)
			}
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainSetAutostart:
			dom, _ := dec.ReadDomainRef()
			val, _ := dec.ReadInt32()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				rec.Autostart = val != 0
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainHasManagedSaveImage:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			hs := rec != nil && rec.HasManagedSave
			m.mu.Unlock()
			enc := NewEncoder(8)
			if hs {
				enc.WriteInt32(1)
			} else {
				enc.WriteInt32(0)
			}
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainCreate, ProcDomainCreateWithFlags:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			rec.State = DomainRunning
			rec.HasManagedSave = false
			if rec.Ref.ID <= 0 {
				rec.Ref.ID = m.nextID
				m.nextID++
			}
			refCopy := rec.Ref
			m.mu.Unlock()
			if hdr.Proc == ProcDomainCreateWithFlags {
				enc := NewEncoder(64)
				enc.WriteDomainRef(refCopy)
				sendReplyOK(hdr, enc.Bytes())
			} else {
				sendReplyOK(hdr, nil)
			}

		case ProcDomainShutdown, ProcDomainShutdownFlags, ProcDomainDestroy, ProcDomainDestroyFlags:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				rec.State = DomainShutoff
				rec.Ref.ID = -1
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainManagedSave:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				rec.State = DomainShutoff
				rec.Ref.ID = -1
				rec.HasManagedSave = true
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainReboot, ProcDomainReset:
			sendReplyOK(hdr, nil)

		case ProcDomainSuspend:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				rec.State = DomainPaused
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainResume:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				rec.State = DomainRunning
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainDefineXML, ProcDomainDefineXMLFlags:
			xmlStr, _ := dec.ReadString()
			cfg, err := ParseDomainXML(xmlStr)
			if err != nil || cfg.Name == "" {
				sendReplyErr(hdr, "invalid domain XML")
				continue
			}
			u, uErr := ParseUUID(cfg.UUID)
			if uErr != nil {
				u, _ = ParseUUID(generateRandomUUIDv4())
			}
			m.mu.Lock()
			existing := m.domains[cfg.Name]
			if existing != nil {
				existing.XML = xmlStr
				ref := existing.Ref
				m.mu.Unlock()
				enc := NewEncoder(64)
				enc.WriteDomainRef(ref)
				sendReplyOK(hdr, enc.Bytes())
				continue
			}
			ref := DomainRef{Name: cfg.Name, UUID: u, ID: -1}
			m.domains[cfg.Name] = &MockDomainRecord{
				Ref:       ref,
				State:     DomainShutoff,
				XML:       xmlStr,
				Snapshots: make(map[string]string),
			}
			m.mu.Unlock()
			enc := NewEncoder(64)
			enc.WriteDomainRef(ref)
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainUndefine, ProcDomainUndefineFlags:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			delete(m.domains, dom.Name)
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainUpdateDeviceFlags:
			dom, _ := dec.ReadDomainRef()
			devXML, _ := dec.ReadString()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			devNode, pErr := parseXMLTree(devXML)
			if pErr == nil && devNode.Name.Local == "disk" && devNode.attr("device") == "cdrom" {
				iso := ""
				if src := devNode.firstChild("source"); src != nil {
					iso = src.attr("file")
				}
				tgtDev := ""
				if tgt := devNode.firstChild("target"); tgt != nil {
					tgtDev = tgt.attr("dev")
				}
				if _, updated, uErr := ExtractAndMutateCDROMDeviceXML(rec.XML, tgtDev, iso); uErr == nil {
					rec.XML = updated
				}
			} else if pErr == nil && devNode.Name.Local == "interface" {
				if root, rErr := parseXMLTree(rec.XML); rErr == nil {
					if devs := root.firstChild("devices"); devs != nil {
						wantMAC := ""
						if macNode := devNode.firstChild("mac"); macNode != nil {
							wantMAC = macNode.attr("address")
						}
						for idx, ch := range devs.Children {
							if ch.IsElem && ch.Name.Local == "interface" {
								if mNode := ch.firstChild("mac"); mNode != nil && strings.EqualFold(mNode.attr("address"), wantMAC) {
									devs.Children[idx] = devNode
									rec.XML = serializeXMLNode(root)
									break
								}
							}
						}
					}
				}
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainAttachDevice, ProcDomainAttachDeviceFlags:
			dom, _ := dec.ReadDomainRef()
			devXML, _ := dec.ReadString()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			if devNode, pErr := parseXMLTree(devXML); pErr == nil {
				if root, rErr := parseXMLTree(rec.XML); rErr == nil {
					devs := root.ensureChild("devices")
					devs.Children = append(devs.Children, devNode)
					rec.XML = serializeXMLNode(root)
				}
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainDetachDevice, ProcDomainDetachDeviceFlags:
			dom, _ := dec.ReadDomainRef()
			devXML, _ := dec.ReadString()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			if devNode, pErr := parseXMLTree(devXML); pErr == nil {
				switch devNode.Name.Local {
				case "interface":
					if macNode := devNode.firstChild("mac"); macNode != nil {
						if updated, uErr := DetachNICFromDomainXML(rec.XML, macNode.attr("address")); uErr == nil {
							rec.XML = updated
						}
					}
				case "disk":
					if tgtNode := devNode.firstChild("target"); tgtNode != nil {
						if updated, uErr := DetachDiskFromDomainXML(rec.XML, tgtNode.attr("dev")); uErr == nil {
							rec.XML = updated
						}
					}
				case "serial", "console":
					if al := devNode.firstChild("alias"); al != nil && al.attr("name") != "" {
						if updated, uErr := DetachSerialConsoleFromDomainXML(rec.XML, al.attr("name")); uErr == nil {
							rec.XML = updated
						}
					}
				}
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainSetVcpusFlags:
			dom, _ := dec.ReadDomainRef()
			nv, _ := dec.ReadUint32()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				if updated, err := ApplyDomainComputeAndBootEdit(rec.XML, DomainComputeBootEdit{VCPUCurrent: int(nv), VCPUMax: int(nv)}); err == nil {
					rec.XML = updated
				}
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainSetMemoryFlags:
			dom, _ := dec.ReadDomainRef()
			mem, _ := dec.ReadUint64()
			m.mu.Lock()
			if rec := m.domains[dom.Name]; rec != nil {
				if updated, err := ApplyDomainComputeAndBootEdit(rec.XML, DomainComputeBootEdit{MemoryKiB: mem, CurrentMemoryKiB: mem}); err == nil {
					rec.XML = updated
				}
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainInterfaceAddresses:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			var ips []string
			if rec != nil {
				ips = append(ips, rec.LeaseIPs...)
			}
			m.mu.Unlock()
			enc := NewEncoder(128)
			if len(ips) == 0 {
				enc.WriteUint32(0)
			} else {
				enc.WriteUint32(1)
				enc.WriteString("vnet0")
				mac := "52:54:00:12:34:56"
				enc.WriteOptString(&mac)
				enc.WriteUint32(uint32(len(ips)))
				for _, ip := range ips {
					enc.WriteInt32(0)
					enc.WriteString(ip)
					enc.WriteUint32(24)
				}
			}
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainOpenConsole:
			dom, _ := dec.ReadDomainRef()
			devOpt, _ := dec.ReadOptString()
			devSelected := ""
			if devOpt != nil {
				devSelected = strings.TrimSpace(*devOpt)
			}
			m.mu.Lock()
			rec := m.domains[dom.Name]
			prompt := m.ConsolePrompt
			if devSelected != "" {
				if custom, ok := m.ConsolePrompts[devSelected]; ok && custom != "" {
					prompt = custom
				} else if devSelected != "serial0" {
					prompt = fmt.Sprintf("[%s] %s", devSelected, prompt)
				}
			}
			m.mu.Unlock()
			if rec == nil || !rec.State.IsActive() {
				sendReplyErr(hdr, "domain is not running")
				continue
			}
			activeStreams[hdr.Serial] = true
			sendReplyOK(hdr, nil)
			if prompt != "" {
				_ = sendFrame(MessageHeader{
					Program: RemoteProgram,
					Version: RemoteProtocolVersion,
					Proc:    hdr.Proc,
					Type:    MsgStream,
					Serial:  hdr.Serial,
					Status:  StatusContinue,
				}, []byte(prompt))
			}

		case ProcDomainListAllSnapshots:
			dom, _ := dec.ReadDomainRef()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			var names []string
			var domRef DomainRef
			if rec != nil {
				domRef = rec.Ref
				for k := range rec.Snapshots {
					names = append(names, k)
				}
			}
			m.mu.Unlock()
			sort.Strings(names)
			enc := NewEncoder(64 * (len(names) + 1))
			enc.WriteUint32(uint32(len(names)))
			for _, nm := range names {
				enc.WriteSnapshotRef(SnapshotRef{Name: nm, Domain: domRef})
			}
			enc.WriteInt32(int32(len(names)))
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainSnapshotGetXMLDesc:
			sr, _ := dec.ReadSnapshotRef()
			m.mu.Lock()
			rec := m.domains[sr.Domain.Name]
			var xmlStr string
			if rec != nil {
				xmlStr = rec.Snapshots[sr.Name]
			}
			m.mu.Unlock()
			enc := NewEncoder(len(xmlStr) + 16)
			enc.WriteString(xmlStr)
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainSnapshotCreateXML:
			dom, _ := dec.ReadDomainRef()
			xmlStr, _ := dec.ReadString()
			m.mu.Lock()
			rec := m.domains[dom.Name]
			if rec == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "domain not found")
				continue
			}
			parsed := ParseSnapshotXML(xmlStr)
			if parsed.Name == "" {
				parsed.Name = fmt.Sprintf("snap-%d", time.Now().Unix())
			}
			fullSnapXML := fmt.Sprintf("<domainsnapshot><name>%s</name><description>%s</description><state>%s</state><creationTime>%d</creationTime><active>1</active></domainsnapshot>",
				xmlEscAttr(parsed.Name), xmlEscAttr(parsed.Description), rec.State.String(), time.Now().Unix())
			rec.Snapshots[parsed.Name] = fullSnapXML
			rec.CurrentSnap = parsed.Name
			domRef := rec.Ref
			m.mu.Unlock()
			enc := NewEncoder(64)
			enc.WriteSnapshotRef(SnapshotRef{Name: parsed.Name, Domain: domRef})
			sendReplyOK(hdr, enc.Bytes())

		case ProcDomainRevertToSnapshot:
			sr, _ := dec.ReadSnapshotRef()
			m.mu.Lock()
			if rec := m.domains[sr.Domain.Name]; rec != nil {
				rec.CurrentSnap = sr.Name
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcDomainSnapshotDelete:
			sr, _ := dec.ReadSnapshotRef()
			m.mu.Lock()
			if rec := m.domains[sr.Domain.Name]; rec != nil {
				delete(rec.Snapshots, sr.Name)
			}
			m.mu.Unlock()
			sendReplyOK(hdr, nil)

		case ProcConnectListAllStoragePools:
			m.mu.Lock()
			var refs []StoragePoolRef
			for _, p := range m.pools {
				refs = append(refs, p.Ref)
			}
			m.mu.Unlock()
			enc := NewEncoder(64)
			enc.WriteUint32(uint32(len(refs)))
			for _, r := range refs {
				enc.WriteStoragePoolRef(r)
			}
			enc.WriteUint32(uint32(len(refs)))
			sendReplyOK(hdr, enc.Bytes())

		case ProcStoragePoolGetInfo:
			pr, _ := dec.ReadStoragePoolRef()
			m.mu.Lock()
			pool := m.pools[pr.Name]
			m.mu.Unlock()
			if pool == nil {
				sendReplyErr(hdr, "storage pool not found")
				continue
			}
			enc := NewEncoder(48)
			enc.WriteUint32(2) // RUNNING
			enc.WriteUint64(pool.CapacityB)
			enc.WriteUint64(pool.AllocB)
			enc.WriteUint64(pool.CapacityB - pool.AllocB)
			sendReplyOK(hdr, enc.Bytes())

		case ProcStoragePoolGetXMLDesc:
			pr, _ := dec.ReadStoragePoolRef()
			m.mu.Lock()
			pool := m.pools[pr.Name]
			m.mu.Unlock()
			if pool == nil {
				sendReplyErr(hdr, "storage pool not found")
				continue
			}
			xmlStr := fmt.Sprintf("<pool type='dir'><name>%s</name><target><path>%s</path></target></pool>",
				xmlEscAttr(pool.Ref.Name), xmlEscAttr(pool.TargetPath))
			enc := NewEncoder(len(xmlStr) + 16)
			enc.WriteString(xmlStr)
			sendReplyOK(hdr, enc.Bytes())

		case ProcStoragePoolListAllVolumes:
			pr, _ := dec.ReadStoragePoolRef()
			m.mu.Lock()
			pool := m.pools[pr.Name]
			var vols []StorageVolSummary
			if pool != nil {
				for _, v := range pool.Volumes {
					vols = append(vols, v)
				}
			}
			m.mu.Unlock()
			enc := NewEncoder(64 * (len(vols) + 1))
			enc.WriteUint32(uint32(len(vols)))
			for _, v := range vols {
				enc.WriteStorageVolRef(v.Ref)
			}
			enc.WriteUint32(uint32(len(vols)))
			sendReplyOK(hdr, enc.Bytes())

		case ProcStorageVolCreateXML:
			pr, _ := dec.ReadStoragePoolRef()
			volXML, _ := dec.ReadString()
			root, pErr := parseXMLTree(volXML)
			if pErr != nil {
				sendReplyErr(hdr, "invalid volume XML")
				continue
			}
			vName := "disk.qcow2"
			if nn := root.firstChild("name"); nn != nil && nn.textContent() != "" {
				vName = nn.textContent()
			}
			m.mu.Lock()
			pool := m.pools[pr.Name]
			if pool == nil {
				m.mu.Unlock()
				sendReplyErr(hdr, "storage pool not found")
				continue
			}
			fullPath := filepath.Join(pool.TargetPath, vName)
			vRef := StorageVolRef{Pool: pr.Name, Name: vName, Key: fullPath}
			pool.Volumes[vName] = StorageVolSummary{
				Ref:       vRef,
				CapacityB: 40 * 1024 * 1024 * 1024,
				Path:      fullPath,
				Format:    "qcow2",
			}
			m.mu.Unlock()
			enc := NewEncoder(128)
			enc.WriteStorageVolRef(vRef)
			sendReplyOK(hdr, enc.Bytes())

		case ProcStorageVolGetInfo:
			enc := NewEncoder(32)
			enc.WriteInt32(0)
			enc.WriteUint64(40 * 1024 * 1024 * 1024)
			enc.WriteUint64(1024 * 1024)
			sendReplyOK(hdr, enc.Bytes())

		case ProcStorageVolGetXMLDesc:
			vr, _ := dec.ReadStorageVolRef()
			xmlStr := fmt.Sprintf("<volume><name>%s</name><target><path>%s</path><format type='qcow2'/></target></volume>",
				xmlEscAttr(vr.Name), xmlEscAttr(vr.Key))
			enc := NewEncoder(len(xmlStr) + 16)
			enc.WriteString(xmlStr)
			sendReplyOK(hdr, enc.Bytes())

		case ProcConnectListAllNetworks:
			m.mu.Lock()
			nets := append([]NetworkRef(nil), m.nets...)
			m.mu.Unlock()
			enc := NewEncoder(64)
			enc.WriteUint32(uint32(len(nets)))
			for _, n := range nets {
				enc.WriteNetworkRef(n)
			}
			enc.WriteUint32(uint32(len(nets)))
			sendReplyOK(hdr, enc.Bytes())

		case ProcNetworkIsActive:
			_, _ = dec.ReadNetworkRef()
			enc := NewEncoder(8)
			enc.WriteInt32(1)
			sendReplyOK(hdr, enc.Bytes())

		case ProcNetworkGetXMLDesc:
			nr, _ := dec.ReadNetworkRef()
			_, _ = dec.ReadUint32()
			m.mu.Lock()
			xmlStr := m.netXMLs[nr.Name]
			m.mu.Unlock()
			if xmlStr == "" {
				xmlStr = fmt.Sprintf("<network><name>%s</name><forward mode='nat'/></network>", xmlEscAttr(nr.Name))
			}
			enc := NewEncoder(len(xmlStr) + 16)
			enc.WriteString(xmlStr)
			sendReplyOK(hdr, enc.Bytes())

		default:
			sendReplyErr(hdr, fmt.Sprintf("unsupported mock proc %d", hdr.Proc))
		}
	}
}
