// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vsphere

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

const maxVSphereWebMKSFrameBytes = 32 * 1024 * 1024

// Client wraps a govmomi.Client to provide clean, race-safe vCenter / ESXi operations.
type Client struct {
	mu           sync.RWMutex
	cfg          ConnectionConfig
	raw          *govmomi.Client
	sdkURL       *url.URL
	about        AboutInfo
	streamCtx    context.Context
	streamCancel context.CancelFunc
	closed       bool
}

// Connect authenticates against a VMware vCenter Server or standalone ESXi host.
func Connect(ctx context.Context, cfg ConnectionConfig) (*Client, error) {
	var sdkURL *url.URL
	var err error
	if strings.TrimSpace(cfg.RawSDKURL) != "" {
		sdkURL, err = url.Parse(strings.TrimSpace(cfg.RawSDKURL))
		if err != nil {
			return nil, fmt.Errorf("vsphere: invalid sdk URL: %w", err)
		}
		if cfg.Username != "" {
			sdkURL.User = url.UserPassword(cfg.Username, cfg.Password)
		}
	} else {
		p := ParsedURI{
			Scheme:     "vsphere",
			Host:       cfg.Host,
			Port:       cfg.Port,
			Username:   cfg.Username,
			Password:   cfg.Password,
			Datacenter: cfg.Datacenter,
			Insecure:   cfg.Insecure,
		}
		sdkURL, err = p.SDKURL()
		if err != nil {
			return nil, err
		}
	}

	soapCli := soap.NewClient(sdkURL, cfg.Insecure)
	soapCli.Timeout = 45 * time.Second
	if tr := soapCli.DefaultTransport(); tr != nil {
		tr.TLSHandshakeTimeout = 10 * time.Second
		tr.ResponseHeaderTimeout = 30 * time.Second
		tr.IdleConnTimeout = 60 * time.Second
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: cfg.Insecure}
		}
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	vimCli, err := vim25.NewClient(ctx, soapCli)
	if err != nil {
		soapCli.CloseIdleConnections()
		return nil, fmt.Errorf("vsphere: connect failed: %w", err)
	}
	raw := &govmomi.Client{
		Client:         vimCli,
		SessionManager: session.NewManager(vimCli),
	}
	if sdkURL.User != nil {
		if err := raw.Login(ctx, sdkURL.User); err != nil {
			soapCli.CloseIdleConnections()
			return nil, fmt.Errorf("vsphere: login failed: %w", err)
		}
	}

	sc := raw.ServiceContent.About
	about := AboutInfo{
		FullName:     strings.TrimSpace(sc.FullName),
		Version:      strings.TrimSpace(sc.Version),
		Build:        strings.TrimSpace(sc.Build),
		APIType:      strings.TrimSpace(sc.ApiType),
		InstanceUUID: strings.TrimSpace(sc.InstanceUuid),
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	return &Client{
		cfg:          cfg,
		raw:          raw,
		sdkURL:       sdkURL,
		about:        about,
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
	}, nil
}

// About returns cached server version metadata.
func (c *Client) About() AboutInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.about
}

// Close logs out the vSphere session cleanly and tears down active WebMKS streams and idle transports.
func (c *Client) Close(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	raw := c.raw
	cancelStreams := c.streamCancel
	c.mu.Unlock()
	if cancelStreams != nil {
		cancelStreams()
	}
	if raw != nil {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		logoutCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 3*time.Second)
		defer cancel()
		err := raw.Logout(logoutCtx)
		if raw.Client != nil {
			raw.Client.CloseIdleConnections()
		}
		return err
	}
	return nil
}

func (c *Client) rawClient() (*govmomi.Client, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || c.raw == nil {
		return nil, errors.New("vsphere: client is closed")
	}
	return c.raw, nil
}

// Inventory fetches datacenters, ESXi hosts, datastores, and virtual machines in batched container views,
// propagating any partial view/retrieval errors via errors.Join instead of silently returning empty tables.
func (c *Client) Inventory(ctx context.Context) (*Inventory, error) {
	raw, err := c.rawClient()
	if err != nil {
		return nil, err
	}

	m := view.NewManager(raw.Client)
	rootRef := raw.ServiceContent.RootFolder

	inv := &Inventory{
		About: c.About(),
	}
	var errs []error

	// 1. Datacenters
	dcView, err := m.CreateContainerView(ctx, rootRef, []string{"Datacenter"}, true)
	if err != nil {
		errs = append(errs, fmt.Errorf("vsphere datacenters view: %w", err))
	} else {
		var dcs []mo.Datacenter
		if rErr := dcView.Retrieve(ctx, []string{"Datacenter"}, []string{"name"}, &dcs); rErr != nil {
			errs = append(errs, fmt.Errorf("vsphere datacenters retrieve: %w", rErr))
		} else {
			for _, dc := range dcs {
				inv.Datacenters = append(inv.Datacenters, DatacenterSummary{
					Name:  dc.Name,
					RefID: dc.Self.Value,
				})
			}
		}
		_ = dcView.Destroy(ctx)
	}
	sort.Slice(inv.Datacenters, func(i, j int) bool { return inv.Datacenters[i].Name < inv.Datacenters[j].Name })

	defaultDC := ""
	if len(inv.Datacenters) > 0 {
		defaultDC = inv.Datacenters[0].Name
	}

	// 2. ESXi Hosts
	hostNameByRef := make(map[string]string)
	hView, err := m.CreateContainerView(ctx, rootRef, []string{"HostSystem"}, true)
	if err != nil {
		errs = append(errs, fmt.Errorf("vsphere hosts view: %w", err))
	} else {
		var hosts []mo.HostSystem
		props := []string{"name", "summary", "runtime"}
		if rErr := hView.Retrieve(ctx, []string{"HostSystem"}, props, &hosts); rErr != nil {
			errs = append(errs, fmt.Errorf("vsphere hosts retrieve: %w", rErr))
		} else {
			for _, h := range hosts {
				hs := HostSummary{
					Name:              h.Name,
					RefID:             h.Self.Value,
					Datacenter:        defaultDC,
					ConnectionState:   string(h.Runtime.ConnectionState),
					PowerState:        string(h.Runtime.PowerState),
					InMaintenanceMode: h.Runtime.InMaintenanceMode,
				}
				hw := h.Summary.Hardware
				hs.CPUModel = strings.TrimSpace(hw.CpuModel)
				hs.NumCPUCores = int32(hw.NumCpuCores)
				hs.NumCPUThreads = int32(hw.NumCpuThreads)
				hs.CPUMHzTotal = int64(hw.CpuMhz) * int64(hw.NumCpuCores)
				hs.MemTotalMB = hw.MemorySize / (1024 * 1024)
				qs := h.Summary.QuickStats
				hs.CPUMHzUsed = int64(qs.OverallCpuUsage)
				hs.MemUsedMB = int64(qs.OverallMemoryUsage)
				hs.UptimeSeconds = int64(qs.Uptime)
				hs.ProductFullName = strings.TrimSpace(h.Summary.Config.Product.FullName)
				inv.Hosts = append(inv.Hosts, hs)
				hostNameByRef[h.Self.Value] = h.Name
			}
		}
		_ = hView.Destroy(ctx)
	}
	sort.Slice(inv.Hosts, func(i, j int) bool { return inv.Hosts[i].Name < inv.Hosts[j].Name })

	// 3. Datastores
	dsView, err := m.CreateContainerView(ctx, rootRef, []string{"Datastore"}, true)
	if err != nil {
		errs = append(errs, fmt.Errorf("vsphere datastores view: %w", err))
	} else {
		var dss []mo.Datastore
		if rErr := dsView.Retrieve(ctx, []string{"Datastore"}, []string{"name", "summary"}, &dss); rErr != nil {
			errs = append(errs, fmt.Errorf("vsphere datastores retrieve: %w", rErr))
		} else {
			for _, ds := range dss {
				inv.Datastores = append(inv.Datastores, DatastoreSummary{
					Name:          ds.Name,
					RefID:         ds.Self.Value,
					Datacenter:    defaultDC,
					Type:          ds.Summary.Type,
					CapacityBytes: ds.Summary.Capacity,
					FreeBytes:     ds.Summary.FreeSpace,
					Accessible:    ds.Summary.Accessible,
				})
			}
		}
		_ = dsView.Destroy(ctx)
	}
	sort.Slice(inv.Datastores, func(i, j int) bool { return inv.Datastores[i].Name < inv.Datastores[j].Name })

	// 4. Virtual Machines
	vmView, err := m.CreateContainerView(ctx, rootRef, []string{"VirtualMachine"}, true)
	if err != nil {
		errs = append(errs, fmt.Errorf("vsphere vms view: %w", err))
	} else {
		var vms []mo.VirtualMachine
		props := []string{"name", "summary", "runtime", "guest", "config", "snapshot"}
		if rErr := vmView.Retrieve(ctx, []string{"VirtualMachine"}, props, &vms); rErr != nil {
			errs = append(errs, fmt.Errorf("vsphere vms retrieve: %w", rErr))
		} else {
			for _, vm := range vms {
				vs := VMSummary{
					Name:           vm.Name,
					RefID:          vm.Self.Value,
					Datacenter:     defaultDC,
					PowerState:     string(vm.Runtime.PowerState),
					GuestOS:        strings.TrimSpace(vm.Summary.Config.GuestFullName),
					GuestIP:        strings.TrimSpace(vm.Guest.IpAddress),
					ToolsStatus:    string(vm.Guest.ToolsStatus),
					NumCPU:         vm.Summary.Config.NumCpu,
					MemoryMB:       vm.Summary.Config.MemorySizeMB,
					CPUUsageMHz:    vm.Summary.QuickStats.OverallCpuUsage,
					HostMemUsageMB: vm.Summary.QuickStats.HostMemoryUsage,
					Annotation:     strings.TrimSpace(vm.Summary.Config.Annotation),
					IsTemplate:     vm.Summary.Config.Template,
					UUID:           strings.TrimSpace(vm.Summary.Config.Uuid),
					HasSnapshots:   vm.Snapshot != nil && len(vm.Snapshot.RootSnapshotList) > 0,
				}
				if vm.Summary.Storage != nil {
					vs.StorageCommittedBytes = vm.Summary.Storage.Committed
				}
				if vm.Runtime.Host != nil {
					vs.HostRefID = vm.Runtime.Host.Value
					vs.HostName = hostNameByRef[vm.Runtime.Host.Value]
				}
				inv.VMs = append(inv.VMs, vs)
			}
		}
		_ = vmView.Destroy(ctx)
	}
	sort.Slice(inv.VMs, func(i, j int) bool { return inv.VMs[i].Name < inv.VMs[j].Name })

	return inv, errors.Join(errs...)
}

func (c *Client) vmByRef(vmRefID string) (*object.VirtualMachine, error) {
	raw, err := c.rawClient()
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(vmRefID)
	if id == "" {
		return nil, errors.New("vsphere: empty VM reference ID")
	}
	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: id}
	return object.NewVirtualMachine(raw.Client, ref), nil
}

// VMPower performs a power lifecycle action on a virtual machine.
func (c *Client) VMPower(ctx context.Context, vmRefID string, action PowerAction) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	switch action {
	case PowerOn:
		task, err := vm.PowerOn(ctx)
		if err != nil {
			return err
		}
		return task.Wait(ctx)
	case PowerOff:
		task, err := vm.PowerOff(ctx)
		if err != nil {
			return err
		}
		return task.Wait(ctx)
	case Reset:
		task, err := vm.Reset(ctx)
		if err != nil {
			return err
		}
		return task.Wait(ctx)
	case Suspend:
		task, err := vm.Suspend(ctx)
		if err != nil {
			return err
		}
		return task.Wait(ctx)
	case ShutdownGuest:
		return vm.ShutdownGuest(ctx)
	case RebootGuest:
		return vm.RebootGuest(ctx)
	default:
		return fmt.Errorf("vsphere: unsupported power action %q", action)
	}
}

// UpdateVMConfig reconfigures a VM's name, CPU count, memory size, or annotation.
func (c *Client) UpdateVMConfig(ctx context.Context, vmRefID string, upd VMConfigUpdate) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	spec := types.VirtualMachineConfigSpec{}
	if name := strings.TrimSpace(upd.Name); name != "" {
		spec.Name = name
	}
	if upd.NumCPU > 0 {
		spec.NumCPUs = upd.NumCPU
	}
	if upd.MemoryMB > 0 {
		spec.MemoryMB = upd.MemoryMB
	}
	if upd.Annotation != nil {
		spec.Annotation = *upd.Annotation
	}
	task, err := vm.Reconfigure(ctx, spec)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// VMSnapshots retrieves the flattened snapshot tree for a VM.
func (c *Client) VMSnapshots(ctx context.Context, vmRefID string) ([]SnapshotInfo, error) {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return nil, err
	}
	var mvm mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"snapshot"}, &mvm); err != nil {
		return nil, err
	}
	if mvm.Snapshot == nil {
		return nil, nil
	}
	curVal := ""
	if mvm.Snapshot.CurrentSnapshot != nil {
		curVal = mvm.Snapshot.CurrentSnapshot.Value
	}
	var out []SnapshotInfo
	var walk func(list []types.VirtualMachineSnapshotTree, depth int)
	walk = func(list []types.VirtualMachineSnapshotTree, depth int) {
		for _, node := range list {
			out = append(out, SnapshotInfo{
				Name:        node.Name,
				RefID:       node.Snapshot.Value,
				Description: node.Description,
				CreateTime:  node.CreateTime,
				State:       string(node.State),
				IsCurrent:   node.Snapshot.Value == curVal,
				Depth:       depth,
			})
			if len(node.ChildSnapshotList) > 0 {
				walk(node.ChildSnapshotList, depth+1)
			}
		}
	}
	walk(mvm.Snapshot.RootSnapshotList, 0)
	return out, nil
}

// CreateSnapshot creates a new snapshot on a VM.
func (c *Client) CreateSnapshot(ctx context.Context, vmRefID, name, description string, memory, quiesce bool) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("vsphere: snapshot name is required")
	}
	task, err := vm.CreateSnapshot(ctx, name, description, memory, quiesce)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// RevertSnapshot reverts a VM to the specified snapshot reference ID.
func (c *Client) RevertSnapshot(ctx context.Context, vmRefID, snapRefID string) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	task, err := vm.RevertToSnapshot(ctx, snapRefID, false)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// RemoveSnapshot deletes a snapshot (and optionally its children).
func (c *Client) RemoveSnapshot(ctx context.Context, vmRefID, snapRefID string, removeChildren bool) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	task, err := vm.RemoveSnapshot(ctx, snapRefID, removeChildren, nil)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// CloneVM clones a VM into the same folder and resource pool.
func (c *Client) CloneVM(ctx context.Context, vmRefID, newName string, powerOn bool) error {
	raw, err := c.rawClient()
	if err != nil {
		return err
	}
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return errors.New("vsphere: clone target name is required")
	}
	var mvm mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"parent", "resourcePool"}, &mvm); err != nil {
		return err
	}
	if mvm.Parent == nil {
		return errors.New("vsphere: cannot determine parent folder for clone")
	}
	folder := object.NewFolder(raw.Client, *mvm.Parent)
	reloc := types.VirtualMachineRelocateSpec{}
	if mvm.ResourcePool != nil {
		reloc.Pool = mvm.ResourcePool
	}
	spec := types.VirtualMachineCloneSpec{
		Location: reloc,
		PowerOn:  powerOn,
	}
	task, err := vm.Clone(ctx, folder, newName, spec)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// DeleteVM destroys a VM (must be powered off first).
func (c *Client) DeleteVM(ctx context.Context, vmRefID string) error {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return err
	}
	task, err := vm.Destroy(ctx)
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// SetHostMaintenance enters or exits maintenance mode on an ESXi host.
func (c *Client) SetHostMaintenance(ctx context.Context, hostRefID string, enter bool) error {
	raw, err := c.rawClient()
	if err != nil {
		return err
	}
	host := object.NewHostSystem(raw.Client, types.ManagedObjectReference{Type: "HostSystem", Value: strings.TrimSpace(hostRefID)})
	var task *object.Task
	if enter {
		task, err = host.EnterMaintenanceMode(ctx, 30, false, nil)
	} else {
		task, err = host.ExitMaintenanceMode(ctx, 30)
	}
	if err != nil {
		return err
	}
	return task.Wait(ctx)
}

// AcquireWebMKSTicket requests a one-time WebMKS console ticket for a VM.
func (c *Client) AcquireWebMKSTicket(ctx context.Context, vmRefID string) (*WebMKSTicket, error) {
	vm, err := c.vmByRef(vmRefID)
	if err != nil {
		return nil, err
	}
	t, err := vm.AcquireTicket(ctx, "webmks")
	if err != nil {
		return nil, fmt.Errorf("vsphere: acquire webmks ticket: %w", err)
	}
	host := strings.TrimSpace(t.Host)
	if host == "" && c.sdkURL != nil {
		host = c.sdkURL.Hostname()
	}
	port := t.Port
	if port <= 0 {
		port = 443
	}
	wsURL := fmt.Sprintf("wss://%s:%d/ticket/%s", host, port, t.Ticket)
	return &WebMKSTicket{
		Ticket:        t.Ticket,
		Host:          host,
		Port:          port,
		CfgFile:       t.CfgFile,
		SSLThumbprint: t.SslThumbprint,
		WebSocketURL:  wsURL,
	}, nil
}

// DialWebMKSConsole opens a binary WebSocket stream to ESXi/vCenter's WebMKS RFB endpoint,
// enforces TLS 1.2+, verifies ticket.SSLThumbprint when provided, bounds frame size, and ties
// the net.Conn lifetime to Client.Close().
func (c *Client) DialWebMKSConsole(ctx context.Context, ticket *WebMKSTicket) (net.Conn, error) {
	if ticket == nil || ticket.WebSocketURL == "" {
		return nil, errors.New("vsphere: valid WebMKSTicket is required")
	}
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return nil, errors.New("vsphere: client is closed")
	}
	parentStreamCtx := c.streamCtx
	insecure := c.cfg.Insecure
	c.mu.RUnlock()
	if parentStreamCtx == nil {
		parentStreamCtx = context.Background()
	}

	expectedTP := normalizeWebMKSThumbprint(ticket.SSLThumbprint)
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure || expectedTP != "",
	}
	if expectedTP != "" {
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyWebMKSLeafThumbprint(rawCerts, expectedTP)
		}
	}

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	httpClient := &http.Client{
		Transport: tr,
	}

	dialCtx := ctx
	if dialCtx == nil {
		dialCtx = context.Background()
	}
	if _, hasDL := dialCtx.Deadline(); !hasDL {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(dialCtx, 15*time.Second)
		defer cancel()
	}

	wsConn, _, err := websocket.Dial(dialCtx, ticket.WebSocketURL, &websocket.DialOptions{
		HTTPClient:   httpClient,
		Subprotocols: []string{"binary"},
	})
	if err != nil {
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("vsphere: dial webmks websocket: %w", err)
	}
	wsConn.SetReadLimit(maxVSphereWebMKSFrameBytes)
	connCtx, connCancel := context.WithCancel(parentStreamCtx)
	rawConn := websocket.NetConn(connCtx, wsConn, websocket.MessageBinary)
	return &webMKSManagedConn{
		Conn:   rawConn,
		cancel: connCancel,
		tr:     tr,
	}, nil
}

type webMKSManagedConn struct {
	net.Conn
	once   sync.Once
	cancel context.CancelFunc
	tr     *http.Transport
}

func (m *webMKSManagedConn) Close() error {
	err := m.Conn.Close()
	m.once.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
		if m.tr != nil {
			m.tr.CloseIdleConnections()
		}
	})
	return err
}

func normalizeWebMKSThumbprint(tp string) string {
	s := strings.ToLower(strings.TrimSpace(tp))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func verifyWebMKSLeafThumbprint(rawCerts [][]byte, expectedHex string) error {
	if len(rawCerts) == 0 || len(rawCerts[0]) == 0 {
		return errors.New("vsphere: WebMKS server presented no TLS certificate")
	}
	var actualHex string
	switch len(expectedHex) {
	case 40:
		sum := sha1.Sum(rawCerts[0])
		actualHex = hex.EncodeToString(sum[:])
	case 64:
		sum := sha256.Sum256(rawCerts[0])
		actualHex = hex.EncodeToString(sum[:])
	default:
		return fmt.Errorf("vsphere: unsupported WebMKS SSLThumbprint format (%d hex chars)", len(expectedHex))
	}
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		return fmt.Errorf("vsphere: WebMKS SSLThumbprint mismatch (got %s, expected %s)", actualHex, expectedHex)
	}
	return nil
}
