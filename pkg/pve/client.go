// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Client is a high-level Proxmox VE management client backed by a Transport
// (Direct HTTPS, SSH-tunneled HTTPS, or SSH pvesh).
const maxPVEVNCFrameBytes = 32 * 1024 * 1024

type Client struct {
	cfg          ConnectionConfig
	transport    Transport
	streamCtx    context.Context
	streamCancel context.CancelFunc
}

// NewClient constructs a Client selecting HTTPTransport or PVEShellTransport
// according to cfg.AuthMode.
func NewClient(cfg ConnectionConfig) (*Client, error) {
	var tr Transport
	var err error
	if cfg.AuthMode == AuthSSHPvesh {
		tr, err = NewPVEShellTransport(cfg)
	} else {
		tr, err = NewHTTPTransport(cfg)
	}
	if err != nil {
		return nil, err
	}
	streamCtx, streamCancel := context.WithCancel(context.Background())
	return &Client{
		cfg:          cfg,
		transport:    tr,
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
	}, nil
}

// Mode returns the active transport mode ("https", "ssh-tunnel", or "ssh-pvesh").
func (c *Client) Mode() string {
	if c == nil || c.transport == nil {
		return ""
	}
	return c.transport.Mode()
}

// Close cancels active VNC WebSocket streams and releases underlying transport resources.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	if c.streamCancel != nil {
		c.streamCancel()
	}
	if c.transport == nil {
		return nil
	}
	return c.transport.Close()
}

// Version returns the Proxmox VE version metadata (GET /version).
func (c *Client) Version(ctx context.Context) (*VersionInfo, error) {
	var info VersionInfo
	if err := c.transport.Do(ctx, http.MethodGet, "/version", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// ClusterResources returns nodes, QEMU VMs, LXC containers, and storage items
// in a single aggregated API call (GET /cluster/resources).
// filterType may be empty or one of "vm", "storage", "node", "sdn".
func (c *Client) ClusterResources(ctx context.Context, filterType string) ([]ClusterResource, error) {
	var params map[string]string
	if strings.TrimSpace(filterType) != "" {
		params = map[string]string{"type": strings.TrimSpace(filterType)}
	}
	var resources []ClusterResource
	if err := c.transport.Do(ctx, http.MethodGet, "/cluster/resources", params, &resources); err != nil {
		return nil, err
	}
	return resources, nil
}

// NodeStatus returns detailed CPU, memory, kernel, and uptime metrics for a node.
func (c *Client) NodeStatus(ctx context.Context, node string) (*NodeStatus, error) {
	var st NodeStatus
	path := fmt.Sprintf("/nodes/%s/status", url.PathEscape(node))
	if err := c.transport.Do(ctx, http.MethodGet, path, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// NodeRRD fetches historical RRD telemetry for a node (timeframe: "hour", "day", "week", "month", "year").
func (c *Client) NodeRRD(ctx context.Context, node, timeframe string) ([]RRDPoint, error) {
	if strings.TrimSpace(timeframe) == "" {
		timeframe = "hour"
	}
	path := fmt.Sprintf("/nodes/%s/rrddata", url.PathEscape(node))
	var pts []RRDPoint
	if err := c.transport.Do(ctx, http.MethodGet, path, map[string]string{"timeframe": timeframe}, &pts); err != nil {
		return nil, err
	}
	return pts, nil
}

// GuestConfig fetches the configuration of a QEMU VM or LXC container.
func (c *Client) GuestConfig(ctx context.Context, node string, gType GuestType, vmid int) (*GuestConfig, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d/config", url.PathEscape(node), gType, vmid)
	var raw map[string]any
	if err := c.transport.Do(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	cfg := &GuestConfig{Raw: raw}
	if v, ok := raw["name"].(string); ok {
		cfg.Name = v
	}
	if v, ok := raw["hostname"].(string); ok {
		cfg.Hostname = v
	}
	if v, ok := raw["ostype"].(string); ok {
		cfg.OSType = v
	}
	if v, ok := raw["cores"].(float64); ok {
		cfg.Cores = int(v)
	}
	if v, ok := raw["sockets"].(float64); ok {
		cfg.Sockets = int(v)
	}
	if v, ok := raw["memory"].(float64); ok {
		cfg.Memory = int64(v)
	} else if vs, ok := raw["memory"].(string); ok {
		if n, err := strconv.ParseInt(vs, 10, 64); err == nil {
			cfg.Memory = n
		}
	}
	if v, ok := raw["swap"].(float64); ok {
		cfg.Swap = int64(v)
	}
	if v, ok := raw["boot"].(string); ok {
		cfg.Boot = v
	}
	if v, ok := raw["onboot"].(float64); ok {
		cfg.OnBoot = int(v)
	}
	if v, ok := raw["protection"].(float64); ok {
		cfg.Protection = int(v)
	}
	if v, ok := raw["description"].(string); ok {
		cfg.Description = v
	}
	if v, ok := raw["tags"].(string); ok {
		cfg.Tags = v
	}
	if v, ok := raw["agent"].(string); ok {
		cfg.Agent = v
	}
	return cfg, nil
}

// GuestPower issues a power lifecycle action (start/stop/shutdown/reboot/reset/suspend/resume)
// and returns the Proxmox UPID task identifier.
func (c *Client) GuestPower(ctx context.Context, node string, gType GuestType, vmid int, action PowerAction) (string, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d/status/%s", url.PathEscape(node), gType, vmid, action)
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, nil, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// Snapshots lists all snapshots for a QEMU VM or LXC container.
func (c *Client) Snapshots(ctx context.Context, node string, gType GuestType, vmid int) ([]Snapshot, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot", url.PathEscape(node), gType, vmid)
	var snaps []Snapshot
	if err := c.transport.Do(ctx, http.MethodGet, path, nil, &snaps); err != nil {
		return nil, err
	}
	return snaps, nil
}

// CreateSnapshot creates a new snapshot and returns its UPID.
func (c *Client) CreateSnapshot(ctx context.Context, node string, gType GuestType, vmid int, name, desc string, includeRAM bool) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", errors.New("pve: snapshot name is required")
	}
	params := map[string]string{
		"snapname": strings.TrimSpace(name),
	}
	if strings.TrimSpace(desc) != "" {
		params["description"] = strings.TrimSpace(desc)
	}
	if gType == GuestQEMU && includeRAM {
		params["vmstate"] = "1"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot", url.PathEscape(node), gType, vmid)
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, params, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// RollbackSnapshot rolls a guest back to an existing snapshot and returns its UPID.
func (c *Client) RollbackSnapshot(ctx context.Context, node string, gType GuestType, vmid int, name string) (string, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot/%s/rollback", url.PathEscape(node), gType, vmid, url.PathEscape(name))
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, nil, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DeleteSnapshot deletes a guest snapshot and returns its UPID.
func (c *Client) DeleteSnapshot(ctx context.Context, node string, gType GuestType, vmid int, name string) (string, error) {
	path := fmt.Sprintf("/nodes/%s/%s/%d/snapshot/%s", url.PathEscape(node), gType, vmid, url.PathEscape(name))
	var upid string
	if err := c.transport.Do(ctx, http.MethodDelete, path, nil, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// StorageContent lists volumes (ISOs, container templates, backups, disks) in a node's storage.
func (c *Client) StorageContent(ctx context.Context, node, storage, contentFilter string) ([]StorageContent, error) {
	var params map[string]string
	if strings.TrimSpace(contentFilter) != "" {
		params = map[string]string{"content": strings.TrimSpace(contentFilter)}
	}
	path := fmt.Sprintf("/nodes/%s/storage/%s/content", url.PathEscape(node), url.PathEscape(storage))
	var items []StorageContent
	if err := c.transport.Do(ctx, http.MethodGet, path, params, &items); err != nil {
		return nil, err
	}
	return items, nil
}

// NodeTasks lists recent tasks on a node.
func (c *Client) NodeTasks(ctx context.Context, node string, limit int) ([]TaskSummary, error) {
	params := map[string]string{}
	if limit > 0 {
		params["limit"] = strconv.Itoa(limit)
	}
	path := fmt.Sprintf("/nodes/%s/tasks", url.PathEscape(node))
	var tasks []TaskSummary
	if err := c.transport.Do(ctx, http.MethodGet, path, params, &tasks); err != nil {
		return nil, err
	}
	return tasks, nil
}

// TaskStatus returns the execution state of a specific UPID task.
func (c *Client) TaskStatus(ctx context.Context, node, upid string) (*TaskStatus, error) {
	path := fmt.Sprintf("/nodes/%s/tasks/%s/status", url.PathEscape(node), url.PathEscape(upid))
	var st TaskStatus
	if err := c.transport.Do(ctx, http.MethodGet, path, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// TaskLog fetches log lines for a UPID task.
func (c *Client) TaskLog(ctx context.Context, node, upid string, start, limit int) ([]TaskLogLine, error) {
	params := map[string]string{}
	if start > 0 {
		params["start"] = strconv.Itoa(start)
	}
	if limit > 0 {
		params["limit"] = strconv.Itoa(limit)
	}
	path := fmt.Sprintf("/nodes/%s/tasks/%s/log", url.PathEscape(node), url.PathEscape(upid))
	var lines []TaskLogLine
	if err := c.transport.Do(ctx, http.MethodGet, path, params, &lines); err != nil {
		return nil, err
	}
	return lines, nil
}

// WaitTask polls a UPID task until its status becomes "stopped" or ctx expires.
func (c *Client) WaitTask(ctx context.Context, node, upid string, pollInterval time.Duration) (*TaskStatus, error) {
	if pollInterval <= 0 {
		pollInterval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		st, err := c.TaskStatus(ctx, node, upid)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(st.Status, "stopped") {
			if st.ExitStatus != "" && !strings.EqualFold(st.ExitStatus, "OK") {
				return st, fmt.Errorf("pve: task %s failed: %s", upid, st.ExitStatus)
			}
			return st, nil
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-ticker.C:
		}
	}
}

// CreateVNCProxy allocates a VNC proxy ticket and port for a QEMU VM or LXC container.
func (c *Client) CreateVNCProxy(ctx context.Context, node string, gType GuestType, vmid int, useWebSocket bool) (*VNCProxyTicket, error) {
	params := map[string]string{}
	if useWebSocket {
		params["websocket"] = "1"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/vncproxy", url.PathEscape(node), gType, vmid)
	var ticket VNCProxyTicket
	if err := c.transport.Do(ctx, http.MethodPost, path, params, &ticket); err != nil {
		return nil, err
	}
	return &ticket, nil
}

// CreateTermProxy allocates a terminal proxy ticket for a node shell (vmid == 0)
// or a guest serial/container terminal (vmid > 0).
func (c *Client) CreateTermProxy(ctx context.Context, node string, gType GuestType, vmid int) (*TermProxyTicket, error) {
	var path string
	if vmid <= 0 {
		path = fmt.Sprintf("/nodes/%s/termproxy", url.PathEscape(node))
	} else {
		path = fmt.Sprintf("/nodes/%s/%s/%d/termproxy", url.PathEscape(node), gType, vmid)
	}
	var ticket TermProxyTicket
	if err := c.transport.Do(ctx, http.MethodPost, path, nil, &ticket); err != nil {
		return nil, err
	}
	return &ticket, nil
}

// DialVNCWebSocket opens a binary WebSocket stream to PVE's vncwebsocket endpoint
// and wraps it as a standard net.Conn suitable for pkg/remotedesk.DialVNC.
func (c *Client) DialVNCWebSocket(ctx context.Context, node string, gType GuestType, vmid int, ticket *VNCProxyTicket) (net.Conn, error) {
	if ticket == nil || ticket.Port == "" || ticket.Ticket == "" {
		return nil, errors.New("pve: valid VNCProxyTicket is required")
	}
	httpTr, ok := c.transport.(*HTTPTransport)
	if !ok {
		return nil, errors.New("pve: VNC WebSocket requires HTTPS or SSH-tunnel transport")
	}
	headers, err := httpTr.AuthHeaders(ctx)
	if err != nil {
		return nil, err
	}

	wsScheme := "wss"
	if c.cfg.EffectiveScheme() == "http" {
		wsScheme = "ws"
	}
	wsURL := fmt.Sprintf("%s://%s:%d/api2/json/nodes/%s/%s/%d/vncwebsocket?port=%s&vncticket=%s",
		wsScheme,
		formatHostForURL(c.cfg.Host),
		c.cfg.EffectivePort(),
		url.PathEscape(node),
		gType,
		vmid,
		url.QueryEscape(ticket.Port),
		url.QueryEscape(ticket.Ticket),
	)

	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: httpTr.HTTPClient(),
		HTTPHeader: headers,
	})
	if err != nil {
		return nil, fmt.Errorf("pve: dial vncwebsocket: %w", err)
	}
	wsConn.SetReadLimit(maxPVEVNCFrameBytes)
	parentCtx := c.streamCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	connCtx, connCancel := context.WithCancel(parentCtx)
	rawConn := websocket.NetConn(connCtx, wsConn, websocket.MessageBinary)
	return &pveManagedWSConn{Conn: rawConn, cancel: connCancel}, nil
}

// NodeServices lists Proxmox and system services on a node (GET /nodes/{node}/services).
func (c *Client) NodeServices(ctx context.Context, node string) ([]NodeService, error) {
	path := fmt.Sprintf("/nodes/%s/services", url.PathEscape(node))
	var svcs []NodeService
	if err := c.transport.Do(ctx, http.MethodGet, path, nil, &svcs); err != nil {
		return nil, err
	}
	return svcs, nil
}

// NodeServiceAction starts, stops, restarts, or reloads a node service and returns its UPID.
func (c *Client) NodeServiceAction(ctx context.Context, node, service, action string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start", "stop", "restart", "reload":
	default:
		return "", fmt.Errorf("pve: unsupported service action %q", action)
	}
	path := fmt.Sprintf("/nodes/%s/services/%s/%s", url.PathEscape(node), url.PathEscape(service), strings.ToLower(strings.TrimSpace(action)))
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, nil, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// NodePower issues a node-level reboot or shutdown command (POST /nodes/{node}/status).
func (c *Client) NodePower(ctx context.Context, node, command string) error {
	cmd := strings.ToLower(strings.TrimSpace(command))
	if cmd != "reboot" && cmd != "shutdown" {
		return fmt.Errorf("pve: unsupported node power command %q", command)
	}
	path := fmt.Sprintf("/nodes/%s/status", url.PathEscape(node))
	return c.transport.Do(ctx, http.MethodPost, path, map[string]string{"command": cmd}, nil)
}

// UpdateGuestConfig modifies QEMU VM or LXC container settings (PUT /nodes/{node}/{type}/{vmid}/config).
func (c *Client) UpdateGuestConfig(ctx context.Context, node string, gType GuestType, vmid int, params map[string]string) error {
	if len(params) == 0 {
		return errors.New("pve: no config parameters provided")
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/config", url.PathEscape(node), gType, vmid)
	return c.transport.Do(ctx, http.MethodPut, path, params, nil)
}

// CloneGuest clones an existing QEMU VM or LXC container to newID and returns the task UPID.
func (c *Client) CloneGuest(ctx context.Context, node string, gType GuestType, vmid, newID int, name string, full bool) (string, error) {
	if newID < 100 {
		return "", errors.New("pve: target newid must be >= 100")
	}
	params := map[string]string{
		"newid": strconv.Itoa(newID),
	}
	if n := strings.TrimSpace(name); n != "" {
		if gType == GuestLXC {
			params["hostname"] = n
		} else {
			params["name"] = n
		}
	}
	if full {
		params["full"] = "1"
	} else {
		params["full"] = "0"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/clone", url.PathEscape(node), gType, vmid)
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, params, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// MigrateGuest migrates a QEMU VM or LXC container to targetNode and returns the task UPID.
func (c *Client) MigrateGuest(ctx context.Context, node string, gType GuestType, vmid int, targetNode string, online bool) (string, error) {
	target := strings.TrimSpace(targetNode)
	if target == "" {
		return "", errors.New("pve: target node is required for migration")
	}
	params := map[string]string{
		"target": target,
	}
	if online {
		params["online"] = "1"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/migrate", url.PathEscape(node), gType, vmid)
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, params, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DeleteGuest permanently destroys a stopped QEMU VM or LXC container and returns its UPID.
func (c *Client) DeleteGuest(ctx context.Context, node string, gType GuestType, vmid int, purge bool) (string, error) {
	params := map[string]string{}
	if purge {
		params["purge"] = "1"
		params["destroy-unreferenced-disks"] = "1"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(node), gType, vmid)
	var upid string
	if err := c.transport.Do(ctx, http.MethodDelete, path, params, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// BackupGuest triggers a vzdump backup task for vmid on node and returns the UPID.
func (c *Client) BackupGuest(ctx context.Context, node string, vmid int, storage, mode, compress string) (string, error) {
	if strings.TrimSpace(storage) == "" {
		return "", errors.New("pve: backup storage is required")
	}
	if strings.TrimSpace(mode) == "" {
		mode = "snapshot"
	}
	if strings.TrimSpace(compress) == "" {
		compress = "zstd"
	}
	params := map[string]string{
		"vmid":     strconv.Itoa(vmid),
		"storage":  strings.TrimSpace(storage),
		"mode":     strings.TrimSpace(mode),
		"compress": strings.TrimSpace(compress),
	}
	path := fmt.Sprintf("/nodes/%s/vzdump", url.PathEscape(node))
	var upid string
	if err := c.transport.Do(ctx, http.MethodPost, path, params, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// DeleteStorageVolume deletes a volume (ISO, template, backup, disk) from node storage.
func (c *Client) DeleteStorageVolume(ctx context.Context, node, storage, volid string) (string, error) {
	if strings.TrimSpace(volid) == "" {
		return "", errors.New("pve: volume ID is required")
	}
	path := fmt.Sprintf("/nodes/%s/storage/%s/content/%s", url.PathEscape(node), url.PathEscape(storage), url.PathEscape(volid))
	var upid string
	if err := c.transport.Do(ctx, http.MethodDelete, path, nil, &upid); err != nil {
		return "", err
	}
	return upid, nil
}

// GuestRRD fetches historical RRD telemetry for a QEMU VM or LXC container.
func (c *Client) GuestRRD(ctx context.Context, node string, gType GuestType, vmid int, timeframe string) ([]RRDPoint, error) {
	if strings.TrimSpace(timeframe) == "" {
		timeframe = "hour"
	}
	path := fmt.Sprintf("/nodes/%s/%s/%d/rrddata", url.PathEscape(node), gType, vmid)
	var pts []RRDPoint
	if err := c.transport.Do(ctx, http.MethodGet, path, map[string]string{"timeframe": timeframe}, &pts); err != nil {
		return nil, err
	}
	return pts, nil
}

// NextVMID fetches the next available VMID in the cluster (GET /cluster/nextid).
func (c *Client) NextVMID(ctx context.Context) (int, error) {
	var raw any
	if err := c.transport.Do(ctx, http.MethodGet, "/cluster/nextid", nil, &raw); err != nil {
		return 0, err
	}
	switch v := raw.(type) {
	case float64:
		return int(v), nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("pve: invalid nextid %q: %w", v, err)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("pve: unexpected nextid response %T", raw)
	}
}

type pveManagedWSConn struct {
	net.Conn
	once   sync.Once
	cancel context.CancelFunc
}

func (m *pveManagedWSConn) Close() error {
	err := m.Conn.Close()
	m.once.Do(func() {
		if m.cancel != nil {
			m.cancel()
		}
	})
	return err
}
