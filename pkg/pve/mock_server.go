// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// MockServer is an in-memory HTTPS Proxmox VE API server used for unit tests
// and live GUI verification without requiring an external PVE cluster.
type MockServer struct {
	Server *httptest.Server

	mu          sync.Mutex
	tokenID     string
	tokenSecret string
	username    string
	password    string
	validTicket string
	validCSRF   string

	resources []ClusterResource
	snapshots map[string][]Snapshot
	tasks     []TaskSummary
	storage   map[string][]StorageContent
	nextTask  int
}

// NewMockServer starts a self-signed TLS mock Proxmox VE API server populated
// with a realistic 2-node cluster, QEMU VMs, LXC containers, snapshots, and storage.
func NewMockServer() *MockServer {
	now := time.Now().Unix()
	m := &MockServer{
		tokenID:     "root@pam!myterm",
		tokenSecret: "mock-secret-uuid-1234",
		username:    "root@pam",
		password:    "pvepass",
		validTicket: "PVE:root@pam:MOCKTICKET",
		validCSRF:   "MOCKCSRFTOKEN123456",
		resources: []ClusterResource{
			{
				ID: "node/pve-node1", Type: "node", Node: "pve-node1", Status: "online",
				CPU: 0.24, MaxCPU: 16, Mem: 22 << 30, MaxMem: 64 << 30,
				Disk: 180 << 30, MaxDisk: 500 << 30, Uptime: 1425600,
			},
			{
				ID: "node/pve-node2", Type: "node", Node: "pve-node2", Status: "online",
				CPU: 0.11, MaxCPU: 8, Mem: 10 << 30, MaxMem: 32 << 30,
				Disk: 95 << 30, MaxDisk: 500 << 30, Uptime: 864200,
			},
			{
				ID: "qemu/100", Type: "qemu", Node: "pve-node1", VMID: 100, Name: "ubuntu-2404-prod",
				Status: "running", CPU: 0.18, MaxCPU: 4, Mem: 4200 << 20, MaxMem: 8192 << 20,
				Disk: 24 << 30, MaxDisk: 80 << 30, Uptime: 432100, Tags: "prod;web",
			},
			{
				ID: "qemu/101", Type: "qemu", Node: "pve-node1", VMID: 101, Name: "win11-dev-box",
				Status: "stopped", CPU: 0, MaxCPU: 6, Mem: 0, MaxMem: 16384 << 20,
				Disk: 62 << 30, MaxDisk: 120 << 30, Uptime: 0, Tags: "dev;windows",
			},
			{
				ID: "lxc/200", Type: "lxc", Node: "pve-node1", VMID: 200, Name: "nginx-edge-proxy",
				Status: "running", CPU: 0.04, MaxCPU: 2, Mem: 384 << 20, MaxMem: 2048 << 20,
				Disk: 2 << 30, MaxDisk: 16 << 30, Uptime: 912300, Tags: "edge;lxc",
			},
			{
				ID: "lxc/201", Type: "lxc", Node: "pve-node2", VMID: 201, Name: "redis-cache-01",
				Status: "running", CPU: 0.06, MaxCPU: 2, Mem: 1024 << 20, MaxMem: 4096 << 20,
				Disk: 1 << 30, MaxDisk: 16 << 30, Uptime: 610200, Tags: "cache;lxc",
			},
			{
				ID: "storage/pve-node1/local", Type: "storage", Node: "pve-node1", Storage: "local",
				Status: "available", PluginType: "dir", Content: "iso,vztmpl,backup",
				Disk: 48 << 30, MaxDisk: 200 << 30,
			},
			{
				ID: "storage/pve-node1/local-lvm", Type: "storage", Node: "pve-node1", Storage: "local-lvm",
				Status: "available", PluginType: "lvmthin", Content: "images,rootdir",
				Disk: 210 << 30, MaxDisk: 900 << 30,
			},
		},
		snapshots: map[string][]Snapshot{
			"pve-node1/qemu/100": {
				{Name: "pre-upgrade", Description: "Before kernel 6.8 update", SnapTime: now - 86400, VMState: 1},
				{Name: "current", Description: "You are here!", Parent: "pre-upgrade"},
			},
			"pve-node1/lxc/200": {
				{Name: "clean-config", Description: "Initial reverse proxy rules", SnapTime: now - 172800},
				{Name: "current", Description: "You are here!", Parent: "clean-config"},
			},
		},
		storage: map[string][]StorageContent{
			"pve-node1/local": {
				{VolID: "local:iso/ubuntu-24.04.2-live-server-amd64.iso", Format: "iso", Size: 2748779069, Content: "iso", CTime: now - 360000},
				{VolID: "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", Format: "tzst", Size: 134217728, Content: "vztmpl", CTime: now - 420000},
				{VolID: "local:backup/vzdump-qemu-100-2026_12_30.vma.zst", Format: "vma.zst", Size: 3928412160, Content: "backup", VMID: 100, CTime: now - 43200},
			},
		},
		tasks: []TaskSummary{
			{
				UPID: "UPID:pve-node1:00001A2B:00123456:67720001:qmstart:100:root@pam:",
				Node: "pve-node1", Type: "qmstart", ID: "100", User: "root@pam",
				Status: "OK", StartTime: now - 3600, EndTime: now - 3596,
			},
			{
				UPID: "UPID:pve-node1:00001B9C:00123490:67720110:vzdump:100:root@pam:",
				Node: "pve-node1", Type: "vzdump", ID: "100", User: "root@pam",
				Status: "OK", StartTime: now - 43200, EndTime: now - 43120,
			},
		},
	}

	m.Server = httptest.NewTLSServer(http.HandlerFunc(m.handleHTTP))
	return m
}

// Close shuts down the mock server.


// SeedResource appends or updates a ClusterResource in the mock cluster for testing large inventories.
func (m *MockServer) SeedResource(res ClusterResource) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.resources {
		if m.resources[i].ID == res.ID {
			m.resources[i] = res
			return
		}
	}
	m.resources = append(m.resources, res)
}

// SetGuestTelemetry mutates a mock guest's live status and CPU/RAM telemetry to test background auto-refresh.
func (m *MockServer) SetGuestTelemetry(id, status string, cpu float64, mem int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.resources {
		if m.resources[i].ID == id {
			if status != "" {
				m.resources[i].Status = status
			}
			m.resources[i].CPU = cpu
			if mem > 0 {
				m.resources[i].Mem = mem
			}
			break
		}
	}
}

func (m *MockServer) Close() {
	if m != nil && m.Server != nil {
		m.Server.Close()
	}
}

// HostPort returns the host and port of the running mock server.
func (m *MockServer) HostPort() (string, int) {
	u, _ := url.Parse(m.Server.URL)
	p, _ := strconv.Atoi(u.Port())
	return u.Hostname(), p
}

// FingerprintSHA256 returns the uppercase hex SHA-256 fingerprint of the mock TLS certificate.
func (m *MockServer) FingerprintSHA256() string {
	cert := m.Server.Certificate()
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// TokenConfig returns a ready-to-use API Token ConnectionConfig with pinned TLS fingerprint.
func (m *MockServer) TokenConfig() ConnectionConfig {
	host, port := m.HostPort()
	return ConnectionConfig{
		Host:                    host,
		Port:                    port,
		Scheme:                  "https",
		AuthMode:                AuthAPIToken,
		TokenID:                 m.tokenID,
		TokenSecret:             m.tokenSecret,
		PinnedFingerprintSHA256: m.FingerprintSHA256(),
	}
}

// PasswordConfig returns a ready-to-use Ticket/Password ConnectionConfig.
func (m *MockServer) PasswordConfig() ConnectionConfig {
	host, port := m.HostPort()
	return ConnectionConfig{
		Host:                    host,
		Port:                    port,
		Scheme:                  "https",
		AuthMode:                AuthPassword,
		Username:                m.username,
		Password:                m.password,
		PinnedFingerprintSHA256: m.FingerprintSHA256(),
	}
}

func (m *MockServer) checkAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if auth == fmt.Sprintf("PVEAPIToken=%s=%s", m.tokenID, m.tokenSecret) {
		return true
	}
	if ck, err := r.Cookie("PVEAuthCookie"); err == nil && ck.Value == m.validTicket {
		if r.Method == http.MethodGet {
			return true
		}
		return r.Header.Get("CSRFPreventionToken") == m.validCSRF
	}
	return false
}

func writePVEJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (m *MockServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	const prefix = "/api2/json"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, prefix)

	if path == "/access/ticket" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		if r.FormValue("username") == m.username && r.FormValue("password") == m.password {
			writePVEJSON(w, http.StatusOK, map[string]string{
				"ticket":              m.validTicket,
				"CSRFPreventionToken": m.validCSRF,
				"username":            m.username,
			})
			return
		}
		writePVEJSON(w, http.StatusUnauthorized, nil)
		return
	}

	if !m.checkAuth(r) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "authentication failure"})
		return
	}

	switch {
	case path == "/version" && r.Method == http.MethodGet:
		writePVEJSON(w, http.StatusOK, VersionInfo{Version: "8.3.2", Release: "8.3", RepoID: "mock832"})
		return

	case path == "/cluster/nextid" && r.Method == http.MethodGet:
		writePVEJSON(w, http.StatusOK, "105")
		return

	case path == "/cluster/resources" && r.Method == http.MethodGet:
		filter := r.URL.Query().Get("type")
		m.mu.Lock()
		var out []ClusterResource
		for _, res := range m.resources {
			if filter == "" ||
				(filter == "vm" && res.IsGuest()) ||
				res.Type == filter {
				out = append(out, res)
			}
		}
		m.mu.Unlock()
		writePVEJSON(w, http.StatusOK, out)
		return
	}

	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "nodes" {
		http.NotFound(w, r)
		return
	}
	node := parts[1]

	// /nodes/{node}/status
	if len(parts) == 3 && parts[2] == "status" && r.Method == http.MethodGet {
		writePVEJSON(w, http.StatusOK, NodeStatus{
			CPU:           0.24,
			Uptime:        1425600,
			PVEVersion:    "pve-manager/8.3.2/3e76eec21c4a14a7",
			KernelVersion: "Linux 6.8.12-5-pve #1 SMP PREEMPT_DYNAMIC",
			LoadAvg:       []string{"0.42", "0.38", "0.31"},
			CPUInfo:       NodeCPUInfo{CPUs: 16, Cores: 8, Sockets: 1, Model: "AMD EPYC 7313P 16-Core Processor"},
			Memory:        NodeMemoryInfo{Total: 64 << 30, Used: 22 << 30, Free: 42 << 30},
			RootFS:        NodeMemoryInfo{Total: 500 << 30, Used: 180 << 30, Free: 320 << 30},
		})
		return
	}

	// POST /nodes/{node}/status (reboot / shutdown)
	if len(parts) == 3 && parts[2] == "status" && r.Method == http.MethodPost {
		writePVEJSON(w, http.StatusOK, nil)
		return
	}

	// /nodes/{node}/services
	if len(parts) == 3 && parts[2] == "services" && r.Method == http.MethodGet {
		writePVEJSON(w, http.StatusOK, []NodeService{
			{Service: "pveproxy", Name: "pveproxy", Desc: "PVE API Proxy Server", State: "running", ActiveState: "active", UnitState: "enabled"},
			{Service: "pvedaemon", Name: "pvedaemon", Desc: "PVE API Daemon", State: "running", ActiveState: "active", UnitState: "enabled"},
			{Service: "pvestatd", Name: "pvestatd", Desc: "PVE Status Daemon", State: "running", ActiveState: "active", UnitState: "enabled"},
			{Service: "sshd", Name: "sshd", Desc: "OpenBSD Secure Shell server", State: "running", ActiveState: "active", UnitState: "enabled"},
		})
		return
	}
	if len(parts) == 5 && parts[2] == "services" && r.Method == http.MethodPost {
		upid := fmt.Sprintf("UPID:%s:00003001:00000001:65E00001:srv%s:%s:root@pam:", node, parts[4], parts[3])
		writePVEJSON(w, http.StatusOK, upid)
		return
	}

	// POST /nodes/{node}/vzdump
	if len(parts) == 3 && parts[2] == "vzdump" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		upid := fmt.Sprintf("UPID:%s:00004001:00000001:65E00001:vzdump:%s:root@pam:", node, r.FormValue("vmid"))
		writePVEJSON(w, http.StatusOK, upid)
		return
	}

	// DELETE /nodes/{node}/storage/{storage}/content/{volid}
	if len(parts) >= 6 && parts[2] == "storage" && parts[4] == "content" && r.Method == http.MethodDelete {
		upid := fmt.Sprintf("UPID:%s:00004002:00000001:65E00001:imgdel:%s:root@pam:", node, parts[3])
		writePVEJSON(w, http.StatusOK, upid)
		return
	}

	// /nodes/{node}/tasks
	if len(parts) == 3 && parts[2] == "tasks" && r.Method == http.MethodGet {
		m.mu.Lock()
		tasks := append([]TaskSummary(nil), m.tasks...)
		m.mu.Unlock()
		writePVEJSON(w, http.StatusOK, tasks)
		return
	}

	// /nodes/{node}/tasks/{upid}/status or /log
	if len(parts) == 5 && parts[2] == "tasks" && r.Method == http.MethodGet {
		upid := parts[3]
		if parts[4] == "status" {
			writePVEJSON(w, http.StatusOK, TaskStatus{
				UPID: upid, Node: node, Status: "stopped", ExitStatus: "OK", PID: 4210,
			})
			return
		}
		if parts[4] == "log" {
			writePVEJSON(w, http.StatusOK, []TaskLogLine{
				{N: 1, T: "Starting task " + upid},
				{N: 2, T: "TASK OK"},
			})
			return
		}
	}

	// /nodes/{node}/storage/{storage}/content
	if len(parts) == 5 && parts[2] == "storage" && parts[4] == "content" && r.Method == http.MethodGet {
		key := node + "/" + parts[3]
		m.mu.Lock()
		items := append([]StorageContent(nil), m.storage[key]...)
		m.mu.Unlock()
		writePVEJSON(w, http.StatusOK, items)
		return
	}

	// DELETE /nodes/{node}/{qemu|lxc}/{vmid}
	if len(parts) == 4 && (parts[2] == "qemu" || parts[2] == "lxc") && r.Method == http.MethodDelete {
		upid := fmt.Sprintf("UPID:%s:00005001:00000001:65E00001:qmdestroy:%s:root@pam:", node, parts[3])
		writePVEJSON(w, http.StatusOK, upid)
		return
	}

	// /nodes/{node}/{qemu|lxc}/{vmid}/...
	if len(parts) >= 5 && (parts[2] == "qemu" || parts[2] == "lxc") {
		gType := parts[2]
		vmid, err := strconv.Atoi(parts[3])
		if err != nil {
			http.NotFound(w, r)
			return
		}
		sub := parts[4]

		if sub == "clone" && r.Method == http.MethodPost {
			upid := fmt.Sprintf("UPID:%s:00005002:00000001:65E00001:qmclone:%d:root@pam:", node, vmid)
			writePVEJSON(w, http.StatusOK, upid)
			return
		}
		if sub == "migrate" && r.Method == http.MethodPost {
			upid := fmt.Sprintf("UPID:%s:00005003:00000001:65E00001:qmigrate:%d:root@pam:", node, vmid)
			writePVEJSON(w, http.StatusOK, upid)
			return
		}
		if sub == "config" && r.Method == http.MethodPut {
			_ = r.ParseForm()
			m.mu.Lock()
			for i := range m.resources {
				if m.resources[i].VMID == vmid {
					if n := r.FormValue("name"); n != "" {
						m.resources[i].Name = n
					}
					if h := r.FormValue("hostname"); h != "" {
						m.resources[i].Name = h
					}
					if t := r.FormValue("tags"); t != "" {
						m.resources[i].Tags = t
					}
				}
			}
			m.mu.Unlock()
			writePVEJSON(w, http.StatusOK, nil)
			return
		}
		if sub == "config" && r.Method == http.MethodGet {
			writePVEJSON(w, http.StatusOK, map[string]any{
				"name":        fmt.Sprintf("guest-%d", vmid),
				"ostype":      "l26",
				"cores":       4,
				"sockets":     1,
				"memory":      8192,
				"onboot":      1,
				"description": "Managed by myterm PVE Studio",
			})
			return
		}

		if sub == "status" && len(parts) == 6 && r.Method == http.MethodPost {
			action := PowerAction(parts[5])
			upid := m.applyPowerAction(node, gType, vmid, action)
			writePVEJSON(w, http.StatusOK, upid)
			return
		}

		if sub == "snapshot" {
			key := fmt.Sprintf("%s/%s/%d", node, gType, vmid)
			if len(parts) == 5 && r.Method == http.MethodGet {
				m.mu.Lock()
				snaps := append([]Snapshot(nil), m.snapshots[key]...)
				m.mu.Unlock()
				writePVEJSON(w, http.StatusOK, snaps)
				return
			}
			if len(parts) == 5 && r.Method == http.MethodPost {
				_ = r.ParseForm()
				name := r.FormValue("snapname")
				desc := r.FormValue("description")
				m.mu.Lock()
				m.snapshots[key] = append([]Snapshot{{
					Name: name, Description: desc, SnapTime: time.Now().Unix(),
				}}, m.snapshots[key]...)
				upid := m.recordTaskLocked(node, "qmsnapshot", strconv.Itoa(vmid))
				m.mu.Unlock()
				writePVEJSON(w, http.StatusOK, upid)
				return
			}
			if len(parts) == 7 && parts[6] == "rollback" && r.Method == http.MethodPost {
				m.mu.Lock()
				upid := m.recordTaskLocked(node, "qmrollback", strconv.Itoa(vmid))
				m.mu.Unlock()
				writePVEJSON(w, http.StatusOK, upid)
				return
			}
			if len(parts) == 6 && r.Method == http.MethodDelete {
				snapName := parts[5]
				m.mu.Lock()
				var filtered []Snapshot
				for _, s := range m.snapshots[key] {
					if s.Name != snapName {
						filtered = append(filtered, s)
					}
				}
				m.snapshots[key] = filtered
				upid := m.recordTaskLocked(node, "qmdelsnapshot", strconv.Itoa(vmid))
				m.mu.Unlock()
				writePVEJSON(w, http.StatusOK, upid)
				return
			}
		}

		if sub == "vncproxy" && r.Method == http.MethodPost {
			writePVEJSON(w, http.StatusOK, VNCProxyTicket{
				Ticket: "PVEVNC:MOCKTICKET",
				Port:   "5900",
				User:   m.username,
				UPID:   "UPID:pve-node1:00002222:00123500:67720200:vncproxy:" + strconv.Itoa(vmid) + ":root@pam:",
			})
			return
		}

		if sub == "termproxy" && r.Method == http.MethodPost {
			writePVEJSON(w, http.StatusOK, TermProxyTicket{
				Ticket: "PVETERM:MOCKTICKET",
				Port:   "5901",
				User:   m.username,
				UPID:   "UPID:pve-node1:00002223:00123501:67720201:termproxy:" + strconv.Itoa(vmid) + ":root@pam:",
			})
			return
		}

		if sub == "vncwebsocket" && r.Method == http.MethodGet {
			wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			defer wsConn.Close(websocket.StatusNormalClosure, "done")
			// Send RFB 3.8 greeting banner so tests can verify binary VNC streaming.
			_ = wsConn.Write(r.Context(), websocket.MessageBinary, []byte("RFB 003.008\n"))
			_, _, _ = wsConn.Read(r.Context())
			return
		}
	}

	http.NotFound(w, r)
}

func (m *MockServer) applyPowerAction(node, gType string, vmid int, action PowerAction) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.resources {
		if m.resources[i].Type == gType && m.resources[i].VMID == vmid {
			switch action {
			case PowerStart, PowerResume, PowerReboot, PowerReset:
				m.resources[i].Status = "running"
				if m.resources[i].Uptime == 0 {
					m.resources[i].Uptime = 10
				}
			case PowerStop, PowerShutdown:
				m.resources[i].Status = "stopped"
				m.resources[i].CPU = 0
				m.resources[i].Mem = 0
				m.resources[i].Uptime = 0
			case PowerSuspend:
				m.resources[i].Status = "paused"
			}
		}
	}
	return m.recordTaskLocked(node, "qm"+string(action), strconv.Itoa(vmid))
}

func (m *MockServer) recordTaskLocked(node, taskType, id string) string {
	m.nextTask++
	now := time.Now().Unix()
	upid := fmt.Sprintf("UPID:%s:%08X:00123500:%08X:%s:%s:root@pam:", node, m.nextTask, now, taskType, id)
	m.tasks = append([]TaskSummary{{
		UPID: upid, Node: node, Type: taskType, ID: id, User: "root@pam",
		Status: "OK", StartTime: now, EndTime: now,
	}}, m.tasks...)
	return upid
}
