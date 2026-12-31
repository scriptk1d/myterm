// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vsphere

import "time"

// ConnectionConfig describes how to connect to a VMware vCenter Server or ESXi host.
type ConnectionConfig struct {
	Host       string
	Port       int
	Username   string
	Password   string
	Datacenter string
	Insecure   bool
	// RawSDKURL optionally overrides Host/Port with an exact HTTP(S) /sdk endpoint (used in tests).
	RawSDKURL string
}

// AboutInfo summarizes the connected vCenter Server or ESXi host version metadata.
type AboutInfo struct {
	FullName     string
	Version      string
	Build        string
	APIType      string // "VirtualCenter" or "HostAgent"
	InstanceUUID string
}

// DatacenterSummary identifies a vSphere Datacenter.
type DatacenterSummary struct {
	Name  string
	RefID string
}

// HostSummary captures live telemetry and state for an ESXi HostSystem.
type HostSummary struct {
	Name              string
	RefID             string
	Datacenter        string
	ConnectionState   string // "connected", "disconnected", "notResponding"
	PowerState        string // "poweredOn", "poweredOff", "standBy"
	InMaintenanceMode bool
	CPUModel          string
	NumCPUCores       int32
	NumCPUThreads     int32
	CPUMHzTotal       int64
	CPUMHzUsed        int64
	MemTotalMB        int64
	MemUsedMB         int64
	ProductFullName   string
	UptimeSeconds     int64
}

// DatastoreSummary describes a vSphere Datastore.
type DatastoreSummary struct {
	Name          string
	RefID         string
	Datacenter    string
	Type          string // "VMFS", "NFS", "vsan", etc.
	CapacityBytes int64
	FreeBytes     int64
	Accessible    bool
}

// VMSummary captures live telemetry, identity, and resource allocation for a VirtualMachine.
type VMSummary struct {
	Name                  string
	RefID                 string
	UUID                  string
	Datacenter            string
	HostRefID             string
	HostName              string
	PowerState            string // "poweredOn", "poweredOff", "suspended"
	GuestOS               string
	GuestIP               string
	ToolsStatus           string
	NumCPU                int32
	MemoryMB              int32
	CPUUsageMHz           int32
	HostMemUsageMB        int32
	StorageCommittedBytes int64
	Annotation            string
	IsTemplate            bool
	HasSnapshots          bool
}

// Inventory aggregates all vSphere objects returned in a single refresh pass.
type Inventory struct {
	About       AboutInfo
	Datacenters []DatacenterSummary
	Hosts       []HostSummary
	Datastores  []DatastoreSummary
	VMs         []VMSummary
}

// SnapshotInfo represents a flattened node in a VM's snapshot tree.
type SnapshotInfo struct {
	Name        string
	RefID       string
	Description string
	CreateTime  time.Time
	State       string
	IsCurrent   bool
	Depth       int
}

// PowerAction enumerates supported vSphere VM power lifecycle operations.
type PowerAction string

const (
	PowerOn       PowerAction = "powerOn"
	PowerOff      PowerAction = "powerOff"
	ShutdownGuest PowerAction = "shutdownGuest"
	RebootGuest   PowerAction = "rebootGuest"
	Reset         PowerAction = "reset"
	Suspend       PowerAction = "suspend"
)

// VMConfigUpdate carries mutable VM hardware and metadata fields for Reconfigure.
type VMConfigUpdate struct {
	Name       string
	NumCPU     int32
	MemoryMB   int64
	Annotation *string
}

// WebMKSTicket holds the one-time WebMKS console ticket returned by AcquireTicket("webmks").
type WebMKSTicket struct {
	Ticket        string
	Host          string
	Port          int32
	CfgFile       string
	SSLThumbprint string
	WebSocketURL  string
}
