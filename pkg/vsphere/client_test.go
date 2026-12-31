// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vsphere

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi/simulator"
)

func TestParseAndFormatURI(t *testing.T) {
	p, err := ParseURI("vsphere://administrator@vsphere.local:S3cr3t@10.0.0.20:443?datacenter=DC0&insecure=1")
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if p.Scheme != "vsphere" || p.Host != "10.0.0.20" || p.Port != 443 || p.Username != "administrator@vsphere.local" || p.Password != "S3cr3t" || p.Datacenter != "DC0" || !p.Insecure {
		t.Fatalf("unexpected ParsedURI: %+v", p)
	}
	redacted := FormatURI(p, true)
	if redacted == "" || redacted == FormatURI(p, false) {
		t.Fatalf("expected redacted URI to mask password, got %q", redacted)
	}

	esxi, err := ParseURI("esxi://root:pw@192.168.1.99")
	if err != nil {
		t.Fatalf("ParseURI(esxi): %v", err)
	}
	if esxi.Scheme != "esxi" || esxi.Port != 443 || esxi.Username != "root" {
		t.Fatalf("unexpected esxi ParsedURI: %+v", esxi)
	}
}

func TestVSphereClientEndToEndWithVCSim(t *testing.T) {
	model := simulator.VPX()
	defer model.Remove()
	if err := model.Create(); err != nil {
		t.Fatalf("vcsim model.Create: %v", err)
	}
	srv := model.Service.NewServer()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cli, err := Connect(ctx, ConnectionConfig{
		RawSDKURL: srv.URL.String(),
		Username:  "user",
		Password:  "pass",
		Insecure:  true,
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer cli.Close(ctx)

	about := cli.About()
	if about.APIType == "" || about.FullName == "" {
		t.Fatalf("expected non-empty AboutInfo, got %+v", about)
	}

	inv, err := cli.Inventory(ctx)
	if err != nil {
		t.Fatalf("Inventory: %v", err)
	}
	if len(inv.Datacenters) == 0 || len(inv.Hosts) == 0 || len(inv.Datastores) == 0 || len(inv.VMs) == 0 {
		t.Fatalf("expected populated vcsim inventory, got dc=%d hosts=%d ds=%d vms=%d",
			len(inv.Datacenters), len(inv.Hosts), len(inv.Datastores), len(inv.VMs))
	}

	vm := inv.VMs[0]

	// Test power cycle
	if vm.PowerState == "poweredOn" {
		if err := cli.VMPower(ctx, vm.RefID, PowerOff); err != nil {
			t.Fatalf("VMPower(PowerOff): %v", err)
		}
	}
	if err := cli.VMPower(ctx, vm.RefID, PowerOn); err != nil {
		t.Fatalf("VMPower(PowerOn): %v", err)
	}

	// Test VM Reconfigure
	note := "Managed by myterm vSphere Studio"
	if err := cli.UpdateVMConfig(ctx, vm.RefID, VMConfigUpdate{
		NumCPU:     2,
		MemoryMB:   2048,
		Annotation: &note,
	}); err != nil {
		t.Fatalf("UpdateVMConfig: %v", err)
	}

	// Test Snapshots (Create -> List -> Revert -> Remove)
	if err := cli.CreateSnapshot(ctx, vm.RefID, "pre-upgrade", "before patch", false, false); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snaps, err := cli.VMSnapshots(ctx, vm.RefID)
	if err != nil || len(snaps) == 0 {
		t.Fatalf("VMSnapshots = %+v, %v", snaps, err)
	}
	if err := cli.RevertSnapshot(ctx, vm.RefID, snaps[0].RefID); err != nil {
		t.Fatalf("RevertSnapshot: %v", err)
	}
	if err := cli.RemoveSnapshot(ctx, vm.RefID, snaps[0].RefID, false); err != nil {
		t.Fatalf("RemoveSnapshot: %v", err)
	}

	// Test Clone + Delete
	if err := cli.CloneVM(ctx, vm.RefID, vm.Name+"-clone", false); err != nil {
		t.Fatalf("CloneVM: %v", err)
	}
	inv2, err := cli.Inventory(ctx)
	if err != nil {
		t.Fatalf("Inventory after clone: %v", err)
	}
	var clonedRef string
	for _, candidate := range inv2.VMs {
		if candidate.Name == vm.Name+"-clone" {
			clonedRef = candidate.RefID
			break
		}
	}
	if clonedRef == "" {
		t.Fatalf("cloned VM not found in inventory")
	}
	if err := cli.DeleteVM(ctx, clonedRef); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}

	// Test WebMKS ticket acquisition (vcsim simulator does not implement AcquireTicket)
	ticket, err := cli.AcquireWebMKSTicket(ctx, vm.RefID)
	if err != nil {
		if !strings.Contains(err.Error(), "does not implement") {
			t.Fatalf("AcquireWebMKSTicket unexpected error: %v", err)
		}
		t.Logf("AcquireWebMKSTicket skipped on vcsim: %v", err)
	} else if ticket.Ticket == "" || !strings.HasPrefix(ticket.WebSocketURL, "wss://") {
		t.Fatalf("AcquireWebMKSTicket returned invalid ticket: %+v", ticket)
	}

	// Test Host Maintenance Mode toggle
	host := inv.Hosts[0]
	if err := cli.SetHostMaintenance(ctx, host.RefID, true); err != nil {
		t.Fatalf("SetHostMaintenance(enter): %v", err)
	}
	if err := cli.SetHostMaintenance(ctx, host.RefID, false); err != nil {
		t.Fatalf("SetHostMaintenance(exit): %v", err)
	}
}
