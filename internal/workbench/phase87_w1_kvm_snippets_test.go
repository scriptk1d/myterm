// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file phase87_w1_kvm_snippets_test.go
 * @brief Unit and GUI tests for Phase 87 Worker 1:
 *        - Item 1: KVM VM live status in Host Info (KVMHandle, TabKindKVM, 5 collapsible sections, vCPU % delta)
 *        - Item 2: Remove subscription row badge & group subscribed snippets under <SubscriptionName>/<Category>
 *        - Item 4: Unify & compact right-dock KVM VM control buttons onto a single aligned row without Logs
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"myterm/pkg/libvirt"
	"myterm/pkg/snippetsec"
	"myterm/pkg/vault"
)

func TestPhase87_W1_Item1_KVMHostMonitor(t *testing.T) {
	// Verify KVMHandle() exposure on both session wrappers.
	h := &KVMHypervisorHandle{HostName: "hv-01"}
	vncWrap := &kvmVNCWrappedSession{handle: h, vmName: "ubuntu-24"}
	if gotH, gotName := vncWrap.KVMHandle(); gotH != h || gotName != "ubuntu-24" {
		t.Fatalf("unexpected vncWrap.KVMHandle(): (%v, %q)", gotH, gotName)
	}
	serWrap := &KVMSerialConsoleSession{handle: h, vmName: "alpine-3"}
	if gotH, gotName := serWrap.KVMHandle(); gotH != h || gotName != "alpine-3" {
		t.Fatalf("unexpected serWrap.KVMHandle(): (%v, %q)", gotH, gotName)
	}

	// Verify collectKVMVMTelemetry handles nil client cleanly without leaving UpdatedAt empty.
	delta := NewHostDeltaState()
	errSnap := collectKVMVMTelemetry(context.Background(), nil, "vm-x", "hv-01", delta, time.Now())
	if !errSnap.IsKVMVM || errSnap.UpdatedAt == "" || errSnap.ErrorText == "" {
		t.Fatalf("expected IsKVMVM + UpdatedAt + ErrorText on nil client, got %+v", errSnap)
	}

	// Verify TabKindKVM with no VM selected reports UpdatedAt + ErrorText instead of hanging on loading.
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.HostAutoRefresh.Set(false)
	tab := app.OpenKVMWorkbenchTab("", nil, "")
	tab.Kind = TabKindKVM
	tab.RawURI = "libvirt://local/system"
	tab.IsLocalTerm = false
	tab.HostInfo.Set(HostTelemetrySnapshot{})
	st := getKVMStudioForTab(tab)
	st.SelectedVM.Set("")
	app.ActiveTabID.Set(tab.ID)

	app.RefreshActiveHostTelemetry(tab)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if tab.HostInfo.Peek().UpdatedAt != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := tab.HostInfo.Peek()
	if !snap.IsKVMVM || snap.UpdatedAt == "" || snap.ErrorText == "" {
		t.Fatalf("expected non-hanging error snapshot when no VM selected, got %+v", snap)
	}

	app.HostAutoRefresh.Set(false)
	tt.Advance(40 * time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	tt.Advance(20 * time.Millisecond)

	// Verify Host Info panel renders "KVM · VM" scope badge and 5 collapsible sections when populated.
	tab.HostInfo.Set(HostTelemetrySnapshot{
		TargetLabel:   "hv-01 (/var/run/libvirt/libvirt-sock)",
		IsKVMVM:       true,
		Hostname:      "ubuntu-24",
		CPUCores:      2,
		CPUUsagePct:   37.5,
		HasCPUPct:     true,
		MemUsedBytes:  2 * 1024 * 1024 * 1024,
		MemTotalBytes: 4 * 1024 * 1024 * 1024,
		MemUsedPct:    50.0,
		ProbeRTTMs:    12,
		UpdatedAt:     "12:34:56",
		KVM: &KVMVMTelemetry{
			Name:           "ubuntu-24",
			DomainID:       7,
			UUID:           "12345678-1234-1234-1234-123456789abc",
			State:          libvirt.DomainRunning,
			StateText:      "RUNNING",
			HostEndpoint:   "hv-01 (/var/run/libvirt/libvirt-sock)",
			Arch:           "x86_64",
			Machine:        "q35",
			Firmware:       "UEFI",
			Autostart:      true,
			HasManagedSave: false,
			NrVirtCPU:      2,
			MaxVCPU:        4,
			CPUTimeNanos:   15 * uint64(time.Second),
			CPUUsagePct:    37.5,
			HasCPUPct:      true,
			MemoryKiB:      2 * 1024 * 1024,
			MaxMemKiB:      4 * 1024 * 1024,
			Disks: []libvirt.DomainDisk{
				{TargetDev: "vda", Bus: "virtio", DriverType: "qcow2", SourceFile: "/var/lib/libvirt/images/u24.qcow2", Device: "disk"},
				{TargetDev: "sda", Bus: "sata", Device: "cdrom", ReadOnly: true},
			},
			NICs: []libvirt.DomainNIC{
				{Type: "network", Source: "default", Model: "virtio", MAC: "52:54:00:aa:bb:cc", LinkState: "up"},
			},
			GuestIPs: []string{"192.168.122.42"},
			Graphics: []libvirt.DomainGraphics{
				{Type: "vnc", Listen: "127.0.0.1", Port: 5900},
			},
			HasSerialConsole:  true,
			HasQemuGuestAgent: true,
		},
	})
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelHost)
	tt.Advance(50 * time.Millisecond)

	for _, want := range []string{
		app.T("host.kvm_scope"),
		app.T("host.kvm_sec_vm"),
		app.T("host.kvm_sec_compute"),
		app.T("host.kvm_sec_disks"),
		app.T("host.kvm_sec_nics"),
		app.T("host.kvm_sec_channels"),
		"RUNNING",
		"192.168.122.42",
		"127.0.0.1:5900",
	} {
		if _, ok := tt.Find(want); !ok {
			t.Fatalf("expected KVM Host Info panel to render %q", want)
		}
	}
}

func TestPhase87_W1_Item2_SnippetSubFolderHierarchyAndNoBadge(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	// Seed a legacy subscription under a prefixed folder with an old snippet.
	subURL := "https://example.invalid/team-feed.json"
	app.SnippetSubscriptions.Set([]vault.SnippetSubscription{
		{ID: "sub-legacy", Name: "Team Ops", URL: subURL, TargetFolder: "订阅/OldFeed"},
	})
	app.SnippetFolders.Set([]string{"订阅", "订阅/OldFeed", "订阅/OldFeed/Network"})
	app.QuickCommands.Set([]vault.QuickCommand{
		{
			ID:        "qc-old-1",
			Label:     "Old Command",
			Payload:   "echo old",
			Folder:    "订阅/OldFeed/Network",
			Source:    "url:" + subURL,
			Untrusted: true,
		},
	})

	// Test snippetsec FolderEN prefixing directly.
	rawJSON := []byte(`{
		"name": "Team Ops Bundle",
		"folders": ["Network"],
		"snippets": [
			{
				"label": "Check Ports",
				"label_en": "Check Ports",
				"folder": "Network",
				"folder_en": "Network",
				"payload": "ss -tulpn"
			}
		]
	}`)
	bundle, _, err := snippetsec.ParseAndAuditBundleBytes(rawJSON, "url:"+subURL, true, "Team Ops")
	if err != nil {
		t.Fatalf("ParseAndAuditBundleBytes failed: %v", err)
	}
	if len(bundle.Snippets) != 1 || bundle.Snippets[0].Folder != "Team Ops/Network" || bundle.Snippets[0].FolderEN != "Team Ops/Network" {
		t.Fatalf("expected Folder and FolderEN prefixed as 'Team Ops/Network', got %+v", bundle.Snippets[0])
	}

	// Simulate refreshing via SubscribeQuickCommandsFromURL with legacy TargetFolder.
	app.SnippetIO.HTTPClient = &http.Client{Transport: staticJSONRoundTripper{raw: rawJSON}}
	if _, err := app.SubscribeQuickCommandsFromURL(context.Background(), "Team Ops", subURL, "订阅/OldFeed", false); err != nil {
		t.Fatalf("SubscribeQuickCommandsFromURL failed: %v", err)
	}
	tt.Advance(50 * time.Millisecond)

	subs := app.SnippetSubscriptions.Peek()
	if len(subs) != 1 || subs[0].TargetFolder != "Team Ops" {
		t.Fatalf("expected migrated TargetFolder 'Team Ops', got %+v", subs)
	}
	qcs := app.QuickCommands.Peek()
	if len(qcs) != 1 || qcs[0].Folder != "Team Ops/Network" || !qcs[0].Untrusted {
		t.Fatalf("expected 1 migrated untrusted snippet in 'Team Ops/Network', got %+v", qcs)
	}
	for _, f := range app.SnippetFolders.Peek() {
		if strings.HasPrefix(f, "订阅") {
			t.Fatalf("expected legacy folder %q to be pruned, got %v", f, app.SnippetFolders.Peek())
		}
	}

	// Verify QuickBar does NOT render the subscription row badge for subscribed snippets.
	app.LeftDockOpen.Set(true)
	app.RevealPanel(PanelQuickBar)
	tt.Advance(50 * time.Millisecond)

	if _, ok := tt.Find(app.T("snippet.badge_sub")); ok {
		t.Fatalf("expected subscribed snippet row badge %q to be removed", app.T("snippet.badge_sub"))
	}
}

func TestPhase87_W1_Item4_RightDockKVMVMButtonsCompactAndAligned(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")

	tab := app.OpenLocalShellTab("P87-Ops", "#10b981")
	tab.RawURI = "ssh://ops@10.0.0.10"
	tab.OpsState = NewOpsManagerState()
	tab.OpsState.SubTab.Set("vms")
	tab.OpsState.LastUpdated.Set("12:00:00")
	tab.OpsState.Items.Set([]ServerWorkloadItem{
		{
			ID:      "vm-run-1",
			Name:    "debian12",
			Kind:    WorkloadVM,
			Runtime: "virsh",
			State:   "running",
			Running: true,
		},
		{
			ID:      "vm-stop-1",
			Name:    "win11",
			Kind:    WorkloadVM,
			Runtime: "virsh",
			State:   "shut off",
			Running: false,
		},
	})
	app.ActiveTabID.Set(tab.ID)
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelContainers)
	tt.Advance(60 * time.Millisecond)

	// Running VM should show compact action chips and no Logs button.
	for _, want := range []string{
		app.T("ops.btn_console"),
		app.T("kvm.btn_vnc_short"),
		app.T("kvm.btn_config_short"),
		app.T("ops.btn_shutdown"),
		app.T("ops.btn_restart"),
		app.T("ops.btn_start"),
	} {
		if _, ok := tt.Find(want); !ok {
			t.Fatalf("expected right-dock VM action chip %q", want)
		}
	}
	if _, ok := tt.Find(app.T("ops.btn_logs")); ok {
		t.Fatalf("expected VM cards NOT to show %q button", app.T("ops.btn_logs"))
	}

	// Verify 4-locale parity for all new Phase 87 W1 i18n keys.
	newKeys := []string{
		"kvm.btn_vnc_short",
		"kvm.btn_config_short",
		"host.kvm_scope",
		"host.kvm_no_vm_selected",
		"host.kvm_sec_vm",
		"host.kvm_sec_compute",
		"host.kvm_sec_disks",
		"host.kvm_sec_nics",
		"host.kvm_sec_channels",
		"host.kvm_state",
		"host.kvm_autostart",
		"host.kvm_managed_save",
		"host.kvm_serial_console",
		"host.kvm_guest_agent",
	}
	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		for _, k := range newKeys {
			if strings.TrimSpace(uiCatalogs[loc][k]) == "" {
				t.Fatalf("missing i18n key %q for locale %q", k, loc)
			}
		}
	}
}
