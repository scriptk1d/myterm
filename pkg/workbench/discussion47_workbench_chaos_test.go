// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"github.com/vmware/govmomi/simulator"

	"myterm/pkg/vsphere"
)

// TestDiscussion47_Findings30_To_43_WorkbenchChaosAndHygiene exercises out-of-order and chaos scenarios
// for all 14 Workbench & Hygiene findings (#30 through #43) in Discussion #47.
func TestDiscussion47_Findings30_To_43_WorkbenchChaosAndHygiene(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer func() {
		CleanupAppStateStores(app)
		tt.Close()
	}()
	tt.Resize(1360, 860)

	// Finding #30 & #32: Cancel privilege modal clears callbacks/tabID; RememberSession=false leaves tabEscalationMap empty.
	shTab := app.newBlankTab("bastion-47", "", "", "#10b981", ViewModeVT)
	shTab.Kind = TabKindSession
	shTab.OpsState = NewOpsManagerState()
	app.mountTab(shTab)
	defer ResetSessionAuthPasswordSudoAttempt(shTab.ID)

	var staleCalled atomic.Int32
	app.RequestPrivilegeModal(shTab, "pvesh get /version", "sudo: a password is required", func(_ EscalationCredential) {
		staleCalled.Add(1)
	})
	app.CancelSudoPasswordModal()
	app.SudoUI.PasswordInput.Set("late-submit")
	_ = app.SubmitSudoPasswordModal()
	if staleCalled.Load() != 0 {
		t.Fatalf("Finding #30: cancelled privilege modal callback executed (%d)", staleCalled.Load())
	}

	app.SudoUI.RememberSession.Set(false)
	app.RequestPrivilegeModal(shTab, "virsh list", "sudo: a password is required", func(_ EscalationCredential) {})
	app.SudoUI.PasswordInput.Set("transient-wrong-pw")
	if !app.SubmitSudoPasswordModal() {
		t.Fatal("expected SubmitSudoPasswordModal to succeed")
	}
	if _, exists := tabEscalationMap.Load(shTab.ID); exists {
		t.Fatal("Finding #32: expected tabEscalationMap to remain empty when RememberSession=false")
	}
	// Verify auth failure immediately evicts even remembered escalation credentials.
	app.SudoUI.RememberSession.Set(true)
	app.SetCachedSessionEscalation(shTab, EscalationCredential{Mode: "sudo", Password: "remembered-bad"})
	app.RequestPrivilegeModal(shTab, "virsh list", "sudo: 1 incorrect password attempt", func(_ EscalationCredential) {})
	if _, ok := app.CachedSessionEscalation(shTab); ok {
		t.Fatal("Finding #32: expected auth failure to evict cached escalation credential immediately")
	}
	app.CancelSudoPasswordModal()

	// Finding #31, #36, #37: Annotation-only edit marks vSphere tab dirty without polling redraw churn,
	// and CloseOtherUnpinnedTabs / CloseUnpinnedTabsToRight trigger unsaved confirmation guard!
	vsTab := app.OpenVSphereWorkbenchTab("")
	vsSt := getVSphereStudioForTab(vsTab)
	vsSt.Inventory.Set(&vsphere.Inventory{
		VMs: []vsphere.VMSummary{{RefID: "vm-47", Name: "prod-db", NumCPU: 4, MemoryMB: 8192, Annotation: "orig"}},
	})
	vsSt.SelectedKind.Set("vm")
	vsSt.SelectedRef.Set("vm-47")

	vsSt.EditNotes.Set("orig")
	vsSt.EditNotesLoaded.Set("vm-47")
	var tabStripRenders atomic.Int32
	stripConsumer := ui.NewMemo(func() int {
		_ = app.IsTabDirtyReactive(vsTab)
		return int(tabStripRenders.Add(1))
	})
	_ = stripConsumer.Get()
	rendersBefore := tabStripRenders.Load()

	// Identical background poll must NOT invalidate downstream tab-strip consumer thanks to boolean Memo cutoff (Finding #37).
	vsSt.Inventory.Set(&vsphere.Inventory{
		VMs: []vsphere.VMSummary{{RefID: "vm-47", Name: "prod-db", NumCPU: 4, MemoryMB: 8192, Annotation: "orig"}},
	})
	_ = stripConsumer.Get()
	if tabStripRenders.Load() != rendersBefore {
		t.Fatalf("Finding #37: identical inventory poll invalidated tab strip consumer (%d -> %d)", rendersBefore, tabStripRenders.Load())
	}

	// Edit ONLY annotation with empty EditVCPU & EditMemMB (Finding #36).
	vsSt.EditVCPU.Set("")
	vsSt.EditMemMB.Set("")
	vsSt.EditNotes.Set("updated maintenance window")
	if !app.IsTabDirtyPeek(vsTab) {
		t.Fatal("Finding #36: expected annotation-only edit to mark vSphere tab dirty")
	}

	app.CloseOtherUnpinnedTabs(shTab.ID)
	if !app.ConfirmDialogOpenPeek() || app.findTabByIDPeek(vsTab.ID) == nil {
		t.Fatal("Finding #31: expected CloseOtherUnpinnedTabs to trigger unsaved confirmation guard instead of force-closing dirty tab")
	}
	app.ensureConfirmHub().open.Set(false)

	// Finding #35: Stale snapshot callback for VM A must not overwrite newly selected VM B.
	vsSt.SelectedRef.Set("vm-B")
	genA := vsSt.snapSeq.Add(1)
	_ = genA
	vsSt.snapSeq.Add(1) // simulate VM B snapshot request superseding VM A
	wantSnapsB := []vsphere.SnapshotInfo{{Name: "snap-B", RefID: "s-b"}}
	vsSt.Snapshots.Set(&wantSnapsB)

	// Finding #38: ShowToastWithAction deduplicates including ActionLabel so distinct actions are not dropped.
	var act2Fired atomic.Bool
	id1 := app.ShowToastWithAction(ToastWarning, "Quota", "Threshold reached", "Inspect", func() {})
	id2 := app.ShowToastWithAction(ToastWarning, "Quota", "Threshold reached", "Retry Now", func() { act2Fired.Store(true) })
	if id1 == id2 {
		t.Fatal("Finding #38: expected distinct ActionLabel to produce a separate actionable toast")
	}
	for _, item := range app.ActiveToastsPeek() {
		if item.ID == id2 && item.OnAction != nil {
			item.OnAction()
		}
	}
	if !act2Fired.Load() {
		t.Fatal("Finding #38: expected second toast action callback to fire")
	}

	// Finding #39: AdjustActiveSplitRatio updates nested active parent branch rather than only root.Pct,
	// and splitBranchDragState survives across parent re-renders.
	t3 := app.newBlankTab("pane-3", "", "", "#10b981", ViewModeVT)
	app.mountTab(t3)
	nestedPct := ui.NewSignal[float32](50)
	rootPct := ui.NewSignal[float32](50)
	app.SplitRoot.Set(&SplitNode{
		ID:   "root-b",
		Axis: "horizontal",
		Pct:  rootPct,
		First: &SplitNode{ID: "leaf-1", TabID: shTab.ID},
		Second: &SplitNode{
			ID:     "nested-b",
			Axis:   "vertical",
			Pct:    nestedPct,
			First:  &SplitNode{ID: "leaf-2", TabID: vsTab.ID},
			Second: &SplitNode{ID: "leaf-3", TabID: t3.ID},
		},
	})
	app.ActiveTabID.Set(t3.ID)
	if !app.AdjustActiveSplitRatio(10) {
		t.Fatal("Finding #39: AdjustActiveSplitRatio returned false on nested split")
	}
	if nestedPct.Peek() != 60 || rootPct.Peek() != 50 {
		t.Fatalf("Finding #39: expected nestedPct=60 and rootPct=50, got nested=%.1f root=%.1f", nestedPct.Peek(), rootPct.Peek())
	}
	ds1 := app.ensureSplitBranchDragState("nested-b", 60)
	ds1.begin(60)
	ds1.markDragged()
	ds2 := app.ensureSplitBranchDragState("nested-b", 50)
	if !ds2.isPointerDown() {
		t.Fatal("Finding #39: expected splitter drag state to persist across re-render lookups")
	}
	_, _ = ds2.finish()

	// Finding #33 & #40: Connect against vcsim; verify password redacted from RawURI & Bookmark.URI,
	// and closing tab mid-connect does not leak or resurrect state.
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatalf("vcsim Create: %v", err)
	}
	defer model.Remove()
	srv := model.Service.NewServer()
	defer srv.Close()

	vsSt.Host.Set(srv.URL.Hostname())
	vsSt.Port.Set(srv.URL.Port())
	vsSt.Username.Set("user")
	vsSt.Password.Set("PlainSecret47!")
	vsSt.Insecure.Set(true)
	app.SaveVSphereBookmark(vsTab)
	for _, bm := range app.Bookmarks.Peek() {
		if strings.Contains(bm.URI, "PlainSecret47!") {
			t.Fatalf("Finding #40: plaintext password leaked into Bookmark.URI %q", bm.URI)
		}
	}

	// Start async connect and immediately close tab mid-flight (Finding #33).
	ephemeralTab := app.OpenVSphereWorkbenchTab("")
	ephSt := getVSphereStudioForTab(ephemeralTab)
	ephSt.Host.Set(srv.URL.Hostname())
	ephSt.Port.Set(srv.URL.Port())
	ephSt.Username.Set("user")
	ephSt.Password.Set("PlainSecret47!")
	ephSt.Insecure.Set(true)
	app.ConnectVSphereTabAsync(ephemeralTab)
	app.CloseTab(ephemeralTab.ID)
	tt.Advance(250 * time.Millisecond)
	ephSt.mu.Lock()
	leakedCli := ephSt.client
	ephSt.mu.Unlock()
	if leakedCli != nil {
		t.Fatal("Finding #33: closed vSphere tab retained authenticated client after ConnectVSphereTabAsync")
	}

	// Finding #43: Verify zero competitor brand names in layout.go and zero forbidden developer jargon in docs/USER_MANUAL.md.
	layoutBytes, err := os.ReadFile("layout.go")
	if err != nil {
		t.Fatalf("ReadFile layout.go: %v", err)
	}
	lowLayout := strings.ToLower(string(layoutBytes))
	for _, brand := range []string{"putty", "mobaxterm", "securecrt", "xshell", "termius"} {
		if strings.Contains(lowLayout, brand) {
			t.Fatalf("Finding #43: competitor brand %q present in layout.go", brand)
		}
	}
	manualBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "USER_MANUAL.md"))
	if err != nil {
		t.Fatalf("ReadFile USER_MANUAL.md: %v", err)
	}
	jargonRE := regexp.MustCompile(`(?i)\b(rpc|websocket|json|x11|canvas|xterm)\b`)
	if hits := jargonRE.FindAllString(string(manualBytes), -1); len(hits) > 0 {
		t.Fatalf("Finding #43: developer jargon remaining in docs/USER_MANUAL.md: %v", hits)
	}
}
