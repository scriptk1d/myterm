/**
 * @file snippet_sync_dnd.go
 * @brief Quick-command local JSON import/export, anti-injection remote URL subscription modal,
 *        and mouse drag-and-drop reordering/nesting for connection & snippet folders and items.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/snippetsec"
	"myterm/pkg/vault"
)

// DraggedBookmark is carried by MyGo `.Drag(...)` / `.DragRows(...)` when dragging 1..N connection entries (and optional folders) in Explorer.
type DraggedBookmark struct {
	ID      string
	IDs     []string
	Folders []string
}

// DraggedBookmarkFolder is carried by MyGo `.Drag(...)` / `.DragRows(...)` when dragging 1..M connection folders in Explorer.
type DraggedBookmarkFolder struct {
	Path  string
	Paths []string
}

// DraggedSnippet is carried by MyGo `.Drag(...)` / `.DragRows(...)` when dragging 1..N quick-command cards (and optional folders) in QuickBar.
type DraggedSnippet struct {
	ID      string
	IDs     []string
	Folders []string
}

// DraggedSnippetFolder is carried by MyGo `.Drag(...)` / `.DragRows(...)` when dragging 1..M quick-command folders in QuickBar.
type DraggedSnippetFolder struct {
	Path  string
	Paths []string
}

// ReorderOrMoveBookmark reorders dragID right before targetID and adopts targetFolder (drag-and-drop reordering and folder nesting).
func (a *AppState) ReorderOrMoveBookmark(dragID, targetID, targetFolder string) bool {
	return a.ReorderOrMoveBookmarkPos(dragID, targetID, targetFolder, false)
}

// NestBookmarkFolder drags dragFolder into targetParentFolder (`""` promotes to top-level root), preventing cycles!
func (a *AppState) NestBookmarkFolder(dragFolder, targetParentFolder string) bool {
	src := NormalizeFolderPath(dragFolder)
	dstParent := NormalizeFolderPath(targetParentFolder)
	if src == "" || src == dstParent || strings.HasPrefix(dstParent, src+"/") {
		return false
	}
	baseName := path.Base(src)
	newPath := baseName
	if dstParent != "" {
		newPath = dstParent + "/" + baseName
	}
	if newPath == src {
		return false
	}
	a.RenameBookmarkFolder(src, newPath)
	return true
}

var (
	snipCustomOrderMu  sync.RWMutex
	snipCustomOrderMap = make(map[*AppState]*ui.Signal[bool])
)

// SnippetCustomFolderOrderSignal returns the per-AppState reactive boolean signal indicating
// whether the user has manually reordered snippet folders via drag-and-drop or Move Up/Down.
func (a *AppState) SnippetCustomFolderOrderSignal() *ui.Signal[bool] {
	if a == nil {
		return ui.NewSignal(false)
	}
	snipCustomOrderMu.RLock()
	sig := snipCustomOrderMap[a]
	snipCustomOrderMu.RUnlock()
	if sig != nil {
		return sig
	}
	snipCustomOrderMu.Lock()
	defer snipCustomOrderMu.Unlock()
	if sig = snipCustomOrderMap[a]; sig == nil {
		sig = ui.NewSignal(false)
		snipCustomOrderMap[a] = sig
	}
	return sig
}

// ResetSnippetFolderOrder restores default TargetOS-pinned natural numeric folder ordering.
func (a *AppState) ResetSnippetFolderOrder() {
	if a == nil {
		return
	}
	a.SnippetCustomFolderOrderSignal().Set(false)
	_ = a.SaveVault()
}

// ReorderOrMoveSnippet reorders snippet dragID right before targetID and moves it into targetFolder.
func (a *AppState) ReorderOrMoveSnippet(dragID, targetID, targetFolder string) bool {
	return a.ReorderOrMoveSnippetPos(dragID, targetID, targetFolder, false)
}

// ReorderOrMoveSnippetPos reorders snippet dragID right before (`insertAfter == false`) or right after (`insertAfter == true`)
// `targetID` and assigns it to `targetFolder` (`""` moves to Root / Ungrouped), freezing the active visual order into `"custom"`.
func (a *AppState) ReorderOrMoveSnippetPos(dragID, targetID, targetFolder string, insertAfter bool) bool {
	if a == nil || dragID == "" || dragID == targetID {
		return false
	}
	normFolder := NormalizeFolderPath(targetFolder)
	if normFolder != "" {
		a.CreateSnippetFolder(normFolder)
	}
	curMode := "custom"
	if a.SnippetSortMode != nil {
		curMode = strings.ToLower(strings.TrimSpace(a.SnippetSortMode.Peek()))
	}

	// Freeze current visible per-folder order before switching into "custom" so items 1, 2, 3 never scramble on drop!
	raw := append([]vault.QuickCommand(nil), a.QuickCommands.Peek()...)
	a.SortQuickCommandsInPlace(raw, curMode)

	dragIdx := -1
	for i, qc := range raw {
		if qc.ID == dragID {
			dragIdx = i
			break
		}
	}
	if dragIdx < 0 {
		return false
	}
	moved := raw[dragIdx]
	moved.Folder = normFolder

	without := make([]vault.QuickCommand, 0, len(raw))
	for i, qc := range raw {
		if i != dragIdx {
			without = append(without, qc)
		}
	}

	insertIdx := len(without)
	if targetID != "" {
		for i, qc := range without {
			if qc.ID == targetID {
				// Adopt target's Pinned tier when dropping adjacent in the same folder so Pinned partition never ejects the item out of the seam!
				if NormalizeFolderPath(qc.Folder) == normFolder {
					moved.Pinned = qc.Pinned
				}
				insertIdx = i
				if insertAfter {
					insertIdx++
				}
				break
			}
		}
	}
	next := make([]vault.QuickCommand, 0, len(raw))
	next = append(next, without[:insertIdx]...)
	next = append(next, moved)
	next = append(next, without[insertIdx:]...)

	if a.SnippetSortMode != nil {
		a.SnippetSortMode.Set("custom")
	}
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
	return true
}

// NestSnippetFolder moves dragFolder inside targetParentFolder (`""` promotes to root), preventing cycles!
func (a *AppState) NestSnippetFolder(dragFolder, targetParentFolder string) bool {
	src := NormalizeFolderPath(dragFolder)
	dstParent := NormalizeFolderPath(targetParentFolder)
	if src == "" || src == dstParent || strings.HasPrefix(dstParent, src+"/") {
		return false
	}
	baseName := path.Base(src)
	newPath := baseName
	if dstParent != "" {
		newPath = dstParent + "/" + baseName
	}
	if newPath == src {
		return false
	}
	a.RenameSnippetFolder(src, newPath)
	return true
}

// ReorderSnippetFolderRelative moves `dragFolder` to the sibling level of `targetFolder` and places it
// immediately before (`insertAfter == false`) or after (`insertAfter == true`) `targetFolder`'s subtree.
func (a *AppState) ReorderSnippetFolderRelative(dragFolder, targetFolder string, insertAfter bool) bool {
	if a == nil {
		return false
	}
	src := NormalizeFolderPath(dragFolder)
	dst := NormalizeFolderPath(targetFolder)
	if src == "" || dst == "" || src == dst || strings.HasPrefix(dst, src+"/") {
		return false
	}
	// Snapshot current visible folder order before any rename so relative slot position is preserved!
	ordered := a.AllSnippetFoldersPeek()

	// If dragFolder is at a different nesting depth than targetFolder, move it to targetFolder's parent first.
	dstParent := ""
	if idx := strings.LastIndexByte(dst, '/'); idx >= 0 {
		dstParent = dst[:idx]
	}
	baseName := path.Base(src)
	newSrc := baseName
	if dstParent != "" {
		newSrc = dstParent + "/" + baseName
	}
	if newSrc == dst {
		return false
	}
	if newSrc != src {
		// Rewrite ordered slice with renamed prefix and update snippets
		for i, f := range ordered {
			if f == src {
				ordered[i] = newSrc
			} else if strings.HasPrefix(f, src+"/") {
				ordered[i] = newSrc + strings.TrimPrefix(f, src)
			}
		}
		cur := a.QuickCommands.Peek()
		nextCmds := make([]vault.QuickCommand, len(cur))
		for i, qc := range cur {
			n := NormalizeFolderPath(qc.Folder)
			if n == src {
				qc.Folder = newSrc
			} else if strings.HasPrefix(n, src+"/") {
				qc.Folder = newSrc + strings.TrimPrefix(n, src)
			}
			nextCmds[i] = qc
		}
		a.QuickCommands.Set(nextCmds)
		src = newSrc
	}

	isSrcSub := func(f string) bool { return f == src || strings.HasPrefix(f, src+"/") }
	isDstSub := func(f string) bool { return f == dst || strings.HasPrefix(f, dst+"/") }

	var movedBlock []string
	var remaining []string
	seenRem := make(map[string]bool, len(ordered)+2)
	seenMov := make(map[string]bool, 4)
	for _, f := range ordered {
		if isSrcSub(f) {
			if !seenMov[f] {
				seenMov[f] = true
				movedBlock = append(movedBlock, f)
			}
		} else if !seenRem[f] {
			seenRem[f] = true
			remaining = append(remaining, f)
		}
	}
	if len(movedBlock) == 0 {
		movedBlock = []string{src}
	}

	insertPos := len(remaining)
	if !insertAfter {
		for i, f := range remaining {
			if f == dst {
				insertPos = i
				break
			}
		}
	} else {
		lastDst := -1
		for i, f := range remaining {
			if isDstSub(f) {
				lastDst = i
			}
		}
		if lastDst >= 0 {
			insertPos = lastDst + 1
		}
	}

	nextFolders := make([]string, 0, len(remaining)+len(movedBlock))
	nextFolders = append(nextFolders, remaining[:insertPos]...)
	nextFolders = append(nextFolders, movedBlock...)
	nextFolders = append(nextFolders, remaining[insertPos:]...)

	if a.SnippetSortMode != nil {
		a.SnippetSortMode.Set("custom")
	}
	a.SnippetCustomFolderOrderSignal().Set(true)
	a.SnippetFolders.Set(OrderFolderTreePreservingOrder(nextFolders, nil))
	_ = a.SaveVault()
	return true
}

// MoveSnippetFolderStep shifts `folderPath` one sibling slot up (`delta < 0`) or down (`delta > 0`).
func (a *AppState) MoveSnippetFolderStep(folderPath string, delta int) bool {
	if a == nil || delta == 0 {
		return false
	}
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return false
	}
	parentOf := func(p string) string {
		if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
			return p[:idx]
		}
		return ""
	}
	wantParent := parentOf(norm)
	ordered := a.AllSnippetFoldersPeek()
	var siblings []string
	curSibIdx := -1
	for _, f := range ordered {
		if parentOf(f) == wantParent {
			if f == norm {
				curSibIdx = len(siblings)
			}
			siblings = append(siblings, f)
		}
	}
	if curSibIdx < 0 {
		return false
	}
	if delta < 0 && curSibIdx > 0 {
		return a.ReorderSnippetFolderRelative(norm, siblings[curSibIdx-1], false)
	}
	if delta > 0 && curSibIdx+1 < len(siblings) {
		return a.ReorderSnippetFolderRelative(norm, siblings[curSibIdx+1], true)
	}
	return false
}

// ============================================================================
// 1. Quick Command Local Import/Export & Anti-Injection URL Subscription Modal
// ============================================================================

// SnippetIOModalState holds reactive fields for Quick Command Import/Export & Remote URL Subscriptions.
type SnippetIOModalState struct {
	Open         *ui.Signal[bool]
	ActiveTab    *ui.Signal[string] // "file" or "url"
	ExportPath   *ui.Signal[string]
	ImportPath   *ui.Signal[string]
	TargetFolder *ui.Signal[string]

	SubName      *ui.Signal[string]
	SubURL       *ui.Signal[string]
	AllowHTTP    *ui.Signal[bool]

	Busy         *ui.Signal[bool]
	AuditBanner  *ui.Signal[string]
	AuditOK      *ui.Signal[bool]

	HTTPClient   *http.Client
}

// NewSnippetIOModalState constructs reactive state for Quick Command Import/Export & Remote URL Subscriptions.
func NewSnippetIOModalState() *SnippetIOModalState {
	baseDir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(baseDir) == "" {
		baseDir = os.TempDir()
	} else {
		baseDir = filepath.Join(baseDir, "myterm", "exports")
	}
	defExp := filepath.Join(baseDir, fmt.Sprintf("myterm-quick-commands-%s.json", time.Now().Format("20060102-150405")))
	return &SnippetIOModalState{
		Open:         ui.NewSignal(false),
		ActiveTab:    ui.NewSignal("file"),
		ExportPath:   ui.NewSignal(defExp),
		ImportPath:   ui.NewSignal(""),
		TargetFolder: ui.NewSignal(""),
		SubName:      ui.NewSignal(OfficialQuickCommandsSubscriptionName),
		SubURL:       ui.NewSignal(OfficialQuickCommandsSubscriptionURL),
		AllowHTTP:    ui.NewSignal(false),
		Busy:         ui.NewSignal(false),
		AuditBanner:  ui.NewSignal(""),
		AuditOK:      ui.NewSignal(true),
	}
}

// ExportQuickCommandsToFile writes all QuickCommands and SnippetFolders to savePath as clean JSON.
func (a *AppState) ExportQuickCommandsToFile(savePath string) error {
	if err := snippetsec.ExportBundleToFile(savePath, "myterm Quick Commands", a.AllSnippetFoldersSorted(), a.QuickCommands.Peek()); err != nil {
		return err
	}
	a.StatusBanner.Set("Exported quick commands -> " + savePath)
	return nil
}

// ImportQuickCommandsFromFile sanitizes, audits, and merges quick commands from a local JSON file.
func (a *AppState) ImportQuickCommandsFromFile(filePath, targetFolder string) (snippetsec.AuditReport, error) {
	bundle, rep, err := snippetsec.ImportBundleFromFile(filePath, targetFolder)
	if err != nil {
		return rep, err
	}
	a.mergeAuditedSnippetBundle(bundle)
	return rep, nil
}

func isLegacySubFolderPrefix(folder string) bool {
	f := strings.TrimSpace(folder)
	for _, p := range []string{"订阅/", "訂閱/", "Subscriptions/", "購読/"} {
		if strings.HasPrefix(f, p) {
			return true
		}
	}
	return false
}

func subscriptionHostFallback(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if idx := strings.Index(u, "://"); idx >= 0 {
		u = u[idx+3:]
	}
	if idx := strings.IndexAny(u, "/?#"); idx >= 0 {
		u = u[:idx]
	}
	if strings.TrimSpace(u) != "" {
		return NormalizeFolderPath(u)
	}
	return "URL Feed"
}

func applySubscriptionFolderPrefix(bundle *snippetsec.Bundle, pref string) {
	pref = NormalizeFolderPath(pref)
	if bundle == nil || pref == "" {
		return
	}
	fSet := make(map[string]bool)
	var nextFolders []string
	addFolder := func(f string) {
		nf := NormalizeFolderPath(f)
		if nf != "" && !fSet[nf] {
			fSet[nf] = true
			nextFolders = append(nextFolders, nf)
		}
	}
	addFolder(pref)
	for _, f := range bundle.Folders {
		nf := NormalizeFolderPath(f)
		if nf == "" {
			continue
		}
		if nf != pref && !strings.HasPrefix(nf, pref+"/") {
			nf = pref + "/" + nf
		}
		addFolder(nf)
	}
	for i := range bundle.Snippets {
		sf := NormalizeFolderPath(bundle.Snippets[i].Folder)
		if sf == "" {
			sf = pref
		} else if sf != pref && !strings.HasPrefix(sf, pref+"/") {
			sf = pref + "/" + sf
		}
		bundle.Snippets[i].Folder = sf
		addFolder(sf)

		sfEN := NormalizeFolderPath(bundle.Snippets[i].FolderEN)
		if sfEN == "" {
			sfEN = pref
		} else if sfEN != pref && !strings.HasPrefix(sfEN, pref+"/") {
			sfEN = pref + "/" + sfEN
		}
		bundle.Snippets[i].FolderEN = sfEN
	}
	bundle.Folders = nextFolders
}

// SubscribeQuickCommandsFromURL fetches, sanitizes, audits (enforcing Stage-Only AutoSend=false & stripping escapes/Bidi),
// merges the remote snippets, and saves the subscription metadata in Vault!
func (a *AppState) SubscribeQuickCommandsFromURL(ctx context.Context, name, rawURL, targetFolder string, allowHTTP bool) (snippetsec.AuditReport, error) {
	var cli *http.Client
	if a.SnippetIO != nil {
		cli = a.SnippetIO.HTTPClient
	}
	trimmedURL := strings.TrimSpace(rawURL)
	trimmedName := strings.TrimSpace(name)
	trimmedFolder := strings.TrimSpace(targetFolder)

	// Migrate empty or legacy "Subscriptions/"-prefixed folders to "<SubscriptionName>" top-level folder.
	if trimmedFolder == "" || isLegacySubFolderPrefix(trimmedFolder) {
		if trimmedName != "" {
			trimmedFolder = NormalizeFolderPath(trimmedName)
		} else {
			trimmedFolder = ""
		}
	} else {
		trimmedFolder = NormalizeFolderPath(trimmedFolder)
	}

	bundle, rep, err := snippetsec.FetchRemoteSubscription(ctx, trimmedURL, trimmedFolder, allowHTTP, cli)
	if err != nil {
		return rep, err
	}
	if trimmedName == "" {
		if strings.TrimSpace(bundle.Name) != "" {
			trimmedName = strings.TrimSpace(bundle.Name)
		} else {
			trimmedName = subscriptionHostFallback(trimmedURL)
		}
	}
	if trimmedFolder == "" {
		trimmedFolder = NormalizeFolderPath(trimmedName)
		if trimmedFolder == "" {
			trimmedFolder = subscriptionHostFallback(trimmedURL)
		}
		applySubscriptionFolderPrefix(&bundle, trimmedFolder)
	}

	subID := fmt.Sprintf("sub-%d", time.Now().UnixNano())
	subs := append([]vault.SnippetSubscription{}, a.SnippetSubscriptions.Peek()...)
	updatedExisting := false
	oldFolder := ""
	for i := range subs {
		if subs[i].URL == trimmedURL {
			oldFolder = NormalizeFolderPath(subs[i].TargetFolder)
			subs[i].Name = trimmedName
			subs[i].TargetFolder = trimmedFolder
			subs[i].AllowHTTP = allowHTTP
			subs[i].LastSynced = time.Now().Format("01-02 15:04")
			subs[i].SHA256Short = rep.SHA256Short
			subs[i].ItemCount = rep.TotalImported
			updatedExisting = true
			break
		}
	}
	if !updatedExisting {
		subs = append(subs, vault.SnippetSubscription{
			ID:           subID,
			Name:         trimmedName,
			URL:          trimmedURL,
			TargetFolder: trimmedFolder,
			AllowHTTP:    allowHTTP,
			LastSynced:   time.Now().Format("01-02 15:04"),
			SHA256Short:  rep.SHA256Short,
			ItemCount:    rep.TotalImported,
		})
	}

	bundleSource := "url:" + trimmedURL
	a.PostUI(func() {
		a.SnippetSubscriptions.Set(subs)
		// Prune old snippets from this subscription so migrated/renamed categories leave no duplicate root folders.
		curQCs := a.QuickCommands.Peek()
		prunedOldFolders := make(map[string]bool)
		keptQCs := make([]vault.QuickCommand, 0, len(curQCs))
		for _, qc := range curQCs {
			if qc.Source == bundleSource {
				if nf := NormalizeFolderPath(qc.Folder); nf != "" {
					prunedOldFolders[nf] = true
				}
				continue
			}
			keptQCs = append(keptQCs, qc)
		}
		if len(keptQCs) != len(curQCs) {
			a.QuickCommands.Set(keptQCs)
			usedFolders := make(map[string]bool)
			for _, qc := range keptQCs {
				nf := NormalizeFolderPath(qc.Folder)
				for nf != "" {
					usedFolders[nf] = true
					if idx := strings.LastIndex(nf, "/"); idx > 0 {
						nf = nf[:idx]
					} else {
						nf = ""
					}
				}
			}
			isUnderPruned := func(f string) bool {
				if oldFolder != "" && oldFolder != trimmedFolder && (f == oldFolder || strings.HasPrefix(f, oldFolder+"/")) {
					return true
				}
				for pf := range prunedOldFolders {
					if f == pf || strings.HasPrefix(pf, f+"/") || strings.HasPrefix(f, pf+"/") {
						return true
					}
				}
				return false
			}
			curFolders := a.SnippetFolders.Peek()
			keptFolders := make([]string, 0, len(curFolders))
			for _, f := range curFolders {
				nf := NormalizeFolderPath(f)
				if nf == "" {
					continue
				}
				if !usedFolders[nf] && isUnderPruned(nf) && nf != trimmedFolder && !strings.HasPrefix(nf, trimmedFolder+"/") {
					continue
				}
				keptFolders = append(keptFolders, nf)
			}
			a.SnippetFolders.Set(keptFolders)
		}
		a.mergeAuditedSnippetBundle(bundle)
	})
	return rep, nil
}

// OpenOfficialQuickCommandsSubscriptionModal opens the Quick Command I/O modal on the URL Subscription tab
// pre-populated with `OfficialQuickCommandsSubscriptionURL`.
func (a *AppState) OpenOfficialQuickCommandsSubscriptionModal() {
	if a == nil {
		return
	}
	if a.SnippetIO == nil {
		a.SnippetIO = NewSnippetIOModalState()
	}
	if strings.TrimSpace(a.SnippetIO.SubURL.Peek()) == "" {
		a.SnippetIO.SubName.Set(OfficialQuickCommandsSubscriptionName)
		a.SnippetIO.SubURL.Set(OfficialQuickCommandsSubscriptionURL)
		a.SnippetIO.TargetFolder.Set("")
	}
	a.SnippetIO.ActiveTab.Set("url")
	a.SnippetIO.Open.Set(true)
}

// SubscribeOfficialQuickCommandsAsync subscribes to and fetches `OfficialQuickCommandsSubscriptionURL` asynchronously.
// If the network fetch fails (e.g. air-gapped host), it opens the URL/File subscription modal with diagnostic status.
func (a *AppState) SubscribeOfficialQuickCommandsAsync() {
	if a == nil {
		return
	}
	if a.SnippetIO == nil {
		a.SnippetIO = NewSnippetIOModalState()
	}
	ioState := a.SnippetIO
	if ioState.Busy.Peek() {
		return
	}
	ioState.SubName.Set(OfficialQuickCommandsSubscriptionName)
	ioState.SubURL.Set(OfficialQuickCommandsSubscriptionURL)
	ioState.TargetFolder.Set("")
	ioState.Busy.Set(true)
	a.StatusBanner.Set("Subscribing " + OfficialQuickCommandsSubscriptionURL + " …")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		rep, err := a.SubscribeQuickCommandsFromURL(ctx, OfficialQuickCommandsSubscriptionName, OfficialQuickCommandsSubscriptionURL, "", false)
		a.PostUI(func() {
			ioState.Busy.Set(false)
			if err != nil {
				msg := "Subscription failed: " + err.Error()
				ioState.AuditOK.Set(false)
				ioState.AuditBanner.Set(msg)
				ioState.ActiveTab.Set("url")
				ioState.Open.Set(true)
				a.StatusBanner.Set(msg)
				return
			}
			summary := formatSnippetAuditSummary(rep)
			ioState.AuditOK.Set(true)
			ioState.AuditBanner.Set(summary)
			a.StatusBanner.Set(summary)
		})
	}()
}

// SyncOrOpenOfficialQuickCommandsSubscription refreshes all active remote snippet subscriptions if any exist,
// or subscribes directly to the official repository feed when no subscriptions are configured yet.
func (a *AppState) SyncOrOpenOfficialQuickCommandsSubscription() {
	if a == nil {
		return
	}
	subs := a.SnippetSubscriptions.Peek()
	if len(subs) == 0 {
		a.SubscribeOfficialQuickCommandsAsync()
		return
	}
	if a.SnippetIO == nil {
		a.SnippetIO = NewSnippetIOModalState()
	}
	if a.SnippetIO.Busy.Peek() {
		return
	}
	a.SnippetIO.Busy.Set(true)
	go func() {
		total := 0
		var firstErr error
		for _, item := range subs {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			syncFolder := item.TargetFolder
			if strings.TrimSpace(syncFolder) == "" || isLegacySubFolderPrefix(syncFolder) {
				syncFolder = ""
			}
			rep, err := a.SubscribeQuickCommandsFromURL(ctx, item.Name, item.URL, syncFolder, item.AllowHTTP)
			cancel()
			if err != nil && firstErr == nil {
				firstErr = err
			} else {
				total += rep.TotalImported
			}
		}
		a.PostUI(func() {
			a.SnippetIO.Busy.Set(false)
			if firstErr != nil {
				a.StatusBanner.Set("Subscription sync error: " + firstErr.Error())
				return
			}
			a.StatusBanner.Set(fmt.Sprintf("Synced %d subscribed quick commands", total))
		})
	}()
}

// DeleteSnippetSubscription removes a saved remote URL subscription record from Vault.
func (a *AppState) DeleteSnippetSubscription(subID string) {
	cur := a.SnippetSubscriptions.Peek()
	next := make([]vault.SnippetSubscription, 0, len(cur))
	for _, sItem := range cur {
		if sItem.ID != subID {
			next = append(next, sItem)
		}
	}
	a.SnippetSubscriptions.Set(next)
	_ = a.SaveVault()
}

func (a *AppState) mergeAuditedSnippetBundle(bundle snippetsec.Bundle) {
	// Merge folders
	fSet := make(map[string]bool)
	var mergedFolders []string
	for _, f := range append(append([]string{}, a.SnippetFolders.Peek()...), bundle.Folders...) {
		nf := NormalizeFolderPath(f)
		if nf != "" && !fSet[nf] {
			fSet[nf] = true
			mergedFolders = append(mergedFolders, nf)
		}
	}
	a.SnippetFolders.Set(mergedFolders)

	// Merge or update snippets (assigning unique IDs while preserving Untrusted & RiskWarnings!)
	cur := a.QuickCommands.Peek()
	byKey := make(map[string]int, len(cur))
	next := make([]vault.QuickCommand, len(cur))
	copy(next, cur)
	for i, existing := range next {
		byKey[existing.Folder+"|"+existing.Label] = i
	}
	seq := len(next) + 1
	for _, sn := range bundle.Snippets {
		if sn.ID == "" {
			sn.ID = fmt.Sprintf("qc-imp-%d-%d", time.Now().UnixNano()%100000, seq)
			seq++
		}
		k := sn.Folder + "|" + sn.Label
		if idx, exists := byKey[k]; exists {
			sn.ID = next[idx].ID
			next[idx] = sn
		} else {
			byKey[k] = len(next)
			next = append(next, sn)
		}
	}
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
}

func formatSnippetAuditSummary(rep snippetsec.AuditReport) string {
	msg := fmt.Sprintf("Imported %d snippets (SHA256:%s)", rep.TotalImported, rep.SHA256Short)
	if rep.ForcedStageOnly > 0 {
		msg += fmt.Sprintf(" · %d forced stage-only (no auto-Enter)", rep.ForcedStageOnly)
	}
	if rep.SanitizedEscapes > 0 || rep.SanitizedBidiChars > 0 {
		msg += fmt.Sprintf(" · stripped %d escape & %d Bidi injection chars", rep.SanitizedEscapes, rep.SanitizedBidiChars)
	}
	if rep.HighRiskFlagged > 0 {
		msg += fmt.Sprintf(" · %d high-risk commands flagged for review", rep.HighRiskFlagged)
	}
	return msg
}

// RenderSnippetImportExportAndSubModal mounts the Quick Command Import / Export & Anti-Injection URL Subscription dialog.
func RenderSnippetImportExportAndSubModal(app *AppState) {
	if app.SnippetIO == nil {
		app.SnippetIO = NewSnippetIOModalState()
	}
	ioState := app.SnippetIO

	ui.DialogBase(ioState.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "snippet.io_title", 760, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconBolt, "snippet.io_title", "", nil, func() {
				ioState.Open.Set(false)
			})

			RenderSignalSegmentedTabBar(app, ioState.ActiveTab, []UnifiedStudioTabItem{
				{ID: "file", Key: "snippet.io_tab_file"},
				{ID: "url", Key: "snippet.io_tab_url"},
			})

			// Anti-Injection Security Shield Callout
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(7, 10),
				s.Gap(7),
				s.Align(s.Center),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Warning),
			).Children(func() {
				ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Warning), s.Shrink(0))
				ui.Text(func() string { return app.T("snippet.sub_sec_guard") }).
					Style(s.FontSize(10.5), s.TextColor(s.Palette.Text))
			})

			// Tab 1: Local File Export & Drag-and-Drop Import
			ui.Show(func() bool { return ioState.ActiveTab.Get() == "file" }, func() {
				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					renderSettingsGroupCard(app.T("snippet.io_export_sec"), func() {
						RenderFileDropAndBrowseField(app, ioState.ExportPath, PickerSaveFile, "", []string{".json"}, nil, nil)
						ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
							ui.Button(app.T("snippet.io_export_btn")).OnClick(func() {
								p := strings.TrimSpace(ioState.ExportPath.Peek())
								if err := app.ExportQuickCommandsToFile(p); err != nil {
									ioState.AuditOK.Set(false)
									ioState.AuditBanner.Set("Export failed: " + err.Error())
								} else {
									ioState.AuditOK.Set(true)
									ioState.AuditBanner.Set("Exported -> " + p)
								}
							})
						})
					})

					renderSettingsGroupCard(app.T("snippet.io_import_sec"), func() {
						RenderFileDropAndBrowseField(app, ioState.ImportPath, PickerOpenFile, app.TP("picker.drop_snip_hint"), []string{".json"}, nil, nil)
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("snippet.io_target_folder")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							ui.TextInput(ioState.TargetFolder).Placeholder(app.T("snip.import_folder_ph")).Style(s.Grow(1), s.MinWidth(0), s.MaxHeight(32), s.Overflow(s.Clip))
							ui.PrimaryButton(app.T("snippet.io_import_btn")).OnClick(func() {
								p := strings.TrimSpace(ioState.ImportPath.Peek())
								rep, err := app.ImportQuickCommandsFromFile(p, ioState.TargetFolder.Peek())
								if err != nil {
									ioState.AuditOK.Set(false)
									ioState.AuditBanner.Set("Import failed: " + err.Error())
									return
								}
								ioState.AuditOK.Set(true)
								ioState.AuditBanner.Set(formatSnippetAuditSummary(rep))
							})
						})
					})
				})
			})

			// Tab 2: Remote URL Subscription with Anti-Injection Sanitizer
			ui.Show(func() bool { return ioState.ActiveTab.Get() == "url" }, func() {
				ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
							ui.Text(app.T("snippet.sub_name")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.TextInput(ioState.SubName).Placeholder("Team DevOps Pack").Style(s.Width(s.Fill))
						})
						ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
							ui.Text(app.T("snippet.io_target_folder")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.TextInput(ioState.TargetFolder).Placeholder(app.T("snip.sub_folder_ph")).Style(s.Width(s.Fill))
						})
					})

					ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("snippet.sub_url")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							GhostPillButton(app.T("snippet.sub_official_preset"), OfficialQuickCommandsSubscriptionURL, false, func() {
								ioState.SubName.Set(OfficialQuickCommandsSubscriptionName)
								ioState.SubURL.Set(OfficialQuickCommandsSubscriptionURL)
								ioState.TargetFolder.Set("")
							})
						})
						ui.TextInput(ioState.SubURL).
							Placeholder(OfficialQuickCommandsSubscriptionURL).
							Style(s.Font("monospace"), s.Width(s.Fill))
					})

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Checkbox(ioState.AllowHTTP, app.T("snippet.sub_allow_http"))
						ui.PrimaryButton(app.T("snippet.sub_add_btn")).OnClick(func() {
							if ioState.Busy.Peek() {
								return
							}
							ioState.Busy.Set(true)
							name := ioState.SubName.Peek()
							u := ioState.SubURL.Peek()
							tf := ioState.TargetFolder.Peek()
							allowH := ioState.AllowHTTP.Peek()
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
								defer cancel()
								rep, err := app.SubscribeQuickCommandsFromURL(ctx, name, u, tf, allowH)
								app.PostUI(func() {
									ioState.Busy.Set(false)
									if err != nil {
										ioState.AuditOK.Set(false)
										ioState.AuditBanner.Set("Subscription blocked/failed: " + err.Error())
										return
									}
									ioState.AuditOK.Set(true)
									ioState.AuditBanner.Set(formatSnippetAuditSummary(rep))
								})
							}()
						})
					})

					// Active Subscriptions List
					ui.Dynamic(func() {
						subs := app.SnippetSubscriptions.Get()
						if len(subs) == 0 {
							return
						}
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							for _, item := range subs {
								sub := item
								ui.Row().Style(
									s.Width(s.Fill),
									s.Padding(5, 8),
									s.Gap(8),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Column().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
										ui.Text(fmt.Sprintf("%s (%d) · SHA256:%s", sub.Name, sub.ItemCount, sub.SHA256Short)).
											Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
										ui.Text(sub.URL).
											Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})
									GhostPillButton(app.T("snippet.sub_refresh"), sub.URL, false, func() {
										if ioState.Busy.Peek() {
											return
										}
										ioState.Busy.Set(true)
										subSnap := sub
										app.SafeGo("snippet-sub-refresh", func(appCtx context.Context) {
											ctx, cancel := context.WithTimeout(appCtx, 12*time.Second)
											defer cancel()
											rep, err := app.SubscribeQuickCommandsFromURL(ctx, subSnap.Name, subSnap.URL, subSnap.TargetFolder, subSnap.AllowHTTP)
											app.PostUI(func() {
												ioState.Busy.Set(false)
												if err == nil {
													ioState.AuditOK.Set(true)
													ioState.AuditBanner.Set(formatSnippetAuditSummary(rep))
												} else {
													ioState.AuditOK.Set(false)
													ioState.AuditBanner.Set(err.Error())
													app.StatusBanner.Set("Subscription refresh failed: " + err.Error())
												}
											})
										})
									})
									GhostIconButton(IconTrash, app.TP("filer.delete"), false, func() {
										app.DeleteSnippetSubscription(sub.ID)
									})
								})
							}
						})
					})
				})
			})

			// Audit Report Feedback Line
			ui.Show(func() bool { return ioState.AuditBanner.Get() != "" }, func() {
				ui.Dynamic(func() {
					fg := s.Palette.Success
					if !ioState.AuditOK.Get() {
						fg = s.Palette.Danger
					}
					ui.Text(ioState.AuditBanner.Get()).
						Style(s.Font("monospace"), s.FontSize(11), s.TextColor(fg))
				})
			})
		})
	})
}
