/**
 * @file tree_guides.go
 * @brief Shared GPU dashed parent-child tree connector rails (`| ->`, zero lines when `relDepth == 0`),
 *        value-comparable `TreeRailMeta` (`AncestorMask uint32` for stable `ui.List` row identity across double-clicks),
 *        file-manager style folder focus / drill-down breadcrumb navigation bar (`Root > Company > Remote Terminal`),
 *        and per-folder optional protocol category grouping state for Explorer, QuickBar, Inspector, and Host Info trees.
 * @ingroup workbench
 */
package workbench

import (
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

// TreeIndentStep is the horizontal indentation width (in DIPs) allocated per active tree depth level (`relDepth >= 1`).
const TreeIndentStep float32 = 18.0

// ExplorerRootProtoKey is the reserved map key in `BookmarkFolderProtoSpecs` controlling Root (`""`) protocol categorization.
const ExplorerRootProtoKey = "__root__"

// ExplorerProtoFocusPrefix encodes a drilled-in protocol sub-category focus path (`"@proto:<folderPath>:<family>"`).
const ExplorerProtoFocusPrefix = "@proto:"

// TreeRailMeta stores precomputed parent-to-child dashed tree connector flags as a 100% Go-comparable (`==`) value struct
// so `ui.List` preserves existing row DOM nodes (`sameItem[T]()`) across expand/collapse and double-click gestures.
// When `Depth == 0`, `IndentPx() == 0` and zero tree guide lines are rendered ("no hierarchy -> no connector lines").
type TreeRailMeta struct {
	Depth         int
	AncestorMask  uint32 // bit `c` is set when outer ancestor column `c` (`0 .. Depth-2`) continues below
	IsLastSibling bool   // true when this node is the final visible sibling at `Depth` under its parent
}

// NewTreeRailMeta constructs a comparable TreeRailMeta from a boolean ancestor-continuation slice.
func NewTreeRailMeta(depth int, ancestorContinues []bool, isLastSibling bool) TreeRailMeta {
	if depth <= 0 {
		return TreeRailMeta{}
	}
	var mask uint32
	limit := len(ancestorContinues)
	if limit > 32 {
		limit = 32
	}
	if limit > depth-1 {
		limit = depth - 1
	}
	for i := 0; i < limit; i++ {
		if ancestorContinues[i] {
			mask |= uint32(1) << uint(i)
		}
	}
	return TreeRailMeta{
		Depth:         depth,
		AncestorMask:  mask,
		IsLastSibling: isLastSibling,
	}
}

// AncestorContinuesAt reports whether outer ancestor column `colIdx` (`0 .. Depth-2`) has more siblings below.
func (m TreeRailMeta) AncestorContinuesAt(colIdx int) bool {
	if colIdx < 0 || colIdx >= 32 || colIdx >= m.Depth-1 {
		return false
	}
	return (m.AncestorMask & (uint32(1) << uint(colIdx))) != 0
}

// IndentPx returns the left gutter width reserved for dashed tree connector rails (`0` when `Depth <= 0`).
func (m TreeRailMeta) IndentPx() float32 {
	if m.Depth <= 0 {
		return 0
	}
	return float32(m.Depth) * TreeIndentStep
}

// ComputeTreeRails computes exact parent-child tree guide metadata (`AncestorMask` and `IsLastSibling`)
// for any pre-order flattened list of relative row depths (`depths[i] >= 0`).
// Rows with `depths[i] <= 0` receive `Depth: 0` and draw zero connector lines.
func ComputeTreeRails(depths []int) []TreeRailMeta {
	n := len(depths)
	out := make([]TreeRailMeta, n)
	for i := 0; i < n; i++ {
		d := depths[i]
		if d <= 0 {
			continue
		}
		isLast := true
		for j := i + 1; j < n; j++ {
			if depths[j] < d {
				isLast = true
				break
			}
			if depths[j] == d {
				isLast = false
				break
			}
		}
		var mask uint32
		if d > 1 {
			maxLvl := d
			if maxLvl > 33 {
				maxLvl = 33
			}
			for lvl := 1; lvl < maxLvl; lvl++ {
				cont := false
				for j := i + 1; j < n; j++ {
					if depths[j] < lvl {
						cont = false
						break
					}
					if depths[j] == lvl {
						cont = true
						break
					}
				}
				if cont {
					mask |= uint32(1) << uint(lvl-1)
				}
			}
		}
		out[i] = TreeRailMeta{
			Depth:         d,
			AncestorMask:  mask,
			IsLastSibling: isLast,
		}
	}
	return out
}

func paintVerticalDashedSegment(p *ui.Painter, x, y0, y1 float32, col s.Color) {
	if y1 <= y0 {
		return
	}
	const dashH = float32(2.6)
	const gapH = float32(2.2)
	const step = dashH + gapH
	for y := y0; y < y1; y += step {
		h := min(dashH, y1-y)
		if h > 0.4 {
			p.Fill(ui.Rect{X: x, Y: y, W: 1.25, H: h}, col, 0.5)
		}
	}
}

func paintHorizontalDashedSegment(p *ui.Painter, x0, x1, y float32, col s.Color) {
	if x1 <= x0 {
		return
	}
	const dashW = float32(2.4)
	const gapW = float32(1.8)
	const step = dashW + gapW
	for x := x0; x < x1; x += step {
		w := min(dashW, x1-x)
		if w > 0.4 {
			p.Fill(ui.Rect{X: x, Y: y - 0.6, W: w, H: 1.25}, col, 0.5)
		}
	}
}

// PaintDashedTreeRails renders crisp IDE/Inspector-grade dashed parent-child guide rails (`| ->`) inside the
// left gutter `[r.X .. r.X + rails.IndentPx()]` of a zero-gap row. When `rails.Depth <= 0`, nothing is drawn.
func PaintDashedTreeRails(p *ui.Painter, r ui.Rect, rails TreeRailMeta) {
	if p == nil || rails.Depth <= 0 || r.W <= 8 || r.H <= 4 {
		return
	}
	railCol := s.Palette.TextMuted.Alpha(0.56)
	arrowCol := s.Palette.TextMuted.Alpha(0.78)

	// 1. Continuing vertical dashed trunk rails (`|`) for outer ancestor levels `0 .. Depth-2`
	for colIdx := 0; colIdx < rails.Depth-1; colIdx++ {
		if !rails.AncestorContinuesAt(colIdx) {
			continue
		}
		cx := r.X + float32(colIdx)*TreeIndentStep + 7.5
		paintVerticalDashedSegment(p, cx, r.Y, r.Y+r.H, railCol)
	}

	// 2. Immediate parent branch column `Depth-1`: vertical dashed trunk + horizontal dashed arm + mini `->` arrow tip
	branchCol := rails.Depth - 1
	bx := r.X + float32(branchCol)*TreeIndentStep + 7.5
	midY := r.Y + r.H*0.5
	vEnd := r.Y + r.H
	if rails.IsLastSibling {
		vEnd = midY + 0.6
	}
	paintVerticalDashedSegment(p, bx, r.Y, vEnd, railCol)

	armEnd := bx + 7.8
	paintHorizontalDashedSegment(p, bx+1.2, armEnd-1.4, midY, railCol)

	// Crisp miniature directional arrow tip (`->`) pointing straight at the child item
	p.Fill(ui.Rect{X: armEnd - 3.0, Y: midY - 2.1, W: 1.3, H: 4.2}, arrowCol, 0.5)
	p.Fill(ui.Rect{X: armEnd - 1.7, Y: midY - 1.3, W: 1.2, H: 2.6}, arrowCol, 0.4)
	p.Fill(ui.Rect{X: armEnd - 0.5, Y: midY - 0.65, W: 1.1, H: 1.3}, arrowCol, 0.4)
}

// DoubleClickTracker detects consecutive clicks on the same logical key within 450 ms.
type DoubleClickTracker struct {
	mu      sync.Mutex
	lastKey string
	lastAt  time.Time
}

// RegisterClick returns true if `key` was clicked twice within 450 ms (consuming the double-click), false otherwise.
func (d *DoubleClickTracker) RegisterClick(key string) bool {
	if d == nil || key == "" {
		return false
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	elapsed := now.Sub(d.lastAt)
	if d.lastKey == key && !d.lastAt.IsZero() && elapsed >= 0 && elapsed <= 450*time.Millisecond {
		d.lastKey = ""
		d.lastAt = time.Time{}
		return true
	}
	d.lastKey = key
	d.lastAt = now
	return false
}

// TreeBreadcrumbSegment describes one clickable segment in a focused folder breadcrumb trail (`Root > Company > Remote Terminal`).
type TreeBreadcrumbSegment struct {
	Label      string
	FocusValue string // value written to focusSig when clicked
	DropFolder string // optional folder path when single or multiple items are dragged & dropped onto this breadcrumb
	AccentHex  string // optional protocol badge hex
}

// RenderTreeFocusBreadcrumbBar renders a file-manager style directory navigation bar (`[<- Up]  Root > Folder > Subfolder`)
// whenever the user has drilled into a folder (`focusValue != ""`) via double-clicking a folder or category row.
func RenderTreeFocusBreadcrumbBar(
	app *AppState,
	parentFocus string,
	parentDropFolder string,
	segments []TreeBreadcrumbSegment,
	onNavigate func(targetFocus string),
	bindCrumbDrop func(el ui.Element, dropFolder string) ui.Element,
	rightExtra func(),
) {
	if len(segments) == 0 {
		return
	}
	ui.Row().
		Style(
			s.Width(s.Fill),
			s.Margin(2, 6, 2, 6),
			s.Padding(3, 6),
			s.Gap(4),
			s.Align(s.Center),
			s.Radius(4),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Accent.Alpha(0.55)),
		).
		Children(func() {
			// 1. Back / Up One Directory Level Button (`<-`)
			upBtn := ui.ButtonBase().
				Label(app.T("tree.up_btn")).
				Tooltip(app.TP("tree.up_tip")).
				OnClick(func() {
					if onNavigate != nil {
						onNavigate(parentFocus)
					}
				}).
				Style(
					s.Height(20),
					s.Padding(0, 5),
					s.Gap(3),
					s.Align(s.Center),
					s.Radius(3),
					s.Background(s.Palette.SurfaceHover),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Hover(s.BorderColor(s.Palette.Accent), s.TextColor(s.Palette.Accent)),
					s.Cursor(s.CursorPointer),
					s.Shrink(0),
				).
				Children(func() {
					ui.Icon(IconArrowLeft).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(app.T("tree.up_btn")).Style(s.FontSize(10), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.SingleLine(true))
				})
			if bindCrumbDrop != nil {
				_ = bindCrumbDrop(upBtn, parentDropFolder)
			}

			// 2. Clickable Breadcrumb Trail (`Root > Folder > ...`)
			ui.Row().Style(s.Gap(2), s.Align(s.Center), s.Wrap(true), s.Grow(1), s.MinWidth(0)).Children(func() {
				for idx, segItem := range segments {
					seg := segItem
					isLast := idx == len(segments)-1
					if idx > 0 {
						ui.Icon(IconChevronRight).Style(s.Width(9), s.Height(9), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
					}
					crumbEl := ui.ButtonBase().
						Label(seg.Label).
						OnClick(func() {
							if onNavigate != nil {
								onNavigate(seg.FocusValue)
							}
						}).
						Style(
							s.Height(20),
							s.Padding(0, 5),
							s.Gap(3),
							s.Align(s.Center),
							s.Radius(3),
							s.Background(func() s.Color {
								if isLast {
									return s.Palette.Accent.Alpha(0.16)
								}
								return s.Transparent
							}()),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							if idx > 0 {
								icCol := s.Palette.Accent
								if seg.AccentHex != "" {
									icCol = s.Hex(seg.AccentHex)
								}
								ui.Icon(IconFolderOpen).Style(s.Width(10.5), s.Height(10.5), s.TextColor(icCol), s.Shrink(0))
							}
							txtCol := s.Palette.TextMuted
							weight := s.Regular
							if isLast {
								txtCol = s.Palette.Text
								weight = s.Semibold
								if seg.AccentHex != "" {
									txtCol = s.Hex(seg.AccentHex)
								}
							}
							ui.Text(seg.Label).Style(
								s.FontSize(10.5),
								s.FontWeight(weight),
								s.TextColor(txtCol),
								s.SingleLine(true),
							)
						})
					if bindCrumbDrop != nil {
						_ = bindCrumbDrop(crumbEl, seg.DropFolder)
					}
				}
			})

			if rightExtra != nil {
				rightExtra()
			}
		})
}

// ---------------------------------------------------------------------------
// Per-AppState Reactive Signals for Folder Focus Drill-Down & Folder Protocol Specs
// ---------------------------------------------------------------------------

var (
	treeFocusMu              sync.RWMutex
	explorerFocusFolders     = make(map[*AppState]*ui.Signal[string])
	quickBarFocusFolders     = make(map[*AppState]*ui.Signal[string])
	explorerFolderProtoSpecs = make(map[*AppState]*ui.Signal[map[string]vault.ExplorerFolderProtoSpec])
)

// ExplorerFocusFolderSignal returns the active drilled-in folder (or `@proto:<folder>:<fam>`) for Explorer (`""` = full Root tree).
func (a *AppState) ExplorerFocusFolderSignal() *ui.Signal[string] {
	if a == nil {
		return ui.NewSignal("")
	}
	treeFocusMu.RLock()
	sig := explorerFocusFolders[a]
	treeFocusMu.RUnlock()
	if sig != nil {
		return sig
	}
	treeFocusMu.Lock()
	defer treeFocusMu.Unlock()
	if sig = explorerFocusFolders[a]; sig == nil {
		sig = ui.NewSignal("")
		explorerFocusFolders[a] = sig
	}
	return sig
}

// QuickBarFocusFolderSignal returns the active drilled-in folder for QuickBar (`""` = full Root tree).
func (a *AppState) QuickBarFocusFolderSignal() *ui.Signal[string] {
	if a == nil {
		return ui.NewSignal("")
	}
	treeFocusMu.RLock()
	sig := quickBarFocusFolders[a]
	treeFocusMu.RUnlock()
	if sig != nil {
		return sig
	}
	treeFocusMu.Lock()
	defer treeFocusMu.Unlock()
	if sig = quickBarFocusFolders[a]; sig == nil {
		sig = ui.NewSignal("")
		quickBarFocusFolders[a] = sig
	}
	return sig
}

// ExplorerFolderProtoSpecsSignal returns the reactive map of per-folder (and `"__root__"`) protocol classification settings.
func (a *AppState) ExplorerFolderProtoSpecsSignal() *ui.Signal[map[string]vault.ExplorerFolderProtoSpec] {
	if a == nil {
		return ui.NewSignalFunc(map[string]vault.ExplorerFolderProtoSpec{}, nil)
	}
	treeFocusMu.RLock()
	sig := explorerFolderProtoSpecs[a]
	treeFocusMu.RUnlock()
	if sig != nil {
		return sig
	}
	treeFocusMu.Lock()
	defer treeFocusMu.Unlock()
	if sig = explorerFolderProtoSpecs[a]; sig == nil {
		sig = ui.NewSignalFunc(map[string]vault.ExplorerFolderProtoSpec{}, nil)
		explorerFolderProtoSpecs[a] = sig
	}
	return sig
}

func normalizeExplorerProtoKey(folderPath string) string {
	if folderPath == ExplorerRootProtoKey {
		return ExplorerRootProtoKey
	}
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return ExplorerRootProtoKey
	}
	return norm
}

func sanitizeProtoFamilies(fams []string) []string {
	if len(fams) == 0 {
		return nil
	}
	valid := map[string]bool{
		string(FamilyShell):   true,
		string(FamilySerial):  true,
		string(FamilyDesktop): true,
		string(FamilyVFS):     true,
		string(FamilyRaw):     true,
	}
	seen := make(map[string]bool, len(fams))
	out := make([]string, 0, len(fams))
	for _, raw := range fams {
		k := strings.ToLower(strings.TrimSpace(raw))
		if valid[k] && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) >= len(AllConnFamilies) {
		return nil
	}
	return out
}

func resolveExplorerFolderProtoSpecFromMap(m map[string]vault.ExplorerFolderProtoSpec, folderPath string) vault.ExplorerFolderProtoSpec {
	key := normalizeExplorerProtoKey(folderPath)
	if spec, ok := m[key]; ok {
		spec.Families = sanitizeProtoFamilies(spec.Families)
		return spec
	}
	return vault.ExplorerFolderProtoSpec{Enabled: false}
}

// GetExplorerFolderProtoSpecPeek returns the effective protocol grouping specification for `folderPath` (`""` for Root).
func (a *AppState) GetExplorerFolderProtoSpecPeek(folderPath string) vault.ExplorerFolderProtoSpec {
	if a == nil {
		return vault.ExplorerFolderProtoSpec{Enabled: false}
	}
	return resolveExplorerFolderProtoSpecFromMap(a.ExplorerFolderProtoSpecsSignal().Peek(), folderPath)
}

// SetExplorerFolderProtoSpec updates and persists the protocol category grouping specification for `folderPath` (`""` for Root).
func (a *AppState) SetExplorerFolderProtoSpec(folderPath string, spec vault.ExplorerFolderProtoSpec) {
	if a == nil {
		return
	}
	key := normalizeExplorerProtoKey(folderPath)
	spec.Families = sanitizeProtoFamilies(spec.Families)
	sig := a.ExplorerFolderProtoSpecsSignal()
	prev := sig.Peek()
	next := make(map[string]vault.ExplorerFolderProtoSpec, len(prev)+1)
	for k, v := range prev {
		next[k] = v
	}
	next[key] = spec
	sig.Set(next)
	_ = a.SaveVault()
}

// ToggleExplorerFolderProtoGrouping flips protocol categorization ON/OFF for `folderPath` (`""` for Root).
func (a *AppState) ToggleExplorerFolderProtoGrouping(folderPath string) bool {
	cur := a.GetExplorerFolderProtoSpecPeek(folderPath)
	cur.Enabled = !cur.Enabled
	a.SetExplorerFolderProtoSpec(folderPath, cur)
	return cur.Enabled
}

// EncodeExplorerProtoFocus builds a focus token drilling into a specific protocol category inside `folderPath` (`""` for Root).
func EncodeExplorerProtoFocus(folderPath string, fam ConnFamily) string {
	return ExplorerProtoFocusPrefix + NormalizeFolderPath(folderPath) + ":" + string(fam)
}

// DecodeExplorerFocus parses an `ExplorerFocusFolderSignal` value into `(folderPath, protoFamily, isProtoFocus)`.
func DecodeExplorerFocus(focusVal string) (folderPath string, fam ConnFamily, isProto bool) {
	raw := strings.TrimSpace(focusVal)
	if strings.HasPrefix(raw, ExplorerProtoFocusPrefix) {
		rest := strings.TrimPrefix(raw, ExplorerProtoFocusPrefix)
		if idx := strings.LastIndexByte(rest, ':'); idx >= 0 {
			return NormalizeFolderPath(rest[:idx]), ConnFamily(rest[idx+1:]), true
		}
	}
	return NormalizeFolderPath(raw), "", false
}

// OpenNewConnectionDialogInFolderAndFamily opens the New Connection Wizard pre-targeted to `folderPath` AND protocol `fam`.
func (a *AppState) OpenNewConnectionDialogInFolderAndFamily(folderPath string, fam ConnFamily) {
	a.OpenNewConnectionDialogInFolder(folderPath)
	if a == nil || a.DraftState == nil || fam == "" || fam == FamilyAll {
		return
	}
	drv, sch := "ssh", "ssh"
	switch fam {
	case FamilySerial:
		drv, sch = "serial", "serial"
	case FamilyDesktop:
		drv, sch = "mydesk", "mydesk"
	case FamilyVirt:
		drv, sch = "pve", "pve"
	case FamilyVFS:
		drv, sch = "sftp", "sftp"
	case FamilyRaw:
		drv, sch = "tcp", "tcp"
	case FamilyShell:
		drv, sch = "ssh", "ssh"
	}
	caps := CapabilitiesForDriver(drv, sch)
	a.DraftState.SelectedCategory.Set(string(fam))
	a.DraftState.SelectedDriver.Set(drv)
	a.DraftState.SelectedScheme.Set(sch)
	a.DraftState.InitialView.Set(string(caps.DefaultView))
}

// MigrateExplorerFolderProtoSpecsOnRename rewrites per-folder protocol specs and active Explorer focus when `oldNorm` is renamed to `newNorm`.
func (a *AppState) MigrateExplorerFolderProtoSpecsOnRename(oldNorm, newNorm string) {
	if a == nil || oldNorm == "" || oldNorm == newNorm {
		return
	}
	rewrite := func(p string) string {
		if p == oldNorm {
			return newNorm
		}
		if strings.HasPrefix(p, oldNorm+"/") {
			if newNorm == "" {
				return strings.TrimPrefix(p, oldNorm+"/")
			}
			return newNorm + strings.TrimPrefix(p, oldNorm)
		}
		return p
	}
	sig := a.ExplorerFolderProtoSpecsSignal()
	prev := sig.Peek()
	if len(prev) > 0 {
		next := make(map[string]vault.ExplorerFolderProtoSpec, len(prev))
		for k, v := range prev {
			if k == ExplorerRootProtoKey {
				next[k] = v
				continue
			}
			rk := rewrite(k)
			if rk != "" {
				next[rk] = v
			}
		}
		sig.Set(next)
	}
	fSig := a.ExplorerFocusFolderSignal()
	if curF := fSig.Peek(); curF != "" {
		fp, fam, isProto := DecodeExplorerFocus(curF)
		rfp := rewrite(fp)
		if rfp != fp {
			if isProto {
				fSig.Set(EncodeExplorerProtoFocus(rfp, fam))
			} else {
				fSig.Set(rfp)
			}
		}
	}
}
