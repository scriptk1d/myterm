/**
 * @file table_sort_helpers.go
 * @brief Shared column-header sorting comparators and interactive clickable sort-header widgets
 *        across all `ui.Table` and virtualized `ui.List` views (Process Manager, Listening Ports,
 *        Sidebar Filer, Visual File Picker, S3/VFS Object Browser, Log Visualizer, Packet Analyzer,
 *        Hex Frame Inspector, Known Hosts, and Expect Rules).
 * @ingroup workbench
 */
package workbench

import (
	"sort"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/expectrule"
	"myterm/pkg/knownhosts"
	"myterm/pkg/netdiag"
	"myterm/pkg/protocol"
)

// CycleCustomSortColumn toggles ascending/descending when clicking the already-active column,
// or activates `colID` with `defaultDesc` on first click.
func CycleCustomSortColumn(sortBy *ui.Signal[string], sortDesc *ui.Signal[bool], colID string, defaultDesc bool) {
	if sortBy == nil || sortDesc == nil {
		return
	}
	if sortBy.Peek() == colID {
		sortDesc.Update(func(v bool) bool { return !v })
		return
	}
	sortBy.Set(colID)
	sortDesc.Set(defaultDesc)
}

// FormatColumnSortArrow returns a compact directional indicator for an active sort column.
func FormatColumnSortArrow(activeCol, colID string, desc bool) string {
	if activeCol != colID {
		return ""
	}
	if desc {
		return " ↓"
	}
	return " ↑"
}

// RenderSortableHeaderCell renders an interactive clickable column header button for virtualized `ui.List`
// tabular views (Listening Ports, S3/VFS Object Browser, and Log Visualizer).
func RenderSortableHeaderCell(label, colID, activeCol string, desc bool, width float32, grow bool, alignEnd bool, onClick func()) {
	isActive := activeCol == colID && colID != ""
	fg := s.Palette.TextMuted
	if isActive {
		fg = s.Palette.Accent
	}
	just := s.Start
	if alignEnd {
		just = s.End
	}
	btn := ui.ButtonBase().
		Label("Sort by " + label).
		Tooltip(label).
		Style(
			s.Height(24),
			s.Padding(0, 4),
			s.Radius(3),
			s.Align(s.Center),
			s.Justify(just),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.MinWidth(0),
		)
	if width > 0 {
		btn.Style(s.Width(width), s.Shrink(0))
	}
	if grow {
		btn.Style(s.Grow(1))
	}
	if onClick != nil {
		btn.OnClick(onClick)
	}
	btn.Children(func() {
		ui.Text(label + FormatColumnSortArrow(activeCol, colID, desc)).Style(
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.SingleLine(true),
		)
	})
}

// SortFilerItems sorts Filer rows by `"name"`, `"size"`, or `"mtime"` while keeping `".."` pinned at index 0
// and directories grouped cleanly ahead of regular files.
func SortFilerItems(items []FilerItem, order ui.SortOrder) []FilerItem {
	if len(items) <= 1 || order.Column == "" {
		return items
	}
	out := make([]FilerItem, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name == ".." || b.Name == ".." {
			return a.Name == ".." && b.Name != ".."
		}
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		var less bool
		switch col {
		case "size":
			if a.Size != b.Size {
				less = a.Size < b.Size
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		case "mtime", "modified":
			if a.ModUnix != b.ModUnix {
				less = a.ModUnix < b.ModUnix
			} else if a.ModStr != b.ModStr {
				less = a.ModStr < b.ModStr
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		default: // "name"
			la, lb := strings.ToLower(a.Name), strings.ToLower(b.Name)
			if la != lb {
				less = la < lb
			} else {
				less = a.Name < b.Name
			}
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

// SortVisualPickerEntries sorts Visual File Picker modal rows by `"name"` or `"size"` while keeping `".."` pinned
// and directories grouped ahead of files.
func SortVisualPickerEntries(items []VisualFilePickerEntry, order ui.SortOrder) []VisualFilePickerEntry {
	if len(items) <= 1 || order.Column == "" {
		return items
	}
	out := make([]VisualFilePickerEntry, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name == ".." || b.Name == ".." {
			return a.Name == ".." && b.Name != ".."
		}
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		var less bool
		switch col {
		case "size":
			if a.Size != b.Size {
				less = a.Size < b.Size
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		default:
			less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

// SortVFSFileEntries sorts S3 / VFS workbench entries by `"name"`, `"size"`, or `"mtime"` while keeping buckets/folders grouped first.
func SortVFSFileEntries(items []protocol.FileEntry, sortBy string, desc bool) []protocol.FileEntry {
	if len(items) <= 1 || sortBy == "" {
		return items
	}
	out := make([]protocol.FileEntry, len(items))
	copy(out, items)
	col := strings.ToLower(sortBy)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name == ".." || b.Name == ".." {
			return a.Name == ".." && b.Name != ".."
		}
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		var less bool
		switch col {
		case "size":
			if a.Size != b.Size {
				less = a.Size < b.Size
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		case "mtime", "modified":
			if !a.ModTime.Equal(b.ModTime) {
				less = a.ModTime.Before(b.ModTime)
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		default:
			less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if desc {
			return !less
		}
		return less
	})
	return out
}

// SortDiagPacketRows sorts Wireshark Packet Analyzer rows by clicked column ID (`seq`, `time`, `proto`, `src`, `dst`, `len`, `stream`, `info`).
func SortDiagPacketRows(items []netdiag.DiagPacketRow, order ui.SortOrder) []netdiag.DiagPacketRow {
	if len(items) <= 1 || order.Column == "" || (order.Column == "seq" && !order.Descending) {
		return items
	}
	out := make([]netdiag.DiagPacketRow, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch col {
		case "time":
			if !a.Timestamp.Equal(b.Timestamp) {
				less = a.Timestamp.Before(b.Timestamp)
			} else {
				less = a.Seq < b.Seq
			}
		case "proto":
			if a.Proto != b.Proto {
				less = a.Proto < b.Proto
			} else {
				less = a.Seq < b.Seq
			}
		case "src":
			if a.Source != b.Source {
				less = a.Source < b.Source
			} else {
				less = a.Seq < b.Seq
			}
		case "dst":
			if a.Dest != b.Dest {
				less = a.Dest < b.Dest
			} else {
				less = a.Seq < b.Seq
			}
		case "len":
			if a.Length != b.Length {
				less = a.Length < b.Length
			} else {
				less = a.Seq < b.Seq
			}
		case "stream":
			if a.StreamID != b.StreamID {
				less = a.StreamID < b.StreamID
			} else {
				less = a.Seq < b.Seq
			}
		case "info":
			if a.Summary != b.Summary {
				less = a.Summary < b.Summary
			} else {
				less = a.Seq < b.Seq
			}
		default: // "seq"
			less = a.Seq < b.Seq
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

// SortHexFrameRows sorts Protocol Hex Frame rows when a column header sort is active.
func SortHexFrameRows(items []FrameRow, order ui.SortOrder) []FrameRow {
	if len(items) <= 1 || order.Column == "" {
		return items
	}
	out := make([]FrameRow, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch col {
		case "time":
			if a.TimeText != b.TimeText {
				less = a.TimeText < b.TimeText
			} else {
				less = a.Seq < b.Seq
			}
		case "delta":
			if a.DeltaText != b.DeltaText {
				less = a.DeltaText < b.DeltaText
			} else {
				less = a.Seq < b.Seq
			}
		case "dir":
			if a.Direction != b.Direction {
				less = string(a.Direction) < string(b.Direction)
			} else {
				less = a.Seq < b.Seq
			}
		case "peer":
			if a.PeerAddr != b.PeerAddr {
				less = a.PeerAddr < b.PeerAddr
			} else {
				less = a.Seq < b.Seq
			}
		case "len":
			if a.Length != b.Length {
				less = a.Length < b.Length
			} else {
				less = a.Seq < b.Seq
			}
		case "hex":
			if a.HexPreview != b.HexPreview {
				less = a.HexPreview < b.HexPreview
			} else {
				less = a.Seq < b.Seq
			}
		case "ascii":
			if a.ASCIIText != b.ASCIIText {
				less = a.ASCIIText < b.ASCIIText
			} else {
				less = a.Seq < b.Seq
			}
		case "crc":
			if a.CRCDetail != b.CRCDetail {
				less = a.CRCDetail < b.CRCDetail
			} else {
				less = a.Seq < b.Seq
			}
		default: // "seq"
			less = a.Seq < b.Seq
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

// SortKnownHostEntries sorts SSH `known_hosts` table entries by `"host"`, `"type"`, or `"fp"`.
func SortKnownHostEntries(items []knownhosts.Entry, order ui.SortOrder) []knownhosts.Entry {
	if len(items) <= 1 || order.Column == "" {
		return items
	}
	out := make([]knownhosts.Entry, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch col {
		case "type":
			if a.KeyType != b.KeyType {
				less = a.KeyType < b.KeyType
			} else {
				less = strings.ToLower(a.HostPattern) < strings.ToLower(b.HostPattern)
			}
		case "fp":
			if a.Fingerprint != b.Fingerprint {
				less = a.Fingerprint < b.Fingerprint
			} else {
				less = strings.ToLower(a.HostPattern) < strings.ToLower(b.HostPattern)
			}
		default: // "host"
			less = strings.ToLower(a.HostPattern) < strings.ToLower(b.HostPattern)
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

// SortExpectRules sorts Expect -> Send rules by `"on"`, `"name"`, `"scope"`, `"match"`, or `"send"`.
func SortExpectRules(items []expectrule.Rule, order ui.SortOrder) []expectrule.Rule {
	if len(items) <= 1 || order.Column == "" {
		return items
	}
	out := make([]expectrule.Rule, len(items))
	copy(out, items)
	col := strings.ToLower(order.Column)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch col {
		case "on":
			if a.Enabled != b.Enabled {
				less = !a.Enabled && b.Enabled
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		case "scope":
			if a.ScopePattern != b.ScopePattern {
				less = strings.ToLower(a.ScopePattern) < strings.ToLower(b.ScopePattern)
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		case "match":
			if a.MatchPattern != b.MatchPattern {
				less = strings.ToLower(a.MatchPattern) < strings.ToLower(b.MatchPattern)
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		case "send":
			if a.SendResponse != b.SendResponse {
				less = strings.ToLower(a.SendResponse) < strings.ToLower(b.SendResponse)
			} else {
				less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
			}
		default: // "name"
			less = strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if order.Descending {
			return !less
		}
		return less
	})
	return out
}

func inspectorLogSeverityRank(ln parsedInspectorLogLine) int {
	if ln.IsErr {
		return 3
	}
	if ln.IsWarn {
		return 2
	}
	if ln.IsJSON {
		return 1
	}
	return 0
}

// SortInspectorLogLines sorts Log Visualizer lines by `"line"`, `"level"`, or `"msg"`.
func SortInspectorLogLines(items []parsedInspectorLogLine, sortBy string, desc bool) []parsedInspectorLogLine {
	if len(items) <= 1 || (sortBy == "" && !desc) || (sortBy == "line" && !desc) {
		return items
	}
	out := make([]parsedInspectorLogLine, len(items))
	copy(out, items)
	col := strings.ToLower(sortBy)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		var less bool
		switch col {
		case "level":
			ra, rb := inspectorLogSeverityRank(a), inspectorLogSeverityRank(b)
			if ra != rb {
				less = ra < rb
			} else {
				less = a.LineNum < b.LineNum
			}
		case "msg", "text":
			ta, tb := strings.ToLower(a.Text), strings.ToLower(b.Text)
			if ta != tb {
				less = ta < tb
			} else {
				less = a.LineNum < b.LineNum
			}
		default: // "line"
			less = a.LineNum < b.LineNum
		}
		if desc {
			return !less
		}
		return less
	})
	return out
}

// MountMockRemoteTab creates and activates a lightweight non-local TabSession with a preset TargetOS
// (`"windows"`, `"darwin"`, `"linux"`) without spawning a local shell PTY.
func (a *AppState) MountMockRemoteTab(id, title, uri, targetOS string) *TabSession {
	tab := a.newBlankTab(id, title, uri, "#38bdf8", ViewModeVT)
	if targetOS != "" {
		tab.targetOSAtomic.Store(targetOS)
		ensureTabTargetOSSignal(tab).Set(targetOS)
	}
	a.Tabs.Set([]*TabSession{tab})
	a.ActiveTabID.Set(tab.ID)
	return tab
}
