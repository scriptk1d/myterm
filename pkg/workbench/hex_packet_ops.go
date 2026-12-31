/**
 * @file hex_packet_ops.go
 * @brief Hex packet analyzer single-frame export (.bin/.hex.txt/.json), 1-click replay, edit-and-replay modal,
 *        and live forward/reverse auto-follow controller.
 * @ingroup workbench
 */
package workbench

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/framer"
	"myterm/pkg/protocol"
)

// HexReplayModalState holds reactive fields for the "Modify & Replay Single Packet" modal dialog.
type HexReplayModalState struct {
	Open          *ui.Signal[bool]
	TabID         string
	SourceSeq     *ui.Signal[uint64]
	SourceMeta    *ui.Signal[string]
	EditMode      *ui.Signal[string] // "Hex" or "UTF-8"
	PayloadInput  *ui.Signal[string]
	BypassAutoCRC *ui.Signal[bool]
	RepeatStr     *ui.Signal[string]
	ErrorText     *ui.Signal[string]
}

// NewHexReplayModalState initializes the Edit & Replay single-frame dialog state.
func NewHexReplayModalState() *HexReplayModalState {
	return &HexReplayModalState{
		Open:          ui.NewSignal(false),
		SourceSeq:     ui.NewSignal[uint64](0),
		SourceMeta:    ui.NewSignal(""),
		EditMode:      ui.NewSignal("Hex"),
		PayloadInput:  ui.NewSignal(""),
		BypassAutoCRC: ui.NewSignal(true),
		RepeatStr:     ui.NewSignal("1"),
		ErrorText:     ui.NewSignal(""),
	}
}

func formatBytesSpacedUpperHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	const digits = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(digits[v>>4])
		sb.WriteByte(digits[v&0x0F])
	}
	return sb.String()
}

func decodeReplayModalPayload(mode, text string) ([]byte, error) {
	if mode == "UTF-8" {
		return []byte(text), nil
	}
	cleaned := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", "0x", "", "0X", "", ",", "", ":", "").Replace(strings.TrimSpace(text))
	if cleaned == "" {
		return nil, fmt.Errorf("hex payload cannot be empty")
	}
	if len(cleaned)%2 != 0 {
		return nil, fmt.Errorf("hex payload has odd nibble length (%d)", len(cleaned))
	}
	return hex.DecodeString(cleaned)
}

// ReplaySingleFrame immediately retransmits the exact captured bytes of fr (`fr.Raw`) over tab.
// Because captured wire frames already include any protocol CRC, `RawBypassCRC` is set to true so CRC isn't duplicated.
func (a *AppState) ReplaySingleFrame(tab *TabSession, fr FrameRow) error {
	if tab == nil {
		return fmt.Errorf("no active session tab")
	}
	if len(fr.Raw) == 0 {
		return fmt.Errorf("frame #%d has empty payload", fr.Seq)
	}
	cp := append([]byte(nil), fr.Raw...)
	opts := protocol.SendOptions{
		Broadcast:    tab.SendBroadcast.Peek(),
		TargetPeerID: tab.SelectedPeer.Peek(),
		RawBypassCRC: true,
		Meta:         map[string]string{"replay_of": strconv.FormatUint(fr.Seq, 10)},
	}
	a.transmitRawPacketOrStream(tab, cp, opts)
	a.StatusBanner.Set(fmt.Sprintf("Replayed Frame #%d (%d bytes)", fr.Seq, len(cp)))
	return nil
}

func (a *AppState) transmitRawPacketOrStream(tab *TabSession, payload []byte, opts protocol.SendOptions) {
	if tab == nil || len(payload) == 0 {
		return
	}
	if tab.IsLocalTerm && tab.Term != nil {
		tab.Term.Send(payload)
		return
	}
	ps := tab.Session()
	if ps == nil {
		return
	}
	if _, isPkt := ps.(protocol.PacketSession); isPkt {
		a.sendPayloadToTab(tab, payload, opts)
		return
	}
	if ss, isStream := ps.(protocol.StreamSession); isStream {
		_, _ = ss.Write(payload)
	}
}

// formatHexFrameMeta joins only non-empty frame metadata segments with a middle-dot separator.
func formatHexFrameMeta(seq uint64, direction, timeText string, nBytes int) string {
	parts := []string{fmt.Sprintf("Frame #%d", seq)}
	if d := strings.TrimSpace(direction); d != "" {
		parts = append(parts, d)
	}
	if t := strings.TrimSpace(timeText); t != "" {
		parts = append(parts, t)
	}
	parts = append(parts, fmt.Sprintf("%d bytes", nBytes))
	return strings.Join(parts, " · ")
}

// OpenHexEditAndReplayModal opens the Modify & Replay modal pre-loaded with fr's exact bytes.
func (a *AppState) OpenHexEditAndReplayModal(tab *TabSession, fr FrameRow) {
	if a == nil || tab == nil {
		return
	}
	if a.HexReplayModal == nil {
		a.HexReplayModal = NewHexReplayModalState()
	}
	m := a.HexReplayModal
	m.TabID = tab.ID
	m.SourceSeq.Set(fr.Seq)
	m.SourceMeta.Set(formatHexFrameMeta(fr.Seq, string(fr.Direction), fr.TimeText, len(fr.Raw)))
	m.EditMode.Set("Hex")
	m.PayloadInput.Set(formatBytesSpacedUpperHex(fr.Raw))
	m.BypassAutoCRC.Set(true)
	m.RepeatStr.Set("1")
	m.ErrorText.Set("")
	m.Open.Set(true)
}

// LoadFrameIntoComposer copies fr's bytes into the bottom Hex/UTF-8 composer bar for quick inline editing.
func (a *AppState) LoadFrameIntoComposer(tab *TabSession, fr FrameRow) {
	if tab == nil {
		return
	}
	tab.SendFormat.Set("Hex")
	tab.SendInput.Set(formatBytesSpacedUpperHex(fr.Raw))
	tab.SelectedSeq.Set(fr.Seq)
	a.StatusBanner.Set(fmt.Sprintf("Loaded Frame #%d (%d bytes) into composer", fr.Seq, len(fr.Raw)))
}

// ExportSingleFrameToFile exports a single captured FrameRow to savePath in "bin", "hex", or "json" format.
func (a *AppState) ExportSingleFrameToFile(tab *TabSession, fr FrameRow, format, savePath string) (string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if savePath == "" {
		baseDir := os.TempDir()
		if a != nil && a.Settings != nil && strings.TrimSpace(a.Settings.DefaultLogDir.Peek()) != "" {
			baseDir = a.Settings.DefaultLogDir.Peek()
		}
		ext := ".bin"
		switch format {
		case "hex":
			ext = ".hex.txt"
		case "json":
			ext = ".json"
		}
		savePath = filepath.Join(baseDir, fmt.Sprintf("frame_%d%s", fr.Seq, ext))
	}
	if err := os.MkdirAll(filepath.Dir(savePath), 0755); err != nil {
		return "", err
	}

	var outBytes []byte
	switch format {
	case "bin":
		outBytes = fr.Raw
	case "json":
		rec := map[string]any{
			"seq":        fr.Seq,
			"timestamp":  fr.TimeText,
			"delta":      fr.DeltaText,
			"direction":  string(fr.Direction),
			"peer":       fr.PeerAddr,
			"length":     len(fr.Raw),
			"hex":        formatBytesSpacedUpperHex(fr.Raw),
			"ascii":      fr.ASCIIText,
			"crc_status": fr.CRCStatus,
			"crc_detail": fr.CRCDetail,
		}
		var err error
		outBytes, err = json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return "", err
		}
	default: // "hex"
		var sb strings.Builder
		fmt.Fprintf(&sb, "# myterm Single Frame Export\n")
		if tab != nil {
			fmt.Fprintf(&sb, "# Session : %s\n", a.DisplayURIPeek(tab.RawURI))
		}
		fmt.Fprintf(&sb, "# Frame   : #%d (%s) @ %s (%s) · %d bytes\n", fr.Seq, fr.Direction, fr.TimeText, fr.DeltaText, len(fr.Raw))
		if fr.PeerAddr != "" {
			fmt.Fprintf(&sb, "# Peer    : %s\n", fr.PeerAddr)
		}
		if fr.CRCDetail != "" {
			fmt.Fprintf(&sb, "# CRC     : %s\n", fr.CRCDetail)
		}
		sb.WriteString("\n")
		sb.WriteString(FormatHexDumpBlock(fr.Raw))
		sb.WriteString("\n")
		outBytes = []byte(sb.String())
	}

	if err := os.WriteFile(savePath, outBytes, 0644); err != nil {
		return "", err
	}
	if a != nil {
		a.StatusBanner.Set(fmt.Sprintf("Exported Frame #%d (%d B) -> %s", fr.Seq, len(outBytes), savePath))
	}
	return savePath, nil
}

// PromptExportSingleFrame opens the Visual Save File Picker for exporting a single FrameRow.
func (a *AppState) PromptExportSingleFrame(tab *TabSession, fr FrameRow, format string) {
	ext := ".bin"
	switch format {
	case "hex":
		ext = ".hex.txt"
	case "json":
		ext = ".json"
	}
	defName := filepath.Join(os.TempDir(), fmt.Sprintf("frame_%d%s", fr.Seq, ext))
	a.OpenVisualFilePicker(PickerSaveFile, a.TP("hex.export_single"), defName, []string{ext}, func(chosen string) {
		_, _ = a.ExportSingleFrameToFile(tab, fr, format, chosen)
	})
}

// PopulateHexFrameContextMenu builds the right-click context menu on any row in the Hex packet table.
func (a *AppState) PopulateHexFrameContextMenu(m *ui.Menu, tab *TabSession, fr FrameRow) {
	tab.SelectedSeq.Set(fr.Seq)
	if tab.CapabilitiesPeek().AllowPacketTx {
		m.Item(a.TP("hex.replay_now")+fmt.Sprintf(" (#%d)", fr.Seq)).OnClick(func() {
			_ = a.ReplaySingleFrame(tab, fr)
		})
		m.Item(a.TP("hex.edit_replay")).OnClick(func() {
			a.OpenHexEditAndReplayModal(tab, fr)
		})
		m.Item(a.TP("hex.load_composer")).OnClick(func() {
			a.LoadFrameIntoComposer(tab, fr)
		})
		m.Separator()
	}
	m.Item(a.TP("hex.export_single_bin")).OnClick(func() {
		a.PromptExportSingleFrame(tab, fr, "bin")
	})
	m.Item(a.TP("hex.export_single_hex")).OnClick(func() {
		a.PromptExportSingleFrame(tab, fr, "hex")
	})
	m.Item(a.TP("hex.export_single_json")).OnClick(func() {
		a.PromptExportSingleFrame(tab, fr, "json")
	})
}

// RenderHexEditReplayModal mounts the Modify & Replay Single Packet dialog (supports single-frame export, 1-click replay, and in-place hex edit & replay).
func RenderHexEditReplayModal(app *AppState) {
	if app.HexReplayModal == nil {
		app.HexReplayModal = NewHexReplayModalState()
	}
	m := app.HexReplayModal

	ui.DialogBase(m.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "hexreplay.title", 800, 0)

		sendEdited := func() {
			rawBytes, err := decodeReplayModalPayload(m.EditMode.Peek(), m.PayloadInput.Peek())
			if err != nil {
				m.ErrorText.Set(err.Error())
				return
			}
			tab := app.findTabByIDPeek(m.TabID)
			if tab == nil {
				tab = app.ActiveTab()
			}
			if tab == nil {
				m.ErrorText.Set("Target session tab is closed")
				return
			}
			repeat, err := strconv.Atoi(strings.TrimSpace(m.RepeatStr.Peek()))
			if err != nil || repeat < 1 {
				repeat = 1
			}
			if repeat > 100 {
				repeat = 100
			}
			opts := protocol.SendOptions{
				Broadcast:    tab.SendBroadcast.Peek(),
				TargetPeerID: tab.SelectedPeer.Peek(),
				RawBypassCRC: m.BypassAutoCRC.Peek(),
				Meta:         map[string]string{"edited_replay_of": strconv.FormatUint(m.SourceSeq.Peek(), 10)},
			}
			for i := 0; i < repeat; i++ {
				cp := append([]byte(nil), rawBytes...)
				app.transmitRawPacketOrStream(tab, cp, opts)
			}
			if m.EditMode.Peek() == "Hex" {
				app.RecordPacketHistory(formatBytesSpacedUpperHex(rawBytes))
			}
			m.ErrorText.Set("")
			m.Open.Set(false)
			app.StatusBanner.Set(fmt.Sprintf("Sent modified Frame #%d (%d bytes × %d)", m.SourceSeq.Peek(), len(rawBytes), repeat))
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconTerminal, "hex.modal_title", "", nil, func() {
				m.Open.Set(false)
			})
			ui.Text(m.SourceMeta).
				Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))

			// Mode Switcher (Hex Bytes <-> UTF-8 Text) with automatic lossless conversion when switching!
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					curM := m.EditMode.Get()
					ui.Row().Style(s.Gap(6)).Children(func() {
						ChipButton("Hex Bytes", "01 03 00 00...", curM == "Hex", func() {
							if m.EditMode.Peek() == "UTF-8" {
								m.PayloadInput.Set(formatBytesSpacedUpperHex([]byte(m.PayloadInput.Peek())))
								m.EditMode.Set("Hex")
							}
						})
						ChipButton("UTF-8 / ASCII", "Text payload", curM == "UTF-8", func() {
							if m.EditMode.Peek() == "Hex" {
								if b, err := decodeReplayModalPayload("Hex", m.PayloadInput.Peek()); err == nil {
									m.PayloadInput.Set(string(b))
									m.EditMode.Set("UTF-8")
								}
							}
						})
					})
				})

				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.Text(func() string { return app.T("hex.modal_repeat") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.TextInput(m.RepeatStr).Keyboard(ui.KeyboardNumber).Style(s.Font("monospace"), s.Width(58))
				})
			})

			// 1-Click Checksum & Byte Helper Pills (Zero Manual CRC Calculation)
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				appendBytesToModal := func(extra []byte) {
					b, err := decodeReplayModalPayload(m.EditMode.Peek(), m.PayloadInput.Peek())
					if err != nil {
						return
					}
					b = append(b, extra...)
					m.EditMode.Set("Hex")
					m.PayloadInput.Set(formatBytesSpacedUpperHex(b))
				}
				ChipButton("+ CRC16-Modbus", "Append little-endian CRC16-Modbus", false, func() {
					if b, err := decodeReplayModalPayload(m.EditMode.Peek(), m.PayloadInput.Peek()); err == nil {
						c := framer.ComputeCRC16ModbusFast(b)
						appendBytesToModal([]byte{byte(c & 0xFF), byte(c >> 8)})
					}
				})
				ChipButton("+ CRC32", "Append little-endian IEEE CRC32", false, func() {
					if b, err := decodeReplayModalPayload(m.EditMode.Peek(), m.PayloadInput.Peek()); err == nil {
						c := crc32.ChecksumIEEE(b)
						appendBytesToModal([]byte{byte(c), byte(c >> 8), byte(c >> 16), byte(c >> 24)})
					}
				})
				ChipButton("+ CRLF", "Append 0D 0A", false, func() {
					appendBytesToModal([]byte{0x0D, 0x0A})
				})
				ChipButton("Modbus 03", "01 03 00 00 00 0A C5 CD", false, func() {
					m.EditMode.Set("Hex")
					m.PayloadInput.Set("01 03 00 00 00 0A C5 CD")
				})
				RenderPopupEditPillButton(app, "Edited Packet Payload", m.PayloadInput, false, nil)
			})

			ui.TextArea(m.PayloadInput).
				Label("Edited Packet Payload").
				Style(s.Font("monospace"), s.Width(s.Fill), s.Height(96))

			// Live Decoded Byte Count & Modbus-CRC16 / CRC32 Checksum Preview!
			ui.Dynamic(func() {
				mode := m.EditMode.Get()
				txt := m.PayloadInput.Get()
				b, err := decodeReplayModalPayload(mode, txt)
				preview := ""
				fg := s.Palette.TextMuted
				if err != nil {
					preview = "[!] " + err.Error()
					fg = s.Palette.Danger
				} else {
					crc16 := framer.ComputeCRC16ModbusFast(b)
					crc32v := crc32.ChecksumIEEE(b)
					preview = fmt.Sprintf("Length: %d bytes · CRC16-Modbus: 0x%04X · CRC32: 0x%08X", len(b), crc16, crc32v)
				}
				ui.Text(preview).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(fg))
			})

			ui.Checkbox(m.BypassAutoCRC, app.T("hex.modal_bypass_crc"))

			ui.Show(func() bool { return m.ErrorText.Get() != "" }, func() {
				ui.Text(m.ErrorText).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				SecondaryButton(app.T("conn.cancel"), func() {
					m.Open.Set(false)
				})
				ui.PrimaryButton(app.T("hex.modal_send_btn")).OnClick(sendEdited)
			})
		})
	})
}
