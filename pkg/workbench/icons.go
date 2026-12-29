/**
 * @file icons.go
 * @brief Pure-path 16x16 vector SVG icon registry and borderless workbench toolbar buttons.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"image"
	"image/png"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/appicon"
)

// Crisp 16x16 pure-path vector icons parsed once at startup for borderless workbench toolbars,
// protocol visual identity (MyDesk, RDP, VNC, SSH, S3, UART), multi-select Filer operations,
// host system monitor, containers/VMs, floating sub-windows, settings center, and window controls.
var (
	// IconAppBrand is the crisp vector cutout terminal emblem (safe even under monochrome `ui.Icon`).
	IconAppBrand = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2h11A1.5 1.5 0 0 1 15 3.5v9a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12.5v-9A1.5 1.5 0 0 1 2.5 2zm0 1.4v9.2h11V3.4zm1.4 2.1L7.3 8l-3.4 2.5-.85-1.15L5.1 8 3.05 6.65zM8 9.6h4.2V11H8z"/></svg>`))

	// AppBrandBitmap is the full-color anti-aliased RGBA `myterm` emblem decoded once from `appicon.PNG256()`.
	AppBrandBitmap = mustDecodeAppBrandBitmap()

	// IconProtoMyDesk is the dedicated MyDesk zero-trust E2EE remote desktop emblem (display screen + center security shield).
	IconProtoMyDesk = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.25 1.75h11.5c.69 0 1.25.56 1.25 1.25v7.5c0 .69-.56 1.25-1.25 1.25H9v1.5h2.5v1.25h-7v-1.25H7v-1.5H2.25C1.56 11.75 1 11.19 1 10.5V3c0-.69.56-1.25 1.25-1.25zm.25 1.5v7h11v-7zm5.5.85 2.85 1.1v2.1c0 1.65-1.18 2.86-2.85 3.35-1.67-.49-2.85-1.7-2.85-3.35V5.2zm-.35 3.65 1.85-1.85-.8-.8-1.05 1.05-.55-.55-.8.8z"/></svg>`))

	// IconProtoRDP is the dedicated Windows Remote Desktop (RDP 3389) 4-quadrant workstation display emblem.
	IconProtoRDP = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.25 1.75h11.5c.69 0 1.25.56 1.25 1.25v7.5c0 .69-.56 1.25-1.25 1.25H9v1.5h2.5v1.25h-7v-1.25H7v-1.5H2.25C1.56 11.75 1 11.19 1 10.5V3c0-.69.56-1.25 1.25-1.25zm.25 1.5v7h11v-7zm2.25 1.1h2.75v2H4.75zm3.5 0H11.25v2H8.25zm-3.5 2.65h2.75v2H4.75zm3.5 0H11.25v2H8.25z"/></svg>`))

	// IconProtoVNC is the dedicated VNC (RFB) dual-viewport remote screen emblem.
	IconProtoVNC = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5 1.75h8.75c.69 0 1.25.56 1.25 1.25v6.25c0 .69-.56 1.25-1.25 1.25H11.5v2.25c0 .69-.56 1.25-1.25 1.25H2.25C1.56 14 1 13.44 1 12.75V6.5c0-.69.56-1.25 1.25-1.25H3.75V3c0-.69.56-1.25 1.25-1.25zm.25 1.5V5.25h5c.69 0 1.25.56 1.25 1.25V9h2V3.25zm-2.75 3.5v5.75h7.5V6.75zm1.75 1.25 3.25 1.35-1.35.55.9 1.3-.8.55-.9-1.3-.85.95z"/></svg>`))

	// IconCheckSquare is a checked 16x16 multi-select checkbox vector icon.
	IconCheckSquare = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 1.75h10c.69 0 1.25.56 1.25 1.25v10c0 .69-.56 1.25-1.25 1.25H3A1.25 1.25 0 0 1 1.75 13V3C1.75 2.31 2.31 1.75 3 1.75zm3.88 8.94 4.72-4.72-1.06-1.06-3.66 3.66-1.72-1.72-1.06 1.06z"/></svg>`))

	// IconSquareEmpty is an unchecked 16x16 multi-select checkbox outline vector icon.
	IconSquareEmpty = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 1.75h10c.69 0 1.25.56 1.25 1.25v10c0 .69-.56 1.25-1.25 1.25H3A1.25 1.25 0 0 1 1.75 13V3C1.75 2.31 2.31 1.75 3 1.75zm.25 1.5v9.5h9.5v-9.5z"/></svg>`))

	// IconCopy is a 16x16 file/folder clipboard copy vector icon.
	IconCopy = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.25 1.75h6.5c.69 0 1.25.56 1.25 1.25v7.25c0 .69-.56 1.25-1.25 1.25H10.5v1.25c0 .69-.56 1.25-1.25 1.25h-6c-.69 0-1.25-.56-1.25-1.25V5.5c0-.69.56-1.25 1.25-1.25H4V3c0-.69.56-1.25 1.25-1.25zm.25 1.5v1h3.75c.69 0 1.25.56 1.25 1.25V10h1V3.25zm-2 2.5v6.75h5.5V5.75z"/></svg>`))

	// IconScissors is a 16x16 file/folder clipboard cut vector icon.
	IconScissors = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M4.25 2a2.25 2.25 0 1 1 1.79 3.61L7.9 7.47l4.35-4.35 1.06 1.06L8.96 8.53l4.35 4.35-1.06 1.06L7.9 9.59l-1.86 1.86A2.25 2.25 0 1 1 4.25 10c.3 0 .58.06.84.17L6.84 8.53 5.09 6.83c-.26.11-.54.17-.84.17A2.25 2.25 0 0 1 4.25 2zm0 1.35a.9.9 0 1 0 0 1.8.9.9 0 0 0 0-1.8zm0 8a.9.9 0 1 0 0 1.8.9.9 0 0 0 0-1.8z"/></svg>`))

	// IconClipboardPaste is a 16x16 paste clipboard items vector icon.
	IconClipboardPaste = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.75 1.5h4.5c.41 0 .75.34.75.75V3h1.75c.69 0 1.25.56 1.25 1.25v9.25c0 .69-.56 1.25-1.25 1.25H3.25C2.56 14.75 2 14.19 2 13.5V4.25C2 3.56 2.56 3 3.25 3H5v-.75c0-.41.34-.75.75-.75zm.75 1.25v1h3v-1zm-3 1.75v8.75h9V4.5H11v.75c0 .41-.34.75-.75.75h-4.5A.75.75 0 0 1 5 5.25V4.5zm2 3.25h5v1.35h-5zm0 2.5h3.5v1.35H5.5z"/></svg>`))

	// IconArchiveZip is a 16x16 cross-platform ZIP archive pack/extract vector icon.
	IconArchiveZip = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 1.75h10c.69 0 1.25.56 1.25 1.25v10c0 .69-.56 1.25-1.25 1.25H3A1.25 1.25 0 0 1 1.75 13V3C1.75 2.31 2.31 1.75 3 1.75zm.25 1.5v9.5h9.5v-9.5zM7 3.75h1.25V5H7zm1.25 1.25H9.5v1.25H8.25zM7 6.25h1.25V7.5H7zm1.25 1.25H9.5v1.25H8.25zM6.75 9.25h2.75v2.75H6.75z"/></svg>`))

	// IconFilePlus is a 16x16 create new empty file vector icon.
	IconFilePlus = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3.5 1.75h5.69L12.5 5.06v8.69a.75.75 0 0 1-.75.75h-8.25a.75.75 0 0 1-.75-.75V2.5c0-.41.34-.75.75-.75zm.75 1.5v9.75h6.75V5.75H8.5V3.25zm2.75 3.5h1.5v1.75h1.75V10H8.5v1.75H7V10H5.25V8.5H7z"/></svg>`))

	// IconArrowLeft is a 16x16 directory history Back vector icon.
	IconArrowLeft = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M7.25 3.25 2.5 8l4.75 4.75 1.06-1.06-2.94-2.94H13.5v-1.5H5.37l2.94-2.94z"/></svg>`))

	// IconArrowRight is a 16x16 directory history Forward vector icon.
	IconArrowRight = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8.75 3.25 7.69 4.31l2.94 2.94H2.5v1.5h8.13l-2.94 2.94 1.06 1.06L13.5 8z"/></svg>`))

	// IconLedBlink is a 16x16 physical network port LED identification beacon icon.
	IconLedBlink = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M7.25 1h1.5v2.25h-1.5zM3.05 2.75l1.06-1.06 1.6 1.6-1.06 1.06zm8.84 1.6-1.06-1.06 1.6-1.6 1.06 1.06zM8 4.5a3.5 3.5 0 0 1 2 6.37V13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1v-2.13A3.5 3.5 0 0 1 8 4.5zm-1.25 10h2.5v1h-2.5zM1 7.25h2.25v1.5H1zm11.75 0H15v1.5h-2.25z"/></svg>`))

	// IconInfo is a 16x16 circular progressive-disclosure help/details icon (ISO 9241-115:2024).
	IconInfo = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.4a6.6 6.6 0 1 0 0 13.2A6.6 6.6 0 0 0 8 1.4zM8 0a8 8 0 1 1 0 16A8 8 0 0 1 8 0zm-.75 6.8h1.5v5h-1.5v-5zm0-2.5h1.5v1.5h-1.5V4.3z"/></svg>`))

	IconMenu = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2 3.5h12V5H2zm0 3.75h12v1.5H2zM2 11h12v1.5H2z"/></svg>`))
	IconWinMinimize = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 7.5h10v1.2H3z"/></svg>`))
	IconWinMaximize = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 3h10v10H3zm1.2 1.2v7.6h7.6V4.2z"/></svg>`))
	IconWinRestore = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5 2.5h8.5V11H11v2.5H2.5V5H5zm1.2 1.2V5H11v4.8h1.3V3.7zM3.7 6.2v6.1h6.1V6.2z"/></svg>`))

	IconPlus = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M7.25 2.5h1.5v4.75h4.75v1.5H8.75v4.75h-1.5V8.75H2.5v-1.5h4.75z"/></svg>`))
	IconChevronUp = ui.MustParseSVG([]byte(`<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 10l4-4 4 4"/></svg>`))
	IconMoreDots  = ui.MustParseSVG([]byte(`<svg viewBox="0 0 16 16" fill="currentColor"><circle cx="3.2" cy="8" r="1.3"/><circle cx="8" cy="8" r="1.3"/><circle cx="12.8" cy="8" r="1.3"/></svg>`))
	IconChevronDown = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M4.22 5.97a.75.75 0 0 1 1.06 0L8 8.69l2.72-2.72a.75.75 0 1 1 1.06 1.06l-3.25 3.25a.75.75 0 0 1-1.06 0L4.22 7.03a.75.75 0 0 1 0-1.06z"/></svg>`))
	IconChevronRight = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.97 3.22a.75.75 0 0 1 1.06 0l4.25 4.25a.75.75 0 0 1 0 1.06l-4.25 4.25a.75.75 0 0 1-1.06-1.06L9.69 8 5.97 4.28a.75.75 0 0 1 0-1.06z"/></svg>`))
	IconClose = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M4.28 3.22a.75.75 0 0 0-1.06 1.06L6.94 8l-3.72 3.72a.75.75 0 1 0 1.06 1.06L8 9.06l3.72 3.72a.75.75 0 1 0 1.06-1.06L9.06 8l3.72-3.72a.75.75 0 0 0-1.06-1.06L8 6.94z"/></svg>`))
	IconSearch = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M6.75 2a4.75 4.75 0 1 0 2.97 8.46l3.16 3.16a.75.75 0 1 0 1.06-1.06l-3.16-3.16A4.75 4.75 0 0 0 6.75 2zm-3.25 4.75a3.25 3.25 0 1 1 6.5 0 3.25 3.25 0 0 1-6.5 0z"/></svg>`))
	IconCommand = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5 2a2.5 2.5 0 0 0 0 5h1v2H5a2.5 2.5 0 1 0 2.5 2.5v-1h1v1A2.5 2.5 0 1 0 11 9h-1V7h1a2.5 2.5 0 1 0-2.5-2.5v1h-1v-1A2.5 2.5 0 0 0 5 2zm1 3.5H5a1 1 0 1 1 1-1zm1.5 1.5h1v2h-1zm2.5-1.5v-1a1 1 0 1 1 1 1zM6 10.5v1a1 1 0 1 1-1-1zm4 0h1a1 1 0 1 1-1 1z"/></svg>`))

	IconSidebarLeft = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2.5h11A1.5 1.5 0 0 1 15 4v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12V4a1.5 1.5 0 0 1 1.5-1.5zm3.5 1.5H2.5v8H6zm1.5 8h6V4h-6z"/></svg>`))
	IconSidebarRight = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2.5h11A1.5 1.5 0 0 1 15 4v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12V4a1.5 1.5 0 0 1 1.5-1.5zm0 1.5v8h6V4zm7.5 8h3.5V4H10z"/></svg>`))
	IconPanelBottom = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2.5h11A1.5 1.5 0 0 1 15 4v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12V4a1.5 1.5 0 0 1 1.5-1.5zm0 1.5v4.5h11V4zm0 6V12h11v-2z"/></svg>`))
	IconSplitH = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2.5h11A1.5 1.5 0 0 1 15 4v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12V4a1.5 1.5 0 0 1 1.5-1.5zm0 1.5v8h4.75V4zm6.25 8h4.75V4H8.75z"/></svg>`))
	IconSplitV = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2.5h11A1.5 1.5 0 0 1 15 4v8a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12V4a1.5 1.5 0 0 1 1.5-1.5zm0 1.5v3.25h11V4zm0 4.75V12h11V8.75z"/></svg>`))
	IconClone = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M4.5 2h7A1.5 1.5 0 0 1 13 3.5v7a1.5 1.5 0 0 1-1.5 1.5H10v1.5A1.5 1.5 0 0 1 8.5 15h-6A1.5 1.5 0 0 1 1 13.5v-6A1.5 1.5 0 0 1 2.5 6H4V3.5A1.5 1.5 0 0 1 4.5 2zm1 1.5V6h3A1.5 1.5 0 0 1 10 7.5v3h1.5v-7zm-3 4v6h6v-6z"/></svg>`))
	IconMaximize = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.75 2h3.5v1.5H3.5v2.75H2V2.75A.75.75 0 0 1 2.75 2zm7 0h3.5a.75.75 0 0 1 .75.75v3.5h-1.5V3.5H9.75zM3.5 9.75v2.75h2.75V14h-3.5a.75.75 0 0 1-.75-.75v-3.5zm9 2.75V9.75H14v3.5a.75.75 0 0 1-.75.75h-3.5v-1.5z"/></svg>`))
	IconDockMove = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2 2.75A.75.75 0 0 1 2.75 2h4v5h-4.75zm0 6.25h4.75v5h-4A.75.75 0 0 1 2 13.25zM8.25 2h5a.75.75 0 0 1 .75.75V7h-5.75zm0 7H14v4.25a.75.75 0 0 1-.75.75h-5z"/></svg>`))
	IconFloat = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M9.5 2H14v4.5h-1.5V4.56L7.78 9.28 6.72 8.22l4.72-4.72H9.5zM3.5 3.5h4V5h-4v7.5H11v-4h1.5v4A1.5 1.5 0 0 1 11 14H3.5A1.5 1.5 0 0 1 2 12.5V5a1.5 1.5 0 0 1 1.5-1.5z"/></svg>`))
	IconDockIn = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M13.28 2.72a.75.75 0 0 1 0 1.06L9.56 7.5H12V9H7V4h1.5v2.44l3.72-3.72a.75.75 0 0 1 1.06 0zM3.5 3.5h2.5V5H3.5v7.5H11V10h1.5v2.5A1.5 1.5 0 0 1 11 14H3.5A1.5 1.5 0 0 1 2 12.5V5a1.5 1.5 0 0 1 1.5-1.5z"/></svg>`))

	IconExplorer = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM3 8a5 5 0 1 1 10 0A5 5 0 0 1 3 8zm7.85-2.85-4.1 1.6-1.6 4.1 4.1-1.6z"/></svg>`))
	IconFolder = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M1.75 2.5h4.19l1.5 1.5h6.81c.41 0 .75.34.75.75v7.75c0 .41-.34.75-.75.75H1.75A.75.75 0 0 1 1 12.5V3.25c0-.41.34-.75.75-.75z"/></svg>`))
	IconFolderOpen = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M1.75 2.5h4.19l1.5 1.5h6.06c.41 0 .75.34.75.75V6H3.35L1.25 12.1V3.25c0-.41.34-.75.75-.75zm1.95 4.75h11.3l-1.85 5.75a.75.75 0 0 1-.71.5H1.85z"/></svg>`))
	IconFile = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3.5 1.75h5.69L12.5 5.06v8.69a.75.75 0 0 1-.75.75h-8.25a.75.75 0 0 1-.75-.75V2.5c0-.41.34-.75.75-.75zm.75 1.5v9.75h6.75V5.75H8.5V3.25z"/></svg>`))
	IconOutline = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2 3.25h1.5v1.5H2zm3 0h9v1.5H5zm-3 4h1.5v1.5H2zm3 0h9v1.5H5zm-3 4h1.5v1.5H2zm3 0h9v1.5H5z"/></svg>`))
	IconBolt = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M9.2 1.5 3.5 8.8h3.8l-.9 5.7 5.7-7.3H8.3z"/></svg>`))
	IconTunnel = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M10.5 2.5 14 6l-3.5 3.5V7H5.5v2.5L2 6l3.5-3.5V5h5zm-5 4.5v2h5v-2L14 10.5 10.5 14v-2.5h-5V14L2 10.5z"/></svg>`))
	IconPeers = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.5 3a2.25 2.25 0 1 1 0 4.5 2.25 2.25 0 0 1 0-4.5zm5.5.75a1.75 1.75 0 1 1 0 3.5 1.75 1.75 0 0 1 0-3.5zM2 11.75C2 9.95 3.57 8.5 5.5 8.5s3.5 1.45 3.5 3.25v1.25H2zm8 .25c0-.95-.36-1.8-.95-2.45.55-.35 1.22-.55 1.95-.55 1.66 0 3 1.23 3 2.75V13h-4z"/></svg>`))
	IconServer = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2h11A1.5 1.5 0 0 1 15 3.5v2A1.5 1.5 0 0 1 13.5 7h-11A1.5 1.5 0 0 1 1 5.5v-2A1.5 1.5 0 0 1 2.5 2zm0 1.5v2h11v-2zm1.5.5h1.5v1H4zm-1.5 5h11A1.5 1.5 0 0 1 15 10.5v2a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 12.5v-2A1.5 1.5 0 0 1 2.5 9zm0 1.5v2h11v-2zm1.5.5h1.5v1H4z"/></svg>`))
	IconDatabase = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.5C4.41 1.5 2 2.73 2 4.25v7.5c0 1.52 2.41 2.75 6 2.75s6-1.23 6-2.75v-7.5C14 2.73 11.59 1.5 8 1.5zm0 1.35c2.77 0 4.5.77 4.5 1.4s-1.73 1.4-4.5 1.4-4.5-.77-4.5-1.4 1.73-1.4 4.5-1.4zM3.5 6.38c1.1.57 2.71.92 4.5.92s3.4-.35 4.5-.92v1.87c0 .63-1.73 1.4-4.5 1.4s-4.5-.77-4.5-1.4zm0 3.75c1.1.57 2.71.92 4.5.92s3.4-.35 4.5-.92v1.62c0 .63-1.73 1.4-4.5 1.4s-4.5-.77-4.5-1.4z"/></svg>`))
	IconContainer = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.25 2 4.5v7l6 3.25 6-3.25v-7zm0 1.58 4.32 2.34L8 7.51 3.68 5.17zM3.35 6.46l3.97 2.15v4.36l-3.97-2.15zm5.33 6.51V8.61l3.97-2.15v4.36z"/></svg>`))
	IconDisplay = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 2h11A1.5 1.5 0 0 1 15 3.5v7a1.5 1.5 0 0 1-1.5 1.5H9v1.5h2.25V15h-6.5v-1.5H7V12H2.5A1.5 1.5 0 0 1 1 10.5v-7A1.5 1.5 0 0 1 2.5 2zm0 1.5v7h11v-7z"/></svg>`))

	IconUpload = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2 3.75 6.25l1.06 1.06 2.44-2.44V11h1.5V4.87l2.44 2.44 1.06-1.06zM2.5 12.5h11V14h-11z"/></svg>`))
	IconDownload = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M7.25 2h1.5v6.13l2.44-2.44 1.06 1.06L8 11 3.75 6.75l1.06-1.06 2.44 2.44zM2.5 12.5h11V14h-11z"/></svg>`))
	IconNewFolder = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M1.75 2.5h4.19l1.5 1.5h6.81c.41 0 .75.34.75.75v7.75c0 .41-.34.75-.75.75H1.75A.75.75 0 0 1 1 12.5V3.25c0-.41.34-.75.75-.75zm5.5 3.75V8H5.5v1.5h1.75v1.75h1.5V9.5h1.75V8H8.75V6.25z"/></svg>`))
	IconTrash = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M6 2h4l.5 1.25h3v1.5h-1v8.25A1.5 1.5 0 0 1 11 14.5H5A1.5 1.5 0 0 1 3.5 13V4.75h-1v-1.5h3zm-1 2.75V13h6V4.75z"/></svg>`))
	IconRefresh = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2.5a5.5 5.5 0 0 1 4.66 2.58V3h1.5v4.5H9.66V6h2.06A4 4 0 1 0 12 8.5h1.5A5.5 5.5 0 1 1 8 2.5z"/></svg>`))
	IconArrowUp = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2.5 3.25 7.25l1.06 1.06 2.94-2.94V13.5h1.5V5.37l2.94 2.94 1.06-1.06z"/></svg>`))
	IconHome = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2 1.75 7.5h1.75v6h3.5v-3.75h2V13.5h3.5v-6h1.75z"/></svg>`))
	IconSave = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.75 2h8.69L14 4.56v8.69a.75.75 0 0 1-.75.75H2.75a.75.75 0 0 1-.75-.75V2.75A.75.75 0 0 1 2.75 2zm2.25 1.5v3h5v-3zm-.5 5.5v3.5h7V9z"/></svg>`))
	IconLock = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.75A3.25 3.25 0 0 0 4.75 5v2H3.5a.75.75 0 0 0-.75.75v5.5c0 .41.34.75-.75.75h9a.75.75 0 0 0 .75-.75v-5.5A.75.75 0 0 0 12.5 7h-1.25V5A3.25 3.25 0 0 0 8 1.75zM6.25 7V5a1.75 1.75 0 1 1 3.5 0v2z"/></svg>`))
	IconTerminal = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.5 3h11A1.5 1.5 0 0 1 15 4.5v7a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 1 11.5v-7A1.5 1.5 0 0 1 2.5 3zm1.22 2.47L6.25 8l-2.53 2.53 1.06 1.06L8.37 8 4.78 4.41zM8 10.25h4v1.5H8z"/></svg>`))
	IconShare = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M11.5 1.75a2.25 2.25 0 1 0-1.93 3.4L5.69 7.1a2.25 2.25 0 1 0 0 1.8l3.88 1.95a2.25 2.25 0 1 0 .67-1.34L6.36 7.56a2.3 2.3 0 0 0 0-.48l3.88-1.95A2.25 2.25 0 0 0 11.5 1.75z"/></svg>`))
	IconStar = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.5l1.95 4.15 4.55.62-3.32 3.18.81 4.55L8 11.82 3.99 14l.81-4.55L1.5 6.27l4.55-.62z"/></svg>`))
	IconGlobe = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.5a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13zm-.75 1.6A5.02 5.02 0 0 0 3.1 7.25h4.15V3.1zm1.5 0v4.15h4.15A5.02 5.02 0 0 0 8.75 3.1zM3.1 8.75a5.02 5.02 0 0 0 4.15 4.15V8.75H3.1zm5.65 0v4.15a5.02 5.02 0 0 0 4.15-4.15H8.75z"/></svg>`))
	IconRelay = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M11.22 2.22a.75.75 0 0 1 1.06 0l2.5 2.5a.75.75 0 0 1 0 1.06l-2.5 2.5a.75.75 0 1 1-1.06-1.06l1.22-1.22H3.5a.75.75 0 0 1 0-1.5h8.94l-1.22-1.22a.75.75 0 0 1 0-1.06zm-6.44 5.5a.75.75 0 0 1 0 1.06L3.56 10H12.5a.75.75 0 0 1 0 1.5H3.56l1.22 1.22a.75.75 0 1 1-1.06 1.06l-2.5-2.5a.75.75 0 0 1 0 1.06l2.5-2.5a.75.75 0 0 1 1.06 0z"/></svg>`))
	IconEye = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 3C4.36 3 1.58 5.46.6 8c.98 2.54 3.76 5 7.4 5s6.42-2.46 7.4-5c-.98-2.54-3.76-5-7.4-5zm0 8.2A3.2 3.2 0 1 1 8 4.8a3.2 3.2 0 0 1 0 6.4zm0-5A1.8 1.8 0 1 0 8 9.8 1.8 1.8 0 0 0 8 6.2z"/></svg>`))
	IconEyeOff = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M2.22 1.72a.75.75 0 0 0-1.06 1.06l2.03 2.03C1.96 5.72 1.05 6.84.6 8c.98 2.54 3.76 5 7.4 5 1.48 0 2.83-.41 3.99-1.08l1.79 1.79a.75.75 0 1 0 1.06-1.06zM8 11.2A3.2 3.2 0 0 1 4.8 8c0-.53.13-1.03.36-1.47l1.15 1.15a1.8 1.8 0 0 0 2.01 2.01l1.15 1.15c-.44.23-.94.36-1.47.36zM8 3c-1.15 0-2.22.25-3.18.68l1.23 1.23A3.2 3.2 0 0 1 11.2 8c0 .69-.22 1.33-.59 1.85l1.88 1.88C13.79 10.74 14.82 9.45 15.4 8c-.98-2.54-3.76-5-7.4-5z"/></svg>`))
	IconHistory = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 2a6 6 0 1 1-5.2 9H4.3a4.5 4.5 0 1 0 .9-5.8L6.8 6.8H2.2V2.2l1.95 1.95A5.98 5.98 0 0 1 8 2zm-.75 2.75h1.5v3.19l2.28 1.32-.75 1.3-3.03-1.75z"/></svg>`))
	IconSettings = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M6.8 1.5h2.4l.35 1.72c.38.14.74.34 1.06.59l1.66-.58 1.2 2.08-1.31 1.14c.06.2.09.4.09.55s-.03.35-.09.55l1.31 1.14-1.2 2.08-1.66-.58c-.32.25-.68.45-1.06.59L9.2 13.5H6.8l-.35-1.72a4.6 4.6 0 0 1-1.06-.59l-1.66.58-1.2-2.08 1.31-1.14A3.4 3.4 0 0 1 3.75 8c0-.15.03.35.09.55L2.53 6.31l1.2-2.08 1.66.58c.32-.25.68-.45 1.06-.59zM8 5.75a2.25 2.25 0 1 0 0 4.5 2.25 2.25 0 0 0 0-4.5z"/></svg>`))
	IconShield = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.25 2.25 3.5v4.25c0 3.75 2.45 6.45 5.75 7.5 3.3-1.05 5.75-3.75 5.75-7.5V3.5zm-.6 9.35L4.85 8.05l1.06-1.06 1.49 1.49 3.19-3.19 1.06 1.06z"/></svg>`))
	IconEdit = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M11.65 1.85a1.5 1.5 0 0 1 2.12 0l.38.38a1.5 1.5 0 0 1 0 2.12l-8.3 8.3L2.5 13.5l.85-3.35zM10.94 4.68l-6.4 6.4-.34 1.36 1.36-.34 6.4-6.4z"/></svg>`))
	IconPin = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M9.82 1.72a.75.75 0 0 1 1.06 0l3.4 3.4a.75.75 0 0 1-.23 1.2l-2.3.92-.82 2.46a.75.75 0 0 1-1.24.29L7.63 7.93 3.59 11.97l-.56 1.5-1-1 1.5-.56 4.04-4.04-2.06-2.06a.75.75 0 0 1 .29-1.24l2.46-.82.92-2.3a.75.75 0 0 1 .64-.48z"/></svg>`))
	IconSort = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M4.75 2.5 2 5.25l1.06 1.06.94-.94V13.5h1.5V5.37l.94.94 1.06-1.06zm6.5 11L14 10.75l-1.06-1.06-.94.94V2.5h-1.5v8.13l-.94-.94-1.06 1.06z"/></svg>`))
	IconNote = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M3 1.75h7.19L13.5 5.06v8.69a.75.75 0 0 1-.75.75H3a.75.75 0 0 1-.75-.75V2.5c0-.41.34-.75.75-.75zm1.5 4v1.3h7v-1.3zm0 2.75v1.3h7V8.5zm0 2.75v1.3h4.5v-1.3z"/></svg>`))
	IconCpu = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.25 1h1.5v1.75h2.5V1h1.5v1.75h1.5c.83 0 1.5.67 1.5 1.5v1.5H15.5v1.5h-1.75v2.5H15.5v1.5h-1.75v1.5c0 .83-.67 1.5-1.5 1.5h-1.5V16h-1.5v-1.75h-2.5V16h-1.5v-1.75h-1.5a1.5 1.5 0 0 1-1.5-1.5v-1.5H.5v-1.5h1.75v-2.5H.5v-1.5h1.75v-1.5c0-.83.67-1.5 1.5-1.5h1.5zm-1.5 3.25v8.5h8.5v-8.5zm2 2h4.5v4.5h-4.5z"/></svg>`))
	IconLink = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M6.88 9.12a.75.75 0 0 1 0 1.06l-1.5 1.5a2.5 2.5 0 0 1-3.54-3.54l2-2a2.5 2.5 0 0 1 3.54 0 .75.75 0 1 1-1.06 1.06 1 1 0 0 0-1.42 0l-2 2a1 1 0 0 0 1.42 1.42l1.5-1.5a.75.75 0 0 1 1.06 0zm2.24-2.24a.75.75 0 0 1 0-1.06l1.5-1.5a2.5 2.5 0 1 1 3.54 3.54l-2 2a2.5 2.5 0 0 1-3.54 0 .75.75 0 1 1 1.06-1.06 1 1 0 0 0 1.42 0l2-2a1 1 0 1 0-1.42-1.42l-1.5 1.5a.75.75 0 0 1-1.06 0z"/></svg>`))
	IconKey = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M10.5 1.5a4 4 0 0 0-3.87 5.02L1.5 11.65V14.5h2.85l1.15-1.15v-1.5h1.5v-1.5h1.35l1.13-1.13A4 4 0 1 0 10.5 1.5zm1 1.75a1.25 1.25 0 1 1 0 2.5 1.25 1.25 0 0 1 0-2.5z"/></svg>`))
	IconCrypto = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M5.4 3.2 1.2 8l4.2 4.8 1.1-1-3.3-3.8 3.3-3.8zm5.2 0-1.1 1 3.3 3.8-3.3 3.8 1.1 1L14.8 8zm-1.7-.95-3.2 11.5 1.4.39 3.2-11.5z"/></svg>`))
	IconWarning = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M8 1.5a1.1 1.1 0 0 1 .96.56l5.9 10.5A1.1 1.1 0 0 1 13.9 14.2H2.1a1.1 1.1 0 0 1-.96-1.64l5.9-10.5A1.1 1.1 0 0 1 8 1.5zm0 3.75a.75.75 0 0 0-.75.75v3.25a.75.75 0 0 0 1.5 0V6a.75.75 0 0 0-.75-.75zm0 6.85a.85.85 0 1 0 0-1.7.85.85 0 0 0 0 1.7z"/></svg>`))
	IconSwap = ui.MustParseSVG([]byte(
		`<svg viewBox="0 0 16 16"><path d="M10.72 2.22a.75.75 0 0 1 1.06 0l2.5 2.5a.75.75 0 0 1 0 1.06l-2.5 2.5a.75.75 0 1 1-1.06-1.06l1.22-1.22H2.5a.75.75 0 0 1 0-1.5h9.44l-1.22-1.22a.75.75 0 0 1 0-1.06zM5.28 7.72a.75.75 0 0 1 0 1.06L4.06 10h9.44a.75.75 0 0 1 0 1.5H4.06l1.22 1.22a.75.75 0 1 1-1.06 1.06l-2.5-2.5a.75.75 0 0 1 0-1.06l2.5-2.5a.75.75 0 0 1 1.06 0z"/></svg>`))
)

// AllIcons returns every registered icon for automated SVG integrity testing.
func AllIcons() []*ui.SVG {
	return []*ui.SVG{
		IconAppBrand,
		IconProtoMyDesk, IconProtoRDP, IconProtoVNC,
		IconCheckSquare, IconSquareEmpty, IconCopy, IconScissors, IconClipboardPaste, IconArchiveZip, IconFilePlus,
		IconArrowLeft, IconArrowRight,
		IconMenu, IconWinMinimize, IconWinMaximize, IconWinRestore,
		IconPlus, IconChevronDown, IconChevronRight, IconClose, IconSearch, IconCommand,
		IconSidebarLeft, IconSidebarRight, IconPanelBottom, IconSplitH, IconSplitV, IconClone, IconMaximize, IconDockMove,
		IconFloat, IconDockIn,
		IconExplorer, IconFolder, IconFolderOpen, IconFile, IconOutline, IconBolt, IconTunnel, IconPeers, IconServer,
		IconDatabase, IconContainer, IconDisplay,
		IconUpload, IconDownload, IconNewFolder, IconTrash, IconRefresh, IconArrowUp, IconHome, IconSave,
		IconLock, IconTerminal, IconShare, IconStar, IconGlobe, IconRelay, IconEye, IconEyeOff, IconHistory,
		IconSettings, IconShield, IconEdit, IconPin, IconSort, IconNote, IconCpu, IconLink, IconKey, IconCrypto, IconWarning, IconSwap, IconLedBlink, IconInfo,
	}
}

// GhostIconButton renders a crisp, borderless 24x24 icon action button with tooltip.
func GhostIconButton(icon *ui.SVG, labelAndTip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	bg := s.Transparent
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
	}
	btn := ui.ButtonBase().
		Label(labelAndTip).
		Tooltip(labelAndTip).
		Style(
			s.Width(24),
			s.Height(24),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Icon(icon).Style(s.Width(13.5), s.Height(13.5))
	})
}

// GhostPillButton renders a compact borderless text/status pill without bulky native button outlines.
func GhostPillButton(text string, tip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	bg := s.Transparent
	weight := s.Regular
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
		weight = s.Semibold
	}
	btn := ui.ButtonBase().
		Label(text).
		Tooltip(tip).
		Style(
			s.Height(21),
			s.Padding(0, 7),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.Hover(s.Background(s.Palette.SurfaceHover)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Text(text).Style(
			s.FontSize(11),
			s.FontWeight(weight),
			s.TextColor(fg),
			s.SingleLine(true),
		)
	})
}

// BorderedSecondaryButton renders a standard bordered secondary action button aligned with
// ui.Button on disconnected/diagnostic overlay cards, highlighting with Accent border/text when active.
func BorderedSecondaryButton(text string, tip string, active bool, onClick func()) ui.Element {
	btn := ui.Button(text).Tooltip(tip).Style(s.Shrink(0))
	if active {
		btn = btn.Style(
			s.BorderColor(s.Palette.Accent),
			s.TextColor(s.Palette.Accent),
			s.Background(s.Palette.SurfaceHover),
		)
	}
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn
}

// BorderedPillButton renders a compact bordered pill button for dense sidebar/HUD diagnostic cards
// with legible border and text contrast across both dark and light themes.
func BorderedPillButton(text string, tip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.Text
	bg := s.Palette.Surface
	border := s.Palette.Border
	weight := s.Medium
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
		border = s.Palette.Accent
		weight = s.Semibold
	}
	btn := ui.ButtonBase().
		Label(text).
		Tooltip(tip).
		Style(
			s.Height(23),
			s.Padding(0, 8),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.BorderWidth(1),
			s.BorderColor(border),
			s.Background(bg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		ui.Text(text).Style(
			s.FontSize(11),
			s.FontWeight(weight),
			s.TextColor(fg),
			s.SingleLine(true),
		)
	})
}

func mustDecodeAppBrandBitmap() *ui.Bitmap {
	img, err := png.Decode(bytes.NewReader(appicon.PNG256()))
	if err != nil {
		img = image.NewRGBA(image.Rect(0, 0, 64, 64))
	}
	return ui.NewBitmap(img)
}

// RenderAppBrandLogo renders the full-color `myterm` application emblem (`AppBrandBitmap`) at `size` DIPs via `ui.Image`,
// avoiding `ui.Icon`'s monochrome text-color alpha mask.
func RenderAppBrandLogo(size float32) ui.Element {
	return ui.Image(AppBrandBitmap).Style(
		s.Width(size),
		s.Height(size),
		s.Radius(size*0.22),
		s.Shrink(0),
	)
}

// GhostIconTextPillButton renders a compact borderless status/toolbar pill combining a crisp vector SVG icon and text label.
func GhostIconTextPillButton(icon *ui.SVG, text string, tip string, active bool, onClick func()) ui.Element {
	fg := s.Palette.TextMuted
	bg := s.Transparent
	weight := s.Regular
	if active {
		fg = s.Palette.Accent
		bg = s.Palette.SurfaceHover
		weight = s.Semibold
	}
	btn := ui.ButtonBase().
		Label(text).
		Tooltip(tip).
		Style(
			s.Height(21),
			s.Padding(0, 7),
			s.Gap(4),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(bg),
			s.TextColor(fg),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		)
	if onClick != nil {
		btn = btn.OnClick(onClick)
	}
	return btn.Children(func() {
		if icon != nil {
			ui.Icon(icon).Style(s.Width(11.5), s.Height(11.5), s.TextColor(fg), s.Shrink(0))
		}
		ui.Text(text).Style(
			s.FontSize(11),
			s.FontWeight(weight),
			s.TextColor(fg),
			s.SingleLine(true),
		)
	})
}
