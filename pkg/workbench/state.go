// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file state.go
 * @brief Root reactive AppState and TabSession store driving sessions, vault persistence, and VFS.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	editor "github.com/scriptk1d/nothing/code"
	mygo "github.com/scriptk1d/nothing/desktop"
	command "github.com/scriptk1d/nothing/palette"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	terminal "myterm/pkg/vtterm"

	"myterm/pkg/asciicast"
	"myterm/pkg/cftunnel"
	"myterm/pkg/cmdblock"
	"myterm/pkg/dataprotect"
	"myterm/pkg/datasync"
	"myterm/pkg/expectrule"
	"myterm/pkg/framer"
	"myterm/pkg/httpfileshare"
	"myterm/pkg/ipmi"
	"myterm/pkg/k8sproto"
	"myterm/pkg/knownhosts"
	"myterm/pkg/memguard"
	"myterm/pkg/mydesk"
	"myterm/pkg/oskeychain"
	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/remotedesk"
	"myterm/pkg/serialvfs"
	"myterm/pkg/sshagent"
	"myterm/pkg/sysfallback"
	"myterm/pkg/transfer"
	"myterm/pkg/vault"
	"myterm/pkg/webshare"
	"myterm/pkg/xferqueue"
)

// TabKind distinguishes Terminal/Protocol tabs from built-in Code Editor tabs.
type TabKind string

const (
	TabKindSession   TabKind = "session"
	TabKindEditor    TabKind = "editor"
	TabKindPacket    TabKind = "packet"
	TabKindInspector TabKind = "inspector"
	TabKindCrypto    TabKind = "crypto"
)

// ViewMode controls how a protocol session tab renders its data in the center workspace.
type ViewMode string

const (
	ViewModeVT      ViewMode = "vt"      // GPU VT terminal (universal default)
	ViewModeHex     ViewMode = "hex"     // Virtualized ui.Table Hex/Frame Analyzer + Composer
	ViewModeSplit   ViewMode = "split"   // 50/50 Side-by-side VT Terminal + Live Hex Spy
	ViewModeVFS     ViewMode = "vfs"     // Dedicated Remote File System card for pure VFS protocols
	ViewModeDesktop ViewMode = "desktop" // Interactive GPU VNC (RFB 3.8) & RDP (X.224/MCS) Remote Desktop
	ViewModeDevice  ViewMode = "device"  // Unified Device Debugging Studio (Logcat, APK Manager, Port Rules, Telemetry)
)

// Bookmark represents an entry in the Explorer session list.
type Bookmark struct {
	ID          string
	Name        string
	Folder      string
	Group       string
	URI         string
	BadgeHex    string
	DefaultMode ViewMode
	FramerCfg   protocol.ConfigMap
	Notes       string
	Forwards    []vault.StoredPortForwardSpec
}

// FrameRow is an immutable UI row rendered in the virtualized Hex/Packet ui.Table.
type FrameRow struct {
	Seq        uint64
	TimeText   string
	DeltaText  string
	Direction  protocol.Direction
	PeerAddr   string
	Length     int
	HexPreview string
	ASCIIText  string
	CRCStatus  string
	CRCDetail  string
	Raw        []byte
}

// OutlineItem represents an entry in the Outline panel.
type OutlineItem struct {
	ID       uint64
	TimeText string
	Title    string
	Subtitle string
	FrameSeq uint64
	TermRow  int
}

// FilerItem represents a row in the unified Local/Remote VFS Filer table.
type FilerItem struct {
	Path    string
	Name    string
	IsDir   bool
	Size    int64
	SizeStr string
	ModStr  string
	ModUnix int64
	Mode    fs.FileMode
}

const (
	maxUIFramesPerTab = 10000
)

// TabSession holds all reactive UI state and live backend handles for one opened tab.
type TabSession struct {
	App               *AppState
	ID                string
	Kind              TabKind
	BoundServerTabID  string
	InspectorState    *InspectorViewState
	CryptoState       *CryptoLabStudioState
	CustomModuleID    string
	CustomSubKind     string
	CustomRender      func()
	CustomOnActivate  func()
	CustomOnClose     func() bool
	RawURI            string
	Title             *ui.Signal[string]
	Subtitle          *ui.Signal[string]
	BadgeHex          string
	BadgeColor        *ui.Signal[string]
	Pinned            *ui.Signal[bool]
	CustomTitleLocked *ui.Signal[bool]
	IsLocalTerm       bool

	// SessionRev bumps whenever async ProtoSess / Term handles attach or disconnect,
	// driving reactive re-evaluation of VT views and capability-gated UI controls.
	SessionRev *ui.Signal[uint64]

	// Connection lifecycle & in-place Enter-to-Reconnect state
	Disconnected     *ui.Signal[bool]
	Connecting       *ui.Signal[bool]
	DisconnectReason *ui.Signal[string]
	DisconnectedAt   *ui.Signal[string]
	SavedFramerCfg   protocol.ConfigMap
	SavedMiddlewares []protocol.TransportMiddleware
	BoundRemoteSSH   *protocol.SSHSession
	BoundParentTabID string
	connGen          atomic.Uint64

	workDirMu         sync.RWMutex
	lastWorkDir       string
	optimisticTyped   string
	optimisticTypedAt time.Time
	paintedCursorX    float32
	paintedCursorY    float32
	paintedCellW      float32
	paintedCellH      float32
	paintedPaneW      float32
	paintedPaneH      float32
	hasPaintedCursor  bool
	animCursorState   AnimatedCursorTelemetry

	EditorState      *editor.State
	EditorPath       string
	EditorRemote     protocol.VFSSession
	EditorDirty      *ui.Signal[bool]
	EditorCursorText *ui.Signal[string]
	EditorMetaText   *ui.Signal[string]
	EditorWrap       *ui.Signal[bool]
	EditorGoToDraft  *ui.Signal[string]

	Mode         *ui.Signal[string]
	SplitPercent *ui.Signal[float32]
	SyncChannel  *ui.Signal[int]

	StateText    *ui.Signal[string]
	StatsText    *ui.Signal[string]
	PeersList    *ui.Signal[[]protocol.PeerInfo]
	ForwardsList *ui.Signal[[]*protocol.PortForwardRule]
	SelectedPeer *ui.Signal[string]

	Term              *terminal.Terminal
	TermFocusSeq      *ui.Signal[uint64]
	termFocusMu       sync.Mutex
	FindBarOpen       *ui.Signal[bool]
	FindQuery         *ui.Signal[string]
	FindStatus        *ui.Signal[string]
	LocalComposerOn   *ui.Signal[bool]
	LocalCmdDraft     *ui.Signal[string]
	ComposeScope      *ui.Signal[string] // "current", "sync", "all"
	LastSelectedText  *ui.Signal[string]
	TermPromptPrefix  *ui.Signal[string]
	TermSuggestions   *ui.Signal[[]string]
	TermLSPItems      *ui.Signal[[]LSPCompletionItem]
	TermSuggestionIdx *ui.Signal[int]
	TermCursorAnchor  *ui.Signal[CursorPopupAnchor]
	suggestPending    atomic.Bool

	// Graphical Container/VM Manager & VNC/RDP Desktop per-tab state
	OpsState    *OpsManagerState
	DesktopView *RemoteDesktopViewState

	// Connected Host OS Telemetry & Per-Tab Target OS ("windows", "darwin", "linux")
	TargetOS           *ui.Signal[string]
	DetectedPVEVersion *ui.Signal[string]
	targetOSAtomic     atomic.Value
	osProbeInFlight    atomic.Bool
	HostInfo           *ui.Signal[HostTelemetrySnapshot]
	HostProbing        *ui.Signal[bool]
	hostDelta          *HostDeltaState

	// Per-tab lifecycle cancellation and closed guard
	lifecycleMu     sync.Mutex
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
	tabClosed       atomic.Bool

	PinDTR        *ui.Signal[bool]
	PinRTS        *ui.Signal[bool]
	ModemStatus   *ui.Signal[string]
	XYVariant     *ui.Signal[string]
	TransferMsg   *ui.Signal[string]
	ZModemActive  *ui.Signal[bool]
	StreamFilter  *TerminalStreamFilter
	LoggingActive *ui.Signal[bool]
	CastRecording *ui.Signal[bool]
	loggerMu      sync.Mutex
	diskLogger    *transfer.SessionLogger
	castRecorder  *asciicast.Recorder

	sessMu           sync.RWMutex
	ProtoSess        protocol.Session
	SerialBridge     *serialvfs.Bridge
	SerialVFSMounted *ui.Signal[bool]
	Pipeline         *framer.Pipeline

	Frames          *ui.Signal[[]FrameRow]
	FrameFilter     *ui.Signal[string]
	SelectedSeq     *ui.Signal[uint64]
	AutoScrollHex   *ui.Signal[bool]
	HexReverseOrder *ui.Signal[bool]
	PauseCapture    *ui.Signal[bool]

	SendInput      *ui.Signal[string]
	SendFormat     *ui.Signal[string]
	SendLineEnding *ui.Signal[string]
	SendBroadcast  *ui.Signal[bool]
	TimerInterval  *ui.Signal[string]
	TimerRunning   *ui.Signal[bool]
	TriggerEnabled *ui.Signal[bool]
	TriggerMatch   *ui.Signal[string]
	TriggerReply   *ui.Signal[string]
	timerStopCh    chan struct{}
	timerMu        sync.Mutex

	CmdTracker      *cmdblock.Tracker
	CmdBlocks       *ui.Signal[[]cmdblock.CommandBlock]
	LastExitBadge   *ui.Signal[string]
	BgCmdAlertBadge *ui.Signal[bool]
	OutlineItems    *ui.Signal[[]OutlineItem]
	outlineSeq      atomic.Uint64
	copyEpoch       atomic.Uint64

	batchMu      sync.Mutex
	pendingRows  []FrameRow
	flushPending atomic.Bool

	ExpectMatcher       *expectrule.SessionMatcher
	AutoReconnectPaused *ui.Signal[bool]
	AutoReconnectStatus *ui.Signal[string]
	autoReconnAttempts  atomic.Int32
	autoReconnTimerGen  atomic.Uint64
	disconnectedGen     atomic.Uint64
	userClosing         atomic.Bool
	savedFwdMu          sync.Mutex
	savedForwardSpecs   []vault.StoredPortForwardSpec

	unsubTap   func()
	unsubState func()
	closeOnce  sync.Once
}

func (t *TabSession) setWorkDir(dir string) {
	t.workDirMu.Lock()
	t.lastWorkDir = dir
	t.workDirMu.Unlock()
}

func (t *TabSession) CurrentWorkDir() string {
	t.workDirMu.RLock()
	defer t.workDirMu.RUnlock()
	return t.lastWorkDir
}

func (t *TabSession) getOptimisticTyped() string {
	t.workDirMu.RLock()
	defer t.workDirMu.RUnlock()
	return t.optimisticTyped
}

func (t *TabSession) setOptimisticTyped(val string) {
	t.workDirMu.Lock()
	t.optimisticTyped = val
	if val == "" {
		t.optimisticTypedAt = time.Time{}
	} else {
		t.optimisticTypedAt = time.Now()
	}
	t.workDirMu.Unlock()
}

func (t *TabSession) hasRecentOptimisticInput(window time.Duration) bool {
	t.workDirMu.RLock()
	defer t.workDirMu.RUnlock()
	if t.optimisticTyped == "" || t.optimisticTypedAt.IsZero() {
		return false
	}
	return time.Since(t.optimisticTypedAt) <= window
}

func (t *TabSession) recordPaintedCursor(x, y, cw, ch, pw, ph float32) {
	t.workDirMu.Lock()
	t.paintedCursorX = x
	t.paintedCursorY = y
	t.paintedCellW = cw
	t.paintedCellH = ch
	t.paintedPaneW = pw
	t.paintedPaneH = ph
	t.hasPaintedCursor = true
	t.workDirMu.Unlock()
}

func (t *TabSession) getPaintedCursor() (x, y, cw, ch, pw, ph float32, ok bool) {
	t.workDirMu.RLock()
	defer t.workDirMu.RUnlock()
	return t.paintedCursorX, t.paintedCursorY, t.paintedCellW, t.paintedCellH, t.paintedPaneW, t.paintedPaneH, t.hasPaintedCursor
}

func (t *TabSession) recordAnimatedCursor(ac AnimatedCursorTelemetry) {
	t.workDirMu.Lock()
	t.animCursorState = ac
	t.workDirMu.Unlock()
}

// AnimatedCursorState returns the latest sub-pixel animated cursor frame painted on t.
func (t *TabSession) AnimatedCursorState() AnimatedCursorTelemetry {
	t.workDirMu.RLock()
	defer t.workDirMu.RUnlock()
	return t.animCursorState
}

func (t *TabSession) Session() protocol.Session {
	t.sessMu.RLock()
	defer t.sessMu.RUnlock()
	return t.ProtoSess
}

func (t *TabSession) SelectedFrame() (FrameRow, bool) {
	return FindFrameBySeqBinary(t.Frames.Get(), t.SelectedSeq.Get())
}

// EnsureDesktopView lazily initializes and returns the per-tab RemoteDesktopViewState.
func (t *TabSession) EnsureDesktopView() *RemoteDesktopViewState {
	if t == nil {
		return NewRemoteDesktopViewState()
	}
	if t.DesktopView == nil {
		t.DesktopView = NewRemoteDesktopViewState()
	}
	return t.DesktopView
}

func isGraphicalDesktopSchemeName(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "mydesk", "rdp", "vnc", "rfb", "spice":
		return true
	default:
		return false
	}
}

// EnsureTermFocusSignal lazily initializes and returns the per-tab reactive terminal focus counter.
func (t *TabSession) EnsureTermFocusSignal() *ui.Signal[uint64] {
	if t == nil {
		return ui.NewSignal[uint64](0)
	}
	t.termFocusMu.Lock()
	defer t.termFocusMu.Unlock()
	if t.TermFocusSeq == nil {
		t.TermFocusSeq = ui.NewSignal[uint64](0)
	}
	return t.TermFocusSeq
}

// AppState is the root reactive store driving the entire myterm Native UI workbench.
type AppState struct {
	Registry  *protocol.ProtocolRegistry
	VaultPath string

	postMu         sync.RWMutex
	uiCtx          *ui.Context
	uiGoroutineID  atomic.Uint64
	win            *mygo.Window
	pendingUIPosts []func()

	// App-level lifecycle cancellation and shutdown guard
	lifecycleMu     sync.Mutex
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
	shuttingDown    atomic.Bool

	// Coalesced single-flight async Vault save queue (prevents PBKDF2 UI stalls)
	vaultSaveMu      sync.Mutex
	vaultSavePending *vault.Payload
	vaultSaveActive  bool
	vaultSaveDone    chan struct{}

	// Live Reactive UI Language ("zh-CN", "en", "zh-TW", "ja")
	Locale *ui.Signal[string]

	// 5-Zone Flexible Docking & Split Geometry signals
	LeftSidebarWidth       *ui.Signal[float32]
	LeftFilerSplitPct      *ui.Signal[float32]
	RightSidebarWidth      *ui.Signal[float32]
	RightVertSplitPct      *ui.Signal[float32]
	BottomDockHeight       *ui.Signal[float32]
	LeftDockOpen           *ui.Signal[bool]
	RightDockOpen          *ui.Signal[bool]
	BottomDockOpen         *ui.Signal[bool]
	FocusMode              *ui.Signal[bool]
	PanelZones             *ui.Signal[map[PanelID]DockZone]
	ActiveZoneTab          *ui.Signal[map[DockZone]PanelID]
	ZoneCollapsed          *ui.Signal[map[DockZone]bool]
	FloatingWindows        *ui.Signal[[]*FloatingWindow]
	FloatingTabs           *ui.Signal[[]*FloatingTabWindow]
	FloatingZOrder         *ui.Signal[[]string]
	detachedOSOnce         sync.Once
	detachedOS             *detachedOSRegistry
	floatingSnapOnce       sync.Once
	floatingSnapSig        *ui.Signal[FloatingSnapZone]
	floatingSnapTickOnce   sync.Once
	floatingSnapTick       *ui.Signal[int]
	floatingViewOriginX    float32
	floatingViewOriginY    float32
	floatingViewW          float32
	floatingViewH          float32
	DraggingPanel          *ui.Signal[string]
	WindowMaximized        *ui.Signal[bool]
	CompactHeaderMode      *ui.Signal[bool]
	RemoteFullscreen       *ui.Signal[bool]
	FullscreenHudCollapsed *ui.Signal[bool]
	FilerLoading           *ui.Signal[bool]

	// Unified terminal palette + Window UI Theme state
	TerminalThemeName *ui.Signal[string]
	UITheme           *ui.Signal[*ui.Theme]
	TermTheme         *ui.Signal[*terminal.Theme]

	// Explorer, Command History & Persistent Vault signals
	Bookmarks            *ui.Signal[[]Bookmark]
	BookmarkFolders      *ui.Signal[[]string]
	BMDialog             *BookmarkManagerDialogState
	ExplorerFilter       *ui.Signal[string]
	ExplorerCategory     *ui.Signal[string]
	OpsExecHook          OpsCommandRunner
	OpsDialUnixHook      OpsUnixDialRunner
	OpsStreamExecHook    OpsStreamExecRunner
	SerialEnumHook       SerialEnumRunner
	QuickCommands        *ui.Signal[[]vault.QuickCommand]
	SnippetFolders       *ui.Signal[[]string]
	SnippetFilter        *ui.Signal[string]
	SnippetDialog        *SnippetDialogState
	SavedRelays          *ui.Signal[[]vault.StoredRelayRule]
	SavedChainServices   *ui.Signal[[]vault.StoredChainServiceRule]
	CommandHistory       *ui.Signal[[]string]
	PacketHistory        *ui.Signal[[]string]
	HostAutoRefresh      *ui.Signal[bool]
	HostSectionCollapsed *ui.Signal[map[string]bool]
	HostBlinkingNICs     *ui.Signal[map[string]time.Time]
	SnippetSortMode      *ui.Signal[string] // "custom", "pinned", "name_asc", "name_desc", "trigger"
	SnippetTargetMode    *ui.Signal[string] // "auto", "all", "linux", "windows", "darwin", "embedded"
	SnippetCompactMode   *ui.Signal[bool]

	// Modular Tunnel, Forwarding Chain & Cross-Protocol Stream Bridge Supervisor
	RelayMgr        *relay.Manager
	RelaySnapshots  *ui.Signal[[]relay.PipeSnapshot]
	ChainSnapshots  *ui.Signal[[]relay.ChainServiceSnapshot]
	RelayDialogOpen *ui.Signal[bool]
	RelayDraft      *RelayDraftState
	bridgeMu        sync.Mutex
	tabBridges      []*TabBridge
	bridgeSeq       atomic.Uint64
	TabBridgeSnaps  *ui.Signal[[]TabBridgeSnapshot]

	// Unified Local + Remote VFS Filer signals
	FilerModeLabel    *ui.Signal[string]
	FilerDir          *ui.Signal[string]
	FilerFilter       *ui.Signal[string]
	FilerShowHidden   *ui.Signal[bool]
	FilerBookmarks    *ui.Signal[[]string]
	FilerItems        *ui.Signal[[]FilerItem]
	SelectedFile      *ui.Signal[string]
	SelectedFiles     *ui.Set[string]
	FilerPro          *FilerProState
	FilerNewDir       *ui.Signal[string]
	FilerSortBy       *ui.Signal[string]
	FilerSortDesc     *ui.Signal[bool]
	FilerEditPathMode *ui.Signal[bool]
	FilerModal        *FilerModalUIState
	activeVFS         protocol.VFSSession
	localFilerDir     string

	// Embedded TFTP Server state
	TFTPServer     *transfer.EmbeddedTFTPServer
	TFTPBindAddr   *ui.Signal[string]
	TFTPAllowWrite *ui.Signal[bool]
	TFTPRunning    *ui.Signal[bool]
	TFTPLogs       *ui.Signal[[]string]

	// Open tabs & Multi-Pane Center Split Workspace
	Tabs                    *ui.Signal[[]*TabSession]
	ActiveTabID             *ui.Signal[string]
	FocusedTabID            *ui.Signal[string]
	LastFocusedSessionTabID *ui.Signal[string]
	SplitRoot               *ui.Signal[*SplitNode]
	PrimaryTabID            *ui.Signal[string]
	SecondaryTabID          *ui.Signal[string]
	WorkspaceSplitAxis      *ui.Signal[string] // "", "horizontal", "vertical"
	WorkspaceSplitPct       *ui.Signal[float32]
	FocusedPane             *ui.Signal[int]
	LastSpawnedWindowTarget *ui.Signal[string]
	tabSeq                  atomic.Uint64

	// Modals & Overlays
	NewConnOpen        *ui.Signal[bool]
	AboutDialogOpen    *ui.Signal[bool]
	ScreenLocked       *ui.Signal[bool]
	VaultEncrypted     *ui.Signal[bool]
	MasterPassword     string
	Settings           *WorkbenchSettings
	GeoIP              *GeoIPUIState
	LockPinInput       *ui.Signal[string]
	LockError          *ui.Signal[string]
	LockState          *SessionLockState
	FilerError         *ui.Signal[string]
	FilerRemoteHome    *ui.Signal[string]
	FilerTransferText  *ui.Signal[string]
	FilerTransferPct   *ui.Signal[int]
	StatusBanner       *ui.Signal[string]
	CommandPalette     *command.State
	CommandPaletteCtrl *command.Controller

	DraftState *NewConnDialogState

	// Phase 15 & 16: Visual File Picker, Peer IP / OSS Data Sync, Anti-Dump Memory Enclave,
	// Embedded VNC Service, Quick-Command Import/Export/URL Subscriptions, and Single-Packet Edit & Replay
	FilePicker             *VisualFilePickerState
	NativeFilePickerHook   NativeFileDialogHook
	DataSync               *DataSyncUIState
	PeerSyncSrv            *datasync.PeerSyncServer
	MemEnclave             *memguard.AsymmetricVaultEnclave
	VNCServer              *remotedesk.EmbeddedVNCServer
	VNCServiceUI           *VNCServiceUIState
	WebStreamer            *webshare.Streamer
	WebShareUI             *WebShareUIState
	HTTPFileServer         *httpfileshare.Server
	HTTPFileShareUI        *HTTPFileShareUIState
	MyDeskHost             *mydesk.HostServer
	MyDeskRelay            *mydesk.RelayServer
	MyDeskUI               *MyDeskUIState
	PortTunnelMgr          *mydesk.PortTunnelManager
	PortTunnelUI           *PortTunnelUIState
	CFTunnelMgr            *cftunnel.Manager
	CFTunnelUI             *CFTunnelUIState
	TunnelsPanelFilter     *ui.Signal[string]
	SnippetIO              *SnippetIOModalState
	SnippetSubscriptions   *ui.Signal[[]vault.SnippetSubscription]
	HexReplayModal         *HexReplayModalState
	SSHKeyMgr              *SSHKeyManagerState
	NetDiag                *NetDiagUIState
	XferQueue              *xferqueue.Manager
	FileConflictUI         *FileConflictModalState
	fileConflictPromptMu   sync.Mutex
	XferUI                 *TransferQueueUIState
	KnownHosts             *knownhosts.Store
	HostKeyUI              *HostKeyUIState
	WorkspaceProfiles      *ui.Signal[[]vault.StoredWorkspaceProfile]
	ProfilesUI             *WorkspaceProfilesUIState
	ExpectRules            *ui.Signal[[]expectrule.Rule]
	ExpectUI               *ExpectRulesUIState
	ZoomedSplitTabID       *ui.Signal[string]
	TabRenameUI            *TabRenameUIState
	ProcMan                *ProcManUIState
	ProbeFlight            *ProbeSingleflight
	NotesUI                *SessionNotesUIState
	TargetNotes            *ui.Signal[map[string]string]
	StandaloneNotes        *ui.Signal[[]vault.StoredStandaloneNote]
	PopupEditor            *PopupTextEditorState
	SSHAuthUI              *SSHAuthPromptUIState
	SSHAuthResponderHook   protocol.AuthPromptCallback
	FilerAdv               *FilerAdvancedUIState
	CastUI                 *AsciicastUIState
	CustomThemes           *ui.Signal[[]vault.CustomThemeSpec]
	CustomKeybindings      *ui.Signal[map[string]string]
	ThemeKeyUI             *CustomThemeKeybindUIState
	AgentRev               *ui.Signal[int]
	CmdBlocksUI            *CmdBlocksUIState
	BatchUI                *BatchRunnerUIState
	MigrationUI            *SessionMigrationUIState
	DiffUI                 *TextDiffUIState
	PathDiagUI             *PathDiagUIState
	UserPlaybooks          *ui.Signal[[]playbook.Spec]
	PlaybookUI             *PlaybookUIState
	CronEditUI             *CronEditorUIState
	S3UI                   *S3ManagerUIState
	SudoUI                 *SudoPromptUIState
	WinUACUI               *WinUACUIState
	WinUACExecHook         func(ctx context.Context, tab *TabSession, psCommand string) (string, error)
	RsyncUI                *RsyncUIState
	RsyncDaemonUI          *RsyncDaemonUIState
	TmuxUI                 *TmuxManagerUIState
	ExportLocalAgentSock   *ui.Signal[bool]
	agentSockMu            sync.Mutex
	lazyStudiosRev         *ui.Signal[uint64]
	localAgentSrv          *sshagent.LocalSocketServer
	AutoReconnectBaseDelay time.Duration
	AutostartBaseDir       string                        // Isolated override for unit tests (empty in production = real OS user autostart)
	WinServiceOps          MyDeskWinServiceController    // Optional test controller for Windows LocalSystem MyDesk Service
	MacPermOps             MyDeskMacPermissionController // Optional test controller for macOS TCC Screen Recording & Accessibility
	clipGuard              osClipboardGuard

	// Active Remote Connection Close Guard & System Tray background lifecycle
	CloseGuardUI        *CloseGuardUIState
	confirmForceQuit    atomic.Bool
	shutdownOnce        sync.Once
	trayMu              sync.Mutex
	nativeTray          *mygo.Tray
	trayHandle          TrayHandle
	TrayFactoryHook     func(tooltip string) (TrayHandle, error)
	OnQuitConfirmedHook func()
	modularProfile      *ModularProfile
}

// NewAppState initializes the full multi-protocol workbench model with unified theming, 5-zone docking,
// host system monitor, hidden-files control, command history autocomplete, multi-hop tunnel chain supervisor, and 4-language UI.
func NewAppState() *AppState {
	return newAppStateWithProfile(nil)
}

func newAppStateWithProfile(prof *ModularProfile) *AppState {
	reg := BuildRegistryForProfile(prof)
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		cwd = "."
	}

	initLang := DetectSystemLanguage()
	if prof != nil && strings.TrimSpace(prof.DefaultLocale) != "" {
		initLang = strings.TrimSpace(prof.DefaultLocale)
	}
	palCtrl := command.NewController()
	pal := palCtrl.State()
	pal.Label = LookupTranslation(initLang, "menu.cmd_palette")

	defaultThemeName := "Catppuccin Mocha"
	if prof != nil && strings.TrimSpace(prof.DefaultTheme) != "" {
		defaultThemeName = strings.TrimSpace(prof.DefaultTheme)
	}
	initUITheme, initTermTheme := DeriveWorkbenchTheme(defaultThemeName)

	leftOpen := true
	rightOpen := true
	bottomOpen := true
	hasExplicitLeft := false
	hasExplicitRight := false
	hasExplicitBottom := false
	if prof != nil && prof.InitialDockOpen != nil {
		if v, ok := prof.InitialDockOpen["left"]; ok {
			leftOpen = v
			hasExplicitLeft = true
		}
		if v, ok := prof.InitialDockOpen["right"]; ok {
			rightOpen = v
			hasExplicitRight = true
		}
		if v, ok := prof.InitialDockOpen["bottom"]; ok {
			bottomOpen = v
			hasExplicitBottom = true
		}
	}

	localeSig := ui.NewSignal(initLang)
	themeNameSig := ui.NewSignal(defaultThemeName)
	uiThemeSig := ui.NewSignalFunc(initUITheme, nil)
	statusBannerSig := ui.NewSignal(LookupTranslation(initLang, "app.ready"))
	leftDockSig := ui.NewSignal(leftOpen)
	rightDockSig := ui.NewSignal(rightOpen)
	bottomDockSig := ui.NewSignal(bottomOpen)
	activeTabSig := ui.NewSignal("")

	if prof != nil && prof.SharedSignals != nil {
		ss := prof.SharedSignals
		if ss.Locale != nil {
			localeSig = ss.Locale
			if strings.TrimSpace(localeSig.Peek()) == "" {
				localeSig.Set(initLang)
			}
		}
		if ss.TerminalThemeName != nil {
			themeNameSig = ss.TerminalThemeName
			if strings.TrimSpace(themeNameSig.Peek()) == "" {
				themeNameSig.Set(defaultThemeName)
			}
		}
		if ss.UITheme != nil {
			uiThemeSig = ss.UITheme
			if uiThemeSig.Peek() == nil {
				uiThemeSig.Set(initUITheme)
			}
		}
		if ss.StatusBanner != nil {
			statusBannerSig = ss.StatusBanner
			if strings.TrimSpace(statusBannerSig.Peek()) == "" {
				statusBannerSig.Set(LookupTranslation(initLang, "app.ready"))
			}
		}
		if ss.LeftDockOpen != nil {
			leftDockSig = ss.LeftDockOpen
			if hasExplicitLeft {
				leftDockSig.Set(leftOpen)
			} else if leftOpen {
				leftDockSig.Set(true)
			}
		}
		if ss.RightDockOpen != nil {
			rightDockSig = ss.RightDockOpen
			if hasExplicitRight {
				rightDockSig.Set(rightOpen)
			} else if rightOpen {
				rightDockSig.Set(true)
			}
		}
		if ss.BottomDockOpen != nil {
			bottomDockSig = ss.BottomDockOpen
			if hasExplicitBottom {
				bottomDockSig.Set(bottomOpen)
			} else if bottomOpen {
				bottomDockSig.Set(true)
			}
		}
		if ss.ActiveTabID != nil {
			activeTabSig = ss.ActiveTabID
		}
	}

	st := &AppState{
		modularProfile:         prof,
		Registry:               reg,
		VaultPath:              resolveVaultPathForProfile(prof),
		Locale:                 localeSig,
		LeftSidebarWidth:       ui.NewSignal[float32](284),
		LeftFilerSplitPct:      ui.NewSignal[float32](50),
		RightSidebarWidth:      ui.NewSignal[float32](296),
		RightVertSplitPct:      ui.NewSignal[float32](54),
		BottomDockHeight:       ui.NewSignal[float32](205),
		LeftDockOpen:           leftDockSig,
		RightDockOpen:          rightDockSig,
		BottomDockOpen:         bottomDockSig,
		FocusMode:              ui.NewSignal(false),
		PanelZones:             ui.NewSignalFunc(DefaultPanelZones(), nil),
		ActiveZoneTab:          ui.NewSignalFunc(DefaultActiveZoneTabs(), nil),
		ZoneCollapsed:          ui.NewSignalFunc(map[DockZone]bool{}, nil),
		FloatingWindows:        ui.NewSignalFunc([]*FloatingWindow{}, nil),
		FloatingTabs:           ui.NewSignalFunc([]*FloatingTabWindow{}, nil),
		FloatingZOrder:         ui.NewSignalFunc([]string{}, nil),
		DraggingPanel:          ui.NewSignal(""),
		WindowMaximized:        ui.NewSignal(false),
		CompactHeaderMode:      ui.NewSignal(false),
		RemoteFullscreen:       ui.NewSignal(false),
		FullscreenHudCollapsed: ui.NewSignal(false),
		FilerLoading:           ui.NewSignal(false),

		TerminalThemeName: themeNameSig,
		UITheme:           uiThemeSig,
		TermTheme:         ui.NewSignalFunc(initTermTheme, nil),

		Bookmarks:            ui.NewSignalFunc(defaultBookmarks(), nil),
		BookmarkFolders:      ui.NewSignalFunc([]string{}, nil),
		BMDialog:             NewBookmarkManagerDialogState(),
		ExplorerFilter:       ui.NewSignal(""),
		ExplorerCategory:     ui.NewSignal(string(FamilyAll)),
		QuickCommands:        ui.NewSignalFunc(RichDefaultQuickCommands(), nil),
		SnippetFolders:       ui.NewSignalFunc([]string{}, nil),
		SnippetFilter:        ui.NewSignal(""),
		SnippetDialog:        NewSnippetDialogState(),
		SavedRelays:          ui.NewSignalFunc([]vault.StoredRelayRule{}, nil),
		SavedChainServices:   ui.NewSignalFunc([]vault.StoredChainServiceRule{}, nil),
		CommandHistory:       ui.NewSignalFunc(defaultCommandHistory(), nil),
		PacketHistory:        ui.NewSignalFunc(defaultPacketHistory(), nil),
		HostAutoRefresh:      ui.NewSignal(true),
		HostSectionCollapsed: ui.NewSignalFunc(map[string]bool{}, nil),
		HostBlinkingNICs:     ui.NewSignalFunc(map[string]time.Time{}, nil),
		SnippetSortMode:      ui.NewSignal("custom"),
		SnippetTargetMode:    ui.NewSignal("auto"),
		SnippetCompactMode:   ui.NewSignal(true),

		RelaySnapshots:  ui.NewSignalFunc([]relay.PipeSnapshot{}, nil),
		ChainSnapshots:  ui.NewSignalFunc([]relay.ChainServiceSnapshot{}, nil),
		RelayDialogOpen: ui.NewSignal(false),
		RelayDraft:      NewRelayDraftState(),
		TabBridgeSnaps:  ui.NewSignalFunc([]TabBridgeSnapshot{}, nil),

		FilerModeLabel:    ui.NewSignal("LOCAL"),
		FilerDir:          ui.NewSignal(cwd),
		FilerFilter:       ui.NewSignal(""),
		FilerShowHidden:   ui.NewSignal(false),
		FilerBookmarks:    ui.NewSignalFunc([]string{}, nil),
		FilerItems:        ui.NewSignalFunc([]FilerItem{}, nil),
		SelectedFile:      ui.NewSignal(""),
		SelectedFiles:     ui.NewSet[string](),
		FilerPro:          NewFilerProState(),
		FilerNewDir:       ui.NewSignal(""),
		FilerSortBy:       ui.NewSignal("name"),
		FilerSortDesc:     ui.NewSignal(false),
		FilerEditPathMode: ui.NewSignal(false),
		FilerModal:        NewFilerModalUIState(),
		localFilerDir:     cwd,

		TFTPBindAddr:   ui.NewSignal("127.0.0.1:6969"),
		TFTPAllowWrite: ui.NewSignal(false),
		TFTPRunning:    ui.NewSignal(false),
		TFTPLogs:       ui.NewSignalFunc([]string{}, nil),

		Tabs:                    ui.NewSignalFunc([]*TabSession{}, nil),
		ActiveTabID:             activeTabSig,
		FocusedTabID:            ui.NewSignal(""),
		LastFocusedSessionTabID: ui.NewSignal(""),
		SplitRoot:               ui.NewSignalFunc[*SplitNode](nil, nil),
		PrimaryTabID:            ui.NewSignal(""),
		SecondaryTabID:          ui.NewSignal(""),
		WorkspaceSplitAxis:      ui.NewSignal(""),
		WorkspaceSplitPct:       ui.NewSignal[float32](50),
		FocusedPane:             ui.NewSignal(0),
		LastSpawnedWindowTarget: ui.NewSignal(""),

		NewConnOpen:            ui.NewSignal(false),
		AboutDialogOpen:        ui.NewSignal(false),
		ScreenLocked:           ui.NewSignal(false),
		VaultEncrypted:         ui.NewSignal(false),
		MasterPassword:         "",
		Settings:               NewWorkbenchSettings(),
		GeoIP:                  NewGeoIPUIState(),
		LockPinInput:           ui.NewSignal(""),
		LockError:              ui.NewSignal(""),
		LockState:              NewSessionLockState(),
		FilerError:             ui.NewSignal(""),
		FilerRemoteHome:        ui.NewSignal(""),
		FilerTransferText:      ui.NewSignal(""),
		FilerTransferPct:       ui.NewSignal(0),
		StatusBanner:           statusBannerSig,
		CommandPalette:         pal,
		CommandPaletteCtrl:     palCtrl,
		FilePicker:             NewVisualFilePickerState(),
		DataSync:               NewDataSyncUIState(),
		MemEnclave:             memguard.NewAsymmetricVaultEnclave(),
		VNCServer:              remotedesk.NewEmbeddedVNCServer(),
		VNCServiceUI:           NewVNCServiceUIState(),
		WebStreamer:            webshare.NewStreamer(),
		WebShareUI:             NewWebShareUIState(),
		HTTPFileServer:         httpfileshare.NewServer(),
		HTTPFileShareUI:        NewHTTPFileShareUIState(cwd),
		SnippetIO:              NewSnippetIOModalState(),
		SnippetSubscriptions:   ui.NewSignalFunc([]vault.SnippetSubscription{}, nil),
		HexReplayModal:         NewHexReplayModalState(),
		SSHKeyMgr:              NewSSHKeyManagerState(),
		NetDiag:                NewNetDiagUIState(),
		XferUI:                 NewTransferQueueUIState(),
		HostKeyUI:              NewHostKeyUIState(),
		WorkspaceProfiles:      ui.NewSignalFunc([]vault.StoredWorkspaceProfile{}, nil),
		ProfilesUI:             NewWorkspaceProfilesUIState(),
		ExpectRules:            ui.NewSignalFunc(expectrule.DefaultSeedRules(), nil),
		ExpectUI:               NewExpectRulesUIState(),
		ZoomedSplitTabID:       ui.NewSignal(""),
		TabRenameUI:            NewTabRenameUIState(),
		ProcMan:                NewProcManUIState(),
		ProbeFlight:            NewProbeSingleflight(),
		NotesUI:                NewSessionNotesUIState(),
		TargetNotes:            ui.NewSignalFunc(map[string]string{}, nil),
		StandaloneNotes:        ui.NewSignalFunc([]vault.StoredStandaloneNote{}, nil),
		PopupEditor:            NewPopupTextEditorState(),
		SSHAuthUI:              NewSSHAuthPromptUIState(),
		FilerAdv:               NewFilerAdvancedUIState(),
		CastUI:                 NewAsciicastUIState(),
		CustomThemes:           ui.NewSignalFunc([]vault.CustomThemeSpec{}, nil),
		CustomKeybindings:      ui.NewSignalFunc(map[string]string{}, nil),
		ThemeKeyUI:             NewCustomThemeKeybindUIState(),
		AgentRev:               ui.NewSignal(0),
		CmdBlocksUI:            NewCmdBlocksUIState(),
		BatchUI:                NewBatchRunnerUIState(),
		MigrationUI:            NewSessionMigrationUIState(),
		DiffUI:                 NewTextDiffUIState(),
		PathDiagUI:             NewPathDiagUIState(),
		UserPlaybooks:          ui.NewSignalFunc([]playbook.Spec{}, nil),
		PlaybookUI:             NewPlaybookUIState(),
		CronEditUI:             NewCronEditorUIState(),
		S3UI:                   NewS3ManagerUIState(),
		SudoUI:                 NewSudoPromptUIState(),
		WinUACUI:               NewWinUACUIState(),
		RsyncUI:                NewRsyncUIState(),
		RsyncDaemonUI:          NewRsyncDaemonUIState(cwd),
		TmuxUI:                 NewTmuxManagerUIState(),
		MyDeskHost:             mydesk.NewHostServer(),
		MyDeskRelay:            mydesk.NewRelayServer(),
		MyDeskUI:               NewMyDeskUIState(),
		PortTunnelMgr:          mydesk.NewPortTunnelManager(),
		PortTunnelUI:           NewPortTunnelUIState(),
		CFTunnelUI:             NewCFTunnelUIState(),
		TunnelsPanelFilter:     ui.NewSignal("all"),
		ExportLocalAgentSock:   ui.NewSignal(true),
		lazyStudiosRev:         ui.NewSignal[uint64](0),
		AutoReconnectBaseDelay: time.Second,
		CloseGuardUI:           NewCloseGuardUIState(),
		FileConflictUI:         NewFileConflictModalState(),
	}

	mydesk.RegisterMacRelaunchShutdownHook(func() {
		st.ShutdownAllRemoteServicesAndSessions()
	})
	registerPostAppDriversForProfile(st, reg, prof)
	if prof != nil {
		effZones := st.EffectiveDefaultPanelZones()
		st.PanelZones.Set(effZones)
		st.ActiveZoneTab.Set(st.EffectiveDefaultActiveZoneTabs(effZones))
		if strings.TrimSpace(prof.MasterPassword) != "" {
			st.MasterPassword = prof.MasterPassword
		}
		if prof.InitialZoomPct >= 50 && prof.InitialZoomPct <= 250 && prof.InitialZoomPct != 100 {
			st.SetUIZoomPct(prof.InitialZoomPct)
		}
	}
	st.BindBuiltinSSHAgentApproval()
	st.XferQueue = xferqueue.NewManager(3, func(snaps []xferqueue.TaskSnapshot) {
		st.onTransferQueueUpdate(snaps)
	})
	st.KnownHosts = knownhosts.NewStore(knownhosts.DefaultPath(), knownhosts.PolicyTOFU)
	st.KnownHosts.SetCallbacks(nil, func(hostTok, keyType, fp string) {
		st.PostUI(func() {
			st.StatusBanner.Set("TOFU trusted SSH host " + hostTok + " (" + keyType + " " + fp + ")")
		})
	})

	st.RelayMgr = relay.NewManager(reg, func() {
		snaps := st.RelayMgr.Snapshots()
		chains := st.RelayMgr.ChainServiceSnapshots()
		st.PostUI(func() {
			st.RelaySnapshots.Set(snaps)
			st.ChainSnapshots.Set(chains)
		})
	}, nil)

	st.TFTPServer = transfer.NewEmbeddedTFTPServer(func(msg string) {
		st.PostUI(func() {
			cur := st.TFTPLogs.Peek()
			next := append([]string{}, cur...)
			if len(next) >= 100 {
				next = next[1:]
			}
			next = append(next, time.Now().Format("15:04:05")+" "+msg)
			st.TFTPLogs.Set(next)
			st.StatusBanner.Set(msg)
		})
	})

	st.DraftState = NewConnDialogStateFor(reg)
	st.DraftState.App = st
	RegisterWorkbenchProxyMiddlewares(st)
	RegisterWorkbenchBuiltinServicesProvider(st)
	st.loadVaultOnStartup()
	if st.HasFeature(FeatMyDesk) {
		st.RefreshMyDeskExternalAttachment()
	}
	st.SyncKnownHostsPathWithVault()
	st.ApplyExperimentalGateSideEffects(st.ExperimentalEnabledPeek())
	st.RefreshVaultMetadata()
	st.RefreshFiler("")
	st.TriggerStartupAutoSync()
	return st
}

// FilerBookmarksPeek returns a snapshot of saved custom Filer directory bookmarks.
func (a *AppState) FilerBookmarksPeek() []string {
	if a == nil || a.FilerBookmarks == nil {
		return nil
	}
	return append([]string(nil), a.FilerBookmarks.Peek()...)
}

// IsFilerBookmark reports whether dirPath is pinned in custom Filer directory bookmarks.
func (a *AppState) IsFilerBookmark(dirPath string) bool {
	if a == nil || a.FilerBookmarks == nil {
		return false
	}
	target := cleanComparableDir(dirPath)
	if target == "" {
		return false
	}
	for _, p := range a.FilerBookmarks.Get() {
		if cleanComparableDir(p) == target {
			return true
		}
	}
	return false
}

// ToggleFilerBookmark pins or unpins dirPath in custom Filer directory bookmarks and persists to vault.
func (a *AppState) ToggleFilerBookmark(dirPath string) bool {
	if a == nil || a.FilerBookmarks == nil {
		return false
	}
	clean := strings.TrimSpace(dirPath)
	cmp := cleanComparableDir(clean)
	if cmp == "" {
		return false
	}
	cur := a.FilerBookmarks.Peek()
	for i, existing := range cur {
		if cleanComparableDir(existing) == cmp {
			next := append([]string{}, cur[:i]...)
			next = append(next, cur[i+1:]...)
			a.FilerBookmarks.Set(next)
			_ = a.SaveVault()
			a.StatusBanner.Set(a.TP("filer.unpinned_msg") + ": " + clean)
			return false
		}
	}
	next := append(append([]string{}, cur...), clean)
	a.FilerBookmarks.Set(next)
	_ = a.SaveVault()
	a.StatusBanner.Set(a.TP("filer.pinned_msg") + ": " + clean)
	return true
}

// RemoveFilerBookmark deletes a specific saved Filer directory bookmark.
func (a *AppState) RemoveFilerBookmark(dirPath string) {
	if a == nil || a.FilerBookmarks == nil {
		return
	}
	cmp := cleanComparableDir(dirPath)
	cur := a.FilerBookmarks.Peek()
	next := make([]string, 0, len(cur))
	for _, item := range cur {
		if cleanComparableDir(item) != cmp {
			next = append(next, item)
		}
	}
	a.FilerBookmarks.Set(next)
	_ = a.SaveVault()
}

// ToggleFilerHiddenFiles flips whether dotfiles (.*) appear in the Local/Remote Filer and persists to vault.
func (a *AppState) ToggleFilerHiddenFiles() {
	next := !a.FilerShowHidden.Peek()
	a.FilerShowHidden.Set(next)
	if next {
		a.StatusBanner.Set(a.TP("filer.show_hidden"))
	} else {
		a.StatusBanner.Set(a.TP("filer.hide_hidden"))
	}
	_ = a.SaveVault()
}

// SetLanguage switches the active UI language immediately across all open views, menus, and dialogs without restart.
func (a *AppState) SetLanguage(tag string) {
	norm := NormalizeSupportedLanguage(tag)
	a.Locale.Set(norm)
	a.CommandPalette.Label = a.TP("menu.cmd_palette")
	for _, tb := range a.Tabs.Peek() {
		if tb == nil {
			continue
		}
		locked := tb.CustomTitleLocked != nil && tb.CustomTitleLocked.Peek()
		switch tb.Kind {
		case TabKindRemoteTopo:
			a.syncRemoteTopoTabTitleAndSubtitle()
		case TabKindTopology:
			if !locked && tb.Title != nil {
				tb.Title.Set(a.TP("topo.tab_title"))
			}
			if tb.Subtitle != nil {
				tb.Subtitle.Set(a.TP("topo.subtitle"))
			}
		case TabKindPacket:
			if !locked && tb.Title != nil {
				tb.Title.Set(a.TP("netdiag.tab_title"))
			}
			if tb.Subtitle != nil {
				if a.NetDiag != nil && a.NetDiag.TargetTabID.Peek() == netDiagLocalTargetID {
					tb.Subtitle.Set(a.TP("netdiag.title_local"))
				} else {
					tb.Subtitle.Set(a.TP("netdiag.title"))
				}
			}
		case TabKindKVM:
			a.syncKVMStudioTabTitleAndSubtitle(tb, getKVMStudioForTab(tb))
		}
	}
	if w := a.Window(); w != nil {
		mygo.App.SetLocale(norm)
		w.SetTitle(a.TP("app.window_title"))
	}
	// Do not duplicate the active language badge in StatusBanner (already shown in the right-side Language Picker).
	a.StatusBanner.Set("")
	_ = a.SaveVault()
}

// RemoveRelayRule stops a managed stream bridge pipe and deletes it from saved vault rules.
func (a *AppState) RemoveRelayRule(id string) {
	a.RelayMgr.Remove(id)
	cur := a.SavedRelays.Peek()
	next := make([]vault.StoredRelayRule, 0, len(cur))
	for _, r := range cur {
		if r.ID != id {
			next = append(next, r)
		}
	}
	a.SavedRelays.Set(next)
	_ = a.SaveVault()
}

// RemoveChainServiceRule stops a managed ChainService and removes it from saved vault rules.
func (a *AppState) RemoveChainServiceRule(id string) {
	a.RelayMgr.RemoveChainService(id)
	if a.SavedChainServices != nil {
		cur := a.SavedChainServices.Peek()
		next := make([]vault.StoredChainServiceRule, 0, len(cur))
		for _, r := range cur {
			if r.ID != id {
				next = append(next, r)
			}
		}
		a.SavedChainServices.Set(next)
	}
	_ = a.SaveVault()
}

// All default connection bookmarks now open in VT mode (ViewModeVT) by default!
func defaultBookmarks() []Bookmark {
	return []Bookmark{
		{
			ID:          "bm-local-shell",
			Name:        "Local Login Shell",
			Group:       "Local & IPC",
			URI:         "shell://local",
			BadgeHex:    "#10b981",
			DefaultMode: ViewModeVT,
		},
		{
			ID:          "bm-tcp-srv",
			Name:        "Raw TCP Server (:9000 + CRC16)",
			Group:       "Raw & Loopback Lab",
			URI:         "tcp-listen://127.0.0.1:9000?max_peers=32",
			BadgeHex:    "#ec4899",
			DefaultMode: ViewModeVT,
			FramerCfg: protocol.ConfigMap{
				"framer_mode":    "idle_timeout",
				"idle_timeout":   "15ms",
				"crc_algo":       "crc16-modbus",
				"auto_append_tx": true,
				"verify_rx":      true,
			},
		},
		{
			ID:          "bm-tcp-cli",
			Name:        "Raw TCP Client (-> :9000)",
			Group:       "Raw & Loopback Lab",
			URI:         "tcp://127.0.0.1:9000?nodelay=true",
			BadgeHex:    "#3b82f6",
			DefaultMode: ViewModeVT,
			FramerCfg: protocol.ConfigMap{
				"framer_mode":    "idle_timeout",
				"idle_timeout":   "15ms",
				"crc_algo":       "crc16-modbus",
				"auto_append_tx": true,
				"verify_rx":      true,
			},
		},
		{
			ID:          "bm-udp-srv",
			Name:        "Raw UDP Endpoint (:9001)",
			Group:       "Raw & Loopback Lab",
			URI:         "udp-listen://127.0.0.1:9001",
			BadgeHex:    "#f59e0b",
			DefaultMode: ViewModeVT,
		},
		{
			ID:          "bm-udp-cli",
			Name:        "Raw UDP Client (-> :9001)",
			Group:       "Raw & Loopback Lab",
			URI:         "udp://127.0.0.1:9001",
			BadgeHex:    "#8b5cf6",
			DefaultMode: ViewModeVT,
		},
		{
			ID:          "bm-udp-mcast",
			Name:        "UDP Multicast (239.255.0.1:5500)",
			Group:       "Raw & Loopback Lab",
			URI:         "udp-mcast://239.255.0.1:5500?multicast_ttl=2&multicast_loop=true",
			BadgeHex:    "#06b6d4",
			DefaultMode: ViewModeVT,
		},
	}
}

func defaultQuickCommands() []vault.QuickCommand {
	return RichDefaultQuickCommands()
}

func (a *AppState) loadVaultOnStartup() {
	if _, err := os.Stat(a.VaultPath); err != nil {
		return
	}
	payload, encrypted, err := vault.Load(a.VaultPath, "")
	if err != nil {
		if encrypted {
			if savedPw, kErr := oskeychain.Load(oskeychain.DefaultService, a.VaultPath); kErr == nil && savedPw != "" {
				if p2, enc2, err2 := vault.Load(a.VaultPath, savedPw); err2 == nil {
					a.MasterPassword = savedPw
					_ = a.EnrollLockEnclavePassword(savedPw)
					a.VaultEncrypted.Set(enc2)
					a.ScreenLocked.Set(false)
					a.applyVaultPayload(p2)
					a.StatusBanner.Set("Unlocked encrypted vault automatically via OS Keychain.")
					return
				}
			}
			a.VaultEncrypted.Set(true)
			a.ScreenLocked.Set(true)
			a.StatusBanner.Set("Vault is encrypted — enter master password to unlock saved sessions.")
		}
		return
	}
	a.VaultEncrypted.Set(encrypted)
	a.applyVaultPayload(payload)
	if a.HasFeature(FeatMyDesk) {
		a.RefreshMyDeskExternalAttachment()
	}
}

func (a *AppState) applyVaultPayload(p vault.Payload) {
	if p.Language != "" {
		norm := NormalizeSupportedLanguage(p.Language)
		a.Locale.Set(norm)
		a.CommandPalette.Label = LookupTranslation(norm, "menu.cmd_palette")
	}
	if len(p.Bookmarks) > 0 {
		bms := make([]Bookmark, 0, len(p.Bookmarks))
		for _, sb := range p.Bookmarks {
			scheme := ExtractURIScheme(sb.URI)
			if sb.ID == "bm-modbus-plc" || scheme == "modbus" || scheme == "modbus-tcp" {
				continue
			}
			caps := CapabilitiesForURI(sb.URI)
			// Enforce universal VT default (or VFS for pure SFTP/FTP/TFTP) and sanitize legacy view defaults!
			mode := caps.DefaultView
			if sb.DefaultMode != "" && !isLegacyBuiltInDemoID(sb.ID) {
				mode = caps.SanitizeView(ViewMode(sb.DefaultMode))
			}
			bms = append(bms, Bookmark{
				ID:          sb.ID,
				Name:        sb.Name,
				Folder:      NormalizeFolderPath(sb.Folder),
				Group:       sb.Group,
				URI:         sb.URI,
				BadgeHex:    sb.BadgeHex,
				DefaultMode: mode,
				FramerCfg:   protocol.ConfigMap(sb.FramerCfg),
				Notes:       sb.Notes,
				Forwards:    append([]vault.StoredPortForwardSpec(nil), sb.Forwards...),
			})
		}
		a.Bookmarks.Set(bms)
	}
	if len(p.BookmarkFolders) > 0 {
		var normFolders []string
		seenF := make(map[string]bool, len(p.BookmarkFolders))
		for _, f := range p.BookmarkFolders {
			nf := NormalizeFolderPath(f)
			if nf != "" && !seenF[nf] {
				seenF[nf] = true
				normFolders = append(normFolders, nf)
			}
		}
		a.BookmarkFolders.Set(normFolders)
	}
	if len(p.BookmarkFolderProtoSpecs) > 0 {
		normSpecs := make(map[string]vault.ExplorerFolderProtoSpec, len(p.BookmarkFolderProtoSpecs))
		for k, spec := range p.BookmarkFolderProtoSpecs {
			nk := normalizeExplorerProtoKey(k)
			spec.Families = sanitizeProtoFamilies(spec.Families)
			normSpecs[nk] = spec
		}
		a.ExplorerFolderProtoSpecsSignal().Set(normSpecs)
	}
	if len(p.QuickCommands) > 0 {
		a.QuickCommands.Set(MergeBuiltInQuickCommands(p.QuickCommands))
	}
	if len(p.SnippetFolders) > 0 {
		var normSF []string
		seenSF := make(map[string]bool, len(p.SnippetFolders))
		for _, f := range p.SnippetFolders {
			nf := NormalizeFolderPath(f)
			if nf != "" && !seenSF[nf] {
				seenSF[nf] = true
				normSF = append(normSF, nf)
			}
		}
		a.SnippetFolders.Set(normSF)
	}
	if p.SnippetCustomFolderOrder != nil {
		a.SnippetCustomFolderOrderSignal().Set(*p.SnippetCustomFolderOrder)
	}
	if len(p.SnippetSubscriptions) > 0 && a.SnippetSubscriptions != nil {
		a.SnippetSubscriptions.Set(p.SnippetSubscriptions)
	}
	if len(p.WorkspaceProfiles) > 0 && a.WorkspaceProfiles != nil {
		a.WorkspaceProfiles.Set(p.WorkspaceProfiles)
	}
	if len(p.ExpectRules) > 0 && a.ExpectRules != nil {
		a.ExpectRules.Set(p.ExpectRules)
	}
	if len(p.TargetNotes) > 0 && a.TargetNotes != nil {
		cpNotes := make(map[string]string, len(p.TargetNotes))
		for k, v := range p.TargetNotes {
			cpNotes[k] = v
		}
		a.TargetNotes.Set(cpNotes)
	}
	if len(p.StandaloneNotes) > 0 && a.StandaloneNotes != nil {
		cpGen := append([]vault.StoredStandaloneNote(nil), p.StandaloneNotes...)
		a.StandaloneNotes.Set(cpGen)
	}
	if len(p.CustomThemes) > 0 && a.CustomThemes != nil {
		cpThemes := append([]vault.CustomThemeSpec(nil), p.CustomThemes...)
		a.CustomThemes.Set(cpThemes)
	}
	if len(p.Playbooks) > 0 && a.UserPlaybooks != nil {
		cpPBs := append([]playbook.Spec(nil), p.Playbooks...)
		a.UserPlaybooks.Set(cpPBs)
	}
	if p.Settings != nil && len(p.Settings.CustomKeybindings) > 0 && a.CustomKeybindings != nil {
		cpKeys := make(map[string]string, len(p.Settings.CustomKeybindings))
		for k, v := range p.Settings.CustomKeybindings {
			cpKeys[k] = v
		}
		a.CustomKeybindings.Set(cpKeys)
	}
	if len(p.CommandHistory) > 0 {
		a.CommandHistory.Set(p.CommandHistory)
	}
	if len(p.PacketHistory) > 0 {
		a.PacketHistory.Set(p.PacketHistory)
	}
	if p.ShowHiddenFiles != nil {
		a.FilerShowHidden.Set(*p.ShowHiddenFiles)
	}
	if len(p.FilerBookmarks) > 0 && a.FilerBookmarks != nil {
		a.FilerBookmarks.Set(p.FilerBookmarks)
	}
	if p.HostAutoRefresh != nil {
		a.HostAutoRefresh.Set(*p.HostAutoRefresh)
	}
	if len(p.RelayRules) > 0 {
		a.SavedRelays.Set(p.RelayRules)
		for _, sr := range p.RelayRules {
			pipe := a.RelayMgr.AddPipe(relay.PipeConfig{
				ID:   sr.ID,
				Name: sr.Name,
				Left: relay.EndpointSpec{
					URI:       sr.LeftURI,
					FramerCfg: protocol.ConfigMap(sr.LeftFramerCfg),
				},
				Right: relay.EndpointSpec{
					URI:       sr.RightURI,
					FramerCfg: protocol.ConfigMap(sr.RightFramerCfg),
				},
				Direction:      relay.DirectionMode(sr.Direction),
				BroadcastPeers: sr.BroadcastPeers,
				AutoReconnect:  sr.AutoReconnect,
			})
			if sr.AutoStart {
				go func(rp *relay.Pipe) {
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer cancel()
					_ = rp.Start(ctx)
				}(pipe)
			}
		}
	}
	if len(p.ChainServiceRules) > 0 {
		if a.SavedChainServices != nil {
			a.SavedChainServices.Set(p.ChainServiceRules)
		}
		for _, cr := range p.ChainServiceRules {
			var hops []relay.ChainHopConfig
			for _, h := range cr.Hops {
				hops = append(hops, relay.ChainHopConfig{
					Name:     h.Name,
					Nodes:    h.Nodes,
					Strategy: relay.SelectorStrategy(h.Strategy),
				})
			}
			a.RelayMgr.AddChainService(relay.ChainServiceConfig{
				ID:           cr.ID,
				Name:         cr.Name,
				ListenerType: cr.ListenerType,
				ListenAddr:   cr.ListenAddr,
				WSPath:       cr.WSPath,
				HandlerType:  cr.HandlerType,
				AuthUser:     cr.AuthUser,
				AuthPass:     cr.AuthPass,
				Forwarder: relay.ForwarderConfig{
					Targets:  cr.Targets,
					Strategy: relay.SelectorStrategy(cr.Strategy),
				},
				Hops:          hops,
				CustomDialers: a.buildCustomSSHTabDialers(),
			})
		}
	}
	if len(p.PanelZones) > 0 {
		merged := DefaultPanelZones()
		for k, v := range p.PanelZones {
			if _, known := merged[PanelID(k)]; known {
				if DockZone(v) == ZoneFloating {
					continue
				}
				merged[PanelID(k)] = DockZone(v)
			}
		}
		a.PanelZones.Set(merged)
	}
	if len(p.ActiveZonePanel) > 0 {
		mergedActive := DefaultActiveZoneTabs()
		for k, v := range p.ActiveZonePanel {
			mergedActive[DockZone(k)] = PanelID(v)
		}
		a.ActiveZoneTab.Set(mergedActive)
	}
	if len(p.CollapsedZones) > 0 {
		cz := make(map[DockZone]bool, len(p.CollapsedZones))
		for k, v := range p.CollapsedZones {
			if v {
				cz[DockZone(k)] = true
			}
		}
		a.ZoneCollapsed.Set(cz)
	}
	if p.LeftDockOpen != nil {
		a.LeftDockOpen.Set(*p.LeftDockOpen)
	}
	if p.RightDockOpen != nil {
		a.RightDockOpen.Set(*p.RightDockOpen)
	}
	if p.BottomDockOpen != nil {
		a.BottomDockOpen.Set(*p.BottomDockOpen)
	}
	if p.CompactHeaderMode != nil {
		a.CompactHeaderMode.Set(*p.CompactHeaderMode)
	}
	if p.MyDesk != nil {
		if a.MyDeskUI == nil {
			a.MyDeskUI = NewMyDeskUIState()
		}
		a.MyDeskUI.ApplyStoredMyDeskConfig(p.MyDesk)
	}
	if p.Cloudflare != nil {
		if a.CFTunnelUI == nil {
			a.CFTunnelUI = NewCFTunnelUIState()
		}
		a.CFTunnelUI.ApplyStoredCloudflareConfig(p.Cloudflare)
	}
	if p.RsyncDaemon != nil {
		if a.RsyncDaemonUI == nil {
			a.RsyncDaemonUI = NewRsyncDaemonUIState(a.localFilerDir)
		}
		a.RsyncDaemonUI.ApplyStoredRsyncDaemonConfig(p.RsyncDaemon)
	}
	if p.WireGuard != nil {
		WireGuardState(a).ApplyStoredWireGuardSection(p.WireGuard)
	}
	if p.Settings != nil && a.Settings != nil {
		a.Settings.ApplyFromVaultSettings(p.Settings)
		if a.DataSync != nil {
			a.DataSync.LoadFromVaultSettings(p.Settings)
		}
		a.ApplyTerminalSettingsLive()
	}
	a.LoadKeyringFromVaultPayload(p.KeyringEntries, p.MountedKDBXPaths)
	a.LoadCryptoRecipesFromVault(p.CryptoRecipes)
	a.SyncKnownHostsPathWithVault()
	a.ApplyExperimentalGateSideEffects(a.ExperimentalEnabledPeek())
	if p.ThemeName != "" {
		a.setUnifiedThemeInternal(p.ThemeName)
	}
}

func isLegacyBuiltInDemoID(id string) bool {
	switch id {
	case "bm-tcp-srv", "bm-tcp-cli", "bm-udp-srv", "bm-udp-cli", "bm-udp-mcast":
		return true
	default:
		return false
	}
}

// SaveVault persists bookmarks, quick commands, command history, hidden-file setting, tunnel & chain rules,
// UI language, theme, and 5-zone panel layout to disk.
// When a live GUI window is bound (a.Window() != nil), PBKDF2-SHA256 encryption and disk I/O are coalesced
// onto a single background worker so the Main UI Thread never stalls. Headless callers write synchronously.
func (a *AppState) SaveVault() error {
	if a == nil || strings.TrimSpace(a.VaultPath) == "" {
		return nil
	}
	// Never overwrite an on-disk vault while locked or while in-memory secrets are sealed in MemEnclave!
	if a.ScreenLocked.Peek() || (a.MemEnclave != nil && a.MemEnclave.IsSealed()) {
		return nil
	}
	snap := a.BuildVaultPayloadSnapshot()
	if a.HasFeature(FeatMyDesk) {
		defer a.NotifyExternalMyDeskOwnerConfigReload()
	}
	if a.Window() != nil && !a.IsShuttingDown() {
		a.enqueueVaultSaveAsync(&snap)
		return nil
	}
	return a.saveVaultSnapshotToDisk(&snap)
}

func (a *AppState) CurrentBackgroundHex() string {
	bg := a.UITheme.Peek().Background
	return fmt.Sprintf("#%02x%02x%02x", bg.R, bg.G, bg.B)
}

func (a *AppState) BindWindow(w *mygo.Window) {
	a.postMu.Lock()
	a.win = w
	a.postMu.Unlock()
	if w != nil {
		_ = w.SetBackgroundColor(a.CurrentBackgroundHex())
		w.OnFocus(func() {
			a.NoteActiveModalHostWindow(modalHostMain)
		})
		a.SyncMyDeskRemoteIndicatorWindow()
	}
}

func (a *AppState) Window() *mygo.Window {
	a.postMu.RLock()
	defer a.postMu.RUnlock()
	return a.win
}

func (a *AppState) BindUIContext(c *ui.Context) {
	if c != nil {
		a.uiGoroutineID.Store(currentGoroutineID())
	}
	a.postMu.Lock()
	a.uiCtx = c
	queued := a.pendingUIPosts
	a.pendingUIPosts = nil
	a.postMu.Unlock()
	if c != nil && !a.IsShuttingDown() {
		for _, fn := range queued {
			if fn != nil {
				c.Post(a.wrapUIPost("PostUI", fn))
			}
		}
	}
}

func (a *AppState) PostUI(fn func()) {
	if a == nil || fn == nil || a.IsShuttingDown() {
		return
	}
	a.postMu.Lock()
	c := a.uiCtx
	if c == nil {
		if !a.IsShuttingDown() {
			a.pendingUIPosts = append(a.pendingUIPosts, fn)
		}
		a.postMu.Unlock()
		return
	}
	a.postMu.Unlock()
	c.Post(a.wrapUIPost("PostUI", fn))
}

func (a *AppState) ActiveTab() *TabSession {
	activeID := a.ActiveTabID.Get()
	for _, t := range a.Tabs.Get() {
		if t.ID == activeID {
			return t
		}
	}
	return nil
}

// ActiveTabPeek returns the currently active TabSession without subscribing to reactive UI signals.
func (a *AppState) ActiveTabPeek() *TabSession {
	if a == nil || a.ActiveTabID == nil || a.Tabs == nil {
		return nil
	}
	activeID := a.ActiveTabID.Peek()
	for _, t := range a.Tabs.Peek() {
		if t.ID == activeID {
			return t
		}
	}
	return nil
}

// isFloatingTabShaded reactively reports whether tabID is currently floated and rolled-up (shaded).
func (a *AppState) isFloatingTabShaded(tabID string) bool {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return false
	}
	for _, ft := range a.FloatingTabs.Get() {
		if ft != nil && ft.TabID == tabID {
			return ft.Shaded != nil && ft.Shaded.Get()
		}
	}
	return false
}

// isFloatingTabShadedPeek reports whether tabID is currently floated and rolled-up (shaded).
func (a *AppState) isFloatingTabShadedPeek(tabID string) bool {
	if a == nil || a.FloatingTabs == nil || tabID == "" {
		return false
	}
	for _, ft := range a.FloatingTabs.Peek() {
		if ft != nil && ft.TabID == tabID {
			return ft.Shaded != nil && ft.Shaded.Peek()
		}
	}
	return false
}

// FocusedTab returns the currently focused tab (either a floating tab or the active docked tab) reactively.
func (a *AppState) FocusedTab() *TabSession {
	if a == nil || a.Tabs == nil {
		return nil
	}
	var focusID string
	if a.FocusedTabID != nil {
		focusID = a.FocusedTabID.Get()
	}
	_ = a.ActiveTabID.Get()
	if a.FloatingTabs != nil {
		_ = a.FloatingTabs.Get()
	}
	if focusID != "" && ((a.IsTabFloating(focusID) && !a.isFloatingTabShaded(focusID)) || a.IsTabDetachedOS(focusID)) {
		for _, t := range a.Tabs.Get() {
			if t != nil && t.ID == focusID {
				return t
			}
		}
	}
	return a.ActiveTab()
}

// FocusedTabPeek is the non-reactive snapshot variant of FocusedTab.
func (a *AppState) FocusedTabPeek() *TabSession {
	if a == nil || a.Tabs == nil {
		return nil
	}
	if a.FocusedTabID != nil {
		if focusID := a.FocusedTabID.Peek(); focusID != "" && ((a.IsTabFloatingPeek(focusID) && !a.isFloatingTabShadedPeek(focusID)) || a.IsTabDetachedOSPeek(focusID)) {
			for _, t := range a.Tabs.Peek() {
				if t != nil && t.ID == focusID {
					return t
				}
			}
		}
	}
	return a.ActiveTabPeek()
}

// SetFocusedTab updates the focused tab used to drive right-sidebar panels (Host Info, Containers/VMs,
// Outline) and Filer VFS binding, supporting both docked tabs and floating Main-View windows.
func (a *AppState) SetFocusedTab(tabID string) {
	if a == nil {
		return
	}
	if a.FocusedTabID != nil && a.FocusedTabID.Peek() != tabID {
		a.FocusedTabID.Set(tabID)
	}
	if tab := a.findTabByIDPeek(tabID); tab != nil && (tab.Kind == TabKindSession || tab.Kind == TabKindKVM) {
		if a.LastFocusedSessionTabID != nil && a.LastFocusedSessionTabID.Peek() != tabID {
			a.LastFocusedSessionTabID.Set(tabID)
		}
	}
	a.syncFilerToContextTab()
}

func (a *AppState) syncFilerToContextTab() {
	if a == nil {
		return
	}
	target := a.ResolveOpsTargetTabPeek()
	if target != nil {
		if vfs := a.resolveTabVFS(target); vfs != nil {
			if a.activeVFS != vfs {
				a.BindFilerToVFS(vfs, "")
			}
			return
		}
	}
	a.BindFilerToLocal("")
}

func (a *AppState) SetActiveTab(tabID string) {
	if !a.IsTabDetachedOSPeek(tabID) {
		a.NoteActiveModalHostWindow(modalHostMain)
	}
	prevActive := a.ActiveTabID.Peek()
	a.ActiveTabID.Set(tabID)
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil && !a.SplitRoot.Peek().isLeaf() {
		leaves := a.SplitLeafTabIDs()
		inTree := false
		for _, lid := range leaves {
			if lid == tabID {
				inTree = true
				break
			}
		}
		if !inTree && len(leaves) > 0 {
			targetLeaf := prevActive
			if targetLeaf == "" || targetLeaf == tabID {
				targetLeaf = leaves[len(leaves)-1]
			}
			if updated, ok := replaceLeafTabIDInTree(cloneSplitTree(a.SplitRoot.Peek()), targetLeaf, tabID); ok {
				a.SplitRoot.Set(updated)
			} else if updated2, ok2 := replaceLeafTabIDInTree(cloneSplitTree(a.SplitRoot.Peek()), leaves[len(leaves)-1], tabID); ok2 {
				a.SplitRoot.Set(updated2)
			}
		}
		a.syncLegacySplitSignals()
	} else if a.WorkspaceSplitAxis.Peek() == "" {
		a.PrimaryTabID.Set(tabID)
	} else if tabID == a.PrimaryTabID.Peek() {
		a.FocusedPane.Set(0)
	} else if tabID == a.SecondaryTabID.Peek() {
		a.FocusedPane.Set(1)
	} else if a.FocusedPane.Peek() == 1 {
		a.SecondaryTabID.Set(tabID)
	} else {
		a.PrimaryTabID.Set(tabID)
	}
	for _, t := range a.Tabs.Peek() {
		if t.ID == tabID {
			if t.Kind == TabKindRemoteTopo && a.RightDockOpen != nil {
				a.RightDockOpen.Set(false)
			}
			break
		}
	}
	a.SetFocusedTab(tabID)
}

func (a *AppState) resolveNamedTheme(name string) (*ui.Theme, *terminal.Theme, bool) {
	if a != nil && a.CustomThemes != nil {
		for _, ct := range a.CustomThemes.Peek() {
			if strings.EqualFold(ct.Name, name) {
				termTh := BuildTerminalThemeFromSpec(ct)
				return DeriveWorkbenchThemeFromTerminalTheme(termTh), termTh, true
			}
		}
	}
	uiTh, termTh := DeriveWorkbenchTheme(name)
	return uiTh, termTh, false
}

func (a *AppState) setUnifiedThemeInternal(name string) {
	uiTh, termTh, _ := a.resolveNamedTheme(name)
	a.TerminalThemeName.Set(name)
	a.UITheme.Set(uiTh)
	a.TermTheme.Set(termTh)
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c != nil {
		c.SetTheme(uiTh)
	}
	if w := a.Window(); w != nil {
		_ = w.SetBackgroundColor(a.CurrentBackgroundHex())
	}
	for _, tab := range a.Tabs.Peek() {
		if tab.Term != nil {
			tab.Term.SetTheme(termTh, termTh)
		}
	}
}

func (a *AppState) ApplyBuiltinTheme(name string) {
	_, _, isCustom := a.resolveNamedTheme(name)
	if !isCustom {
		if _, err := terminal.BuiltinTheme(name); err != nil {
			a.StatusBanner.Set("Theme load error: " + err.Error())
			return
		}
	}
	a.setUnifiedThemeInternal(name)
	a.StatusBanner.Set("Theme: " + name)
	_ = a.SaveVault()
}

// --- Unified Local & Remote VFS Filer Operations ---

func (a *AppState) BindFilerToLocal(dir string) {
	explicitTarget := strings.TrimSpace(dir) != ""
	wasRemote := a.activeVFS != nil
	a.activeVFS = nil
	a.FilerModeLabel.Set("LOCAL")
	if dir == "" {
		dir = a.localFilerDir
	}
	if wasRemote {
		a.ClearFilerSelection()
		a.ResetFilerHistory(dir)
	}
	a.RefreshFiler(dir)
	if explicitTarget {
		a.RevealPanel(PanelFiler)
	}
}

func (a *AppState) buildVaultPayload() vault.Payload {
	return a.BuildVaultPayloadSnapshot()
}

// SaveVaultOrWarn persists the vault asynchronously and surfaces any disk/encryption failure on StatusBanner.
func (a *AppState) SaveVaultOrWarn() {
	if a == nil {
		return
	}
	if err := a.SaveVault(); err != nil {
		msg := "Vault save failed: " + err.Error()
		a.RunOnUI(func() {
			a.StatusBanner.Set(msg)
		})
	}
}

// ShutdownAll cleanly stops all active sessions, background relays, TFTP, LAN sync host, and embedded VNC services
// without blocking the Main UI Thread on unresponsive remote TCP sockets.
func (a *AppState) ShutdownAll() {
	if a == nil {
		return
	}
	_ = a.FlushPendingVaultSave()
	for _, t := range a.Tabs.Peek() {
		if t != nil {
			t.Shutdown()
		}
	}
	a.StopAllTabBridges()
	a.StopRemoteTcpdumpDiagnostic()
	a.StopRsyncExecution()
	a.StopRsyncDaemonServer()
	a.StopAllWireGuardServices()
	a.StopLocalAgentSocketServer()
	a.CloseAsciicastPlayerTerminal()
	if a.FileConflictUI != nil {
		a.FileConflictUI.deliverDecision(FileConflictDecision{Action: ConflictActionCancel})
	}
	a.CloseRelayLivenessMonitor()
	if a.MyDeskUI != nil {
		a.MyDeskUI.stopPollLoop()
		a.RunOnUI(func() {
			a.MyDeskUI.Running.Set(false)
			a.MyDeskUI.HubRunning.Set(false)
		})
	}

	if a.HTTPFileShareUI != nil {
		a.HTTPFileShareUI.stopPollLoop()
	}
	if a.PortTunnelUI != nil {
		a.PortTunnelUI.stopPollLoop()
	}
	var wsCap interface{ Close() }
	if a.WebShareUI != nil && a.WebShareUI.capturer != nil {
		wsCap = a.WebShareUI.capturer
	}
	a.RunOnUI(func() {
		if a.DataSync != nil {
			a.DataSync.LANRunning.Set(false)
			a.DataSync.LANStatusText.Set("")
		}
		if a.VNCServiceUI != nil {
			a.VNCServiceUI.Running.Set(false)
			a.VNCServiceUI.Status.Set("")
		}
		if a.HTTPFileShareUI != nil {
			a.HTTPFileShareUI.Running.Set(false)
			a.HTTPFileShareUI.ShareURL.Set("")
			a.HTTPFileShareUI.StatsBadge.Set("")
		}
		if a.WebShareUI != nil {
			a.WebShareUI.Authorizing.Set(false)
			a.WebShareUI.Running.Set(false)
			a.WebShareUI.Paused.Set(false)
			a.WebShareUI.ShareURL.Set("")
			a.WebShareUI.ViewerBadge.Set("")
			a.WebShareUI.Status.Set("")
		}
		if a.PortTunnelUI != nil {
			a.PortTunnelUI.Snapshots.Set(nil)
		}
	})
	a.cancelLifecycle()

	relayMgr := a.RelayMgr
	tftpSrv := a.TFTPServer
	peerSyncSrv := a.PeerSyncSrv
	vncSrv := a.VNCServer
	xferQ := a.XferQueue
	httpSrv := a.HTTPFileServer
	webStreamer := a.WebStreamer
	tunnelMgr := a.PortTunnelMgr
	mdHost := a.MyDeskHost
	mdRelay := a.MyDeskRelay
	cfMgr := a.CFTunnelMgr
	stopHeavy := func() {
		if wsCap != nil {
			wsCap.Close()
		}
		if relayMgr != nil {
			relayMgr.StopAll()
		}
		if tftpSrv != nil {
			tftpSrv.Stop()
		}
		if peerSyncSrv != nil {
			peerSyncSrv.Stop()
		}
		if vncSrv != nil {
			vncSrv.Stop()
		}
		if xferQ != nil {
			xferQ.Close()
		}
		if httpSrv != nil {
			httpSrv.Stop()
		}
		if webStreamer != nil {
			webStreamer.Stop()
		}
		if tunnelMgr != nil {
			tunnelMgr.StopAll()
		}
		if mdHost != nil {
			mdHost.Stop()
		}
		if mdRelay != nil {
			mdRelay.Stop()
		}
		if cfMgr != nil {
			cfMgr.StopAll()
		}
	}
	if a.IsUIThread() {
		go stopHeavy()
	} else {
		done := make(chan struct{})
		var doneOnce sync.Once
		go func() {
			defer doneOnce.Do(func() { close(done) })
			stopHeavy()
		}()
		select {
		case <-done:
		case <-time.After(150 * time.Millisecond):
		}
	}
	CleanupAppScopedRegistries(a)
}

func (a *AppState) BindFilerToVFS(vfs protocol.VFSSession, dir string) {
	prevVFS := a.activeVFS
	a.activeVFS = vfs
	if a.FilerError != nil {
		a.FilerError.Set("")
	}
	if prevVFS != vfs {
		if a.FilerRemoteHome != nil {
			a.FilerRemoteHome.Set("")
		}
		a.ClearFilerSelection()
		a.ResetFilerHistory(dir)
	}
	a.FilerItems.Set(nil)
	a.FilerDir.Set(dir)
	a.FilerModeLabel.Set(strings.ToUpper(vfs.Protocol()))
	a.RefreshFiler(dir)
}

func (a *AppState) IsRemoteFiler() bool {
	return a.activeVFS != nil
}

func (a *AppState) RefreshFiler(dir string) {
	vfs := a.activeVFS
	sortBy := "name"
	sortDesc := false
	if a.FilerSortBy != nil {
		sortBy = a.FilerSortBy.Peek()
	}
	if a.FilerSortDesc != nil {
		sortDesc = a.FilerSortDesc.Peek()
	}
	if vfs == nil {
		if dir == "" {
			dir = a.localFilerDir
		}
		abs, err := filepath.Abs(dir)
		if err == nil {
			dir = abs
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if a.FilerError != nil {
				a.FilerError.Set(err.Error())
			}
			a.StatusBanner.Set("Filer: " + err.Error())
			return
		}
		if a.FilerError != nil && a.FilerError.Peek() != "" {
			a.FilerError.Set("")
		}
		items := make([]FilerItem, 0, len(entries)+1)
		parent := filepath.Dir(dir)
		if parent != dir {
			items = append(items, FilerItem{Path: parent, Name: "..", IsDir: true, SizeStr: "<UP>"})
		}
		for _, e := range entries {
			info, _ := e.Info()
			var sz int64
			var modUnix int64
			var fmode fs.FileMode
			sizeStr := "-"
			modStr := ""
			if info != nil {
				sz = info.Size()
				fmode = info.Mode()
				modUnix = info.ModTime().Unix()
				if e.IsDir() {
					sizeStr = "<DIR>"
				} else {
					sizeStr = formatByteCount(uint64(sz))
				}
				modStr = FormatMonthDayClockFast(info.ModTime())
			}
			items = append(items, FilerItem{
				Path:    filepath.Join(dir, e.Name()),
				Name:    e.Name(),
				IsDir:   e.IsDir(),
				Size:    sz,
				SizeStr: sizeStr,
				ModStr:  modStr,
				ModUnix: modUnix,
				Mode:    fmode,
			})
		}
		SortFilerItemsByMode(items, sortBy, sortDesc)
		a.localFilerDir = dir
		if a.TFTPServer != nil && a.TFTPServer.IsRunning() {
			_ = a.TFTPServer.SetRootDir(dir)
		}
		a.FilerDir.Set(dir)
		a.FilerItems.Set(items)
		a.PruneFilerSelectionToCurrentItems(items)
		a.RecordFilerHistoryDir(dir)
		return
	}

	if a.FilerLoading != nil {
		a.FilerLoading.Set(true)
	}
	needRemoteHome := a.FilerRemoteHome != nil && a.FilerRemoteHome.Peek() == ""
	go func() {
		defer func() {
			a.PostUI(func() {
				if a.FilerLoading != nil {
					a.FilerLoading.Set(false)
				}
			})
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		target := strings.ReplaceAll(strings.TrimSpace(dir), `\`, "/")
		var resolvedHome string
		if target == "" {
			pwd, err := vfs.Pwd(ctx)
			if err != nil {
				msg := err.Error()
				if errors.Is(err, mydesk.ErrVFSDisabled) || strings.Contains(msg, "file transfer is disabled") {
					msg = a.TP("filer.err_mydesk_vfs_disabled")
				}
				a.PostUI(func() {
					if a.activeVFS == vfs && a.FilerError != nil {
						a.FilerError.Set(msg)
					}
					a.StatusBanner.Set("Remote Filer: " + msg)
				})
				return
			}
			if pwd != "" {
				target = strings.ReplaceAll(pwd, `\`, "/")
				resolvedHome = target
			} else {
				target = "/"
			}
		} else if needRemoteHome {
			if pwd, pErr := vfs.Pwd(ctx); pErr == nil && pwd != "" {
				resolvedHome = strings.ReplaceAll(pwd, `\`, "/")
			}
		}
		if len(target) >= 2 && target[1] == ':' {
			target = "/" + target
		}
		if len(target) == 3 && target[0] == '/' && ((target[1] >= 'A' && target[1] <= 'Z') || (target[1] >= 'a' && target[1] <= 'z')) && target[2] == ':' {
			if vfs.Protocol() == "ssh" || vfs.Protocol() == "sftp" {
				target += "/"
			}
		}
		if isWindowsDriveStylePath(target) || isWindowsDriveStylePath(resolvedHome) {
			a.PostUI(func() {
				for _, cand := range a.Tabs.Peek() {
					if cand != nil && cand.Session() != nil {
						if cvfs, ok := cand.Session().(protocol.VFSSession); ok && cvfs == vfs && !IsTabWindowsTarget(cand) {
							a.SetTabTargetOS(cand, "windows")
							if cand.CapabilitiesPeek().AllowHostInfo {
								a.RefreshActiveHostTelemetry(cand)
							}
						}
					}
				}
			})
		}
		entries, err := vfs.ReadDir(ctx, target)
		if err != nil {
			msg := err.Error()
			if errors.Is(err, mydesk.ErrVFSDisabled) || strings.Contains(msg, "file transfer is disabled") {
				msg = a.TP("filer.err_mydesk_vfs_disabled")
			}
			a.PostUI(func() {
				if a.activeVFS == vfs && a.FilerError != nil {
					a.FilerError.Set(msg)
				}
				a.StatusBanner.Set("Remote Filer: " + msg)
			})
			return
		}
		items := make([]FilerItem, 0, len(entries)+1)
		trimmedTarget := strings.TrimRight(target, "/")
		if trimmedTarget != "" && target != "/" {
			parent := path.Dir(trimmedTarget)
			if parent == "" || parent == "." || parent == trimmedTarget {
				parent = "/"
			}
			items = append(items, FilerItem{Path: parent, Name: "..", IsDir: true, SizeStr: "<UP>"})
		}
		for _, e := range entries {
			sizeStr := formatByteCount(uint64(max(int64(0), e.Size)))
			if e.IsDir {
				sizeStr = "<DIR>"
			}
			modStr := ""
			var modUnix int64
			if !e.ModTime.IsZero() {
				modStr = e.ModTime.Format("01-02 15:04")
				modUnix = e.ModTime.Unix()
			}
			items = append(items, FilerItem{
				Path:    e.Path,
				Name:    e.Name,
				IsDir:   e.IsDir,
				Size:    e.Size,
				SizeStr: sizeStr,
				ModStr:  modStr,
				ModUnix: modUnix,
				Mode:    e.Mode,
			})
		}
		SortFilerItemsByMode(items, sortBy, sortDesc)
		a.PostUI(func() {
			if a.activeVFS != vfs {
				return
			}
			if a.FilerError != nil && a.FilerError.Peek() != "" {
				a.FilerError.Set("")
			}
			if resolvedHome != "" && a.FilerRemoteHome != nil {
				a.FilerRemoteHome.Set(resolvedHome)
			}
			a.FilerDir.Set(target)
			a.FilerItems.Set(items)
			a.PruneFilerSelectionToCurrentItems(items)
			a.RecordFilerHistoryDir(target)
		})
	}()
}

func sortFilerItems(items []FilerItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Name == ".." {
			return true
		}
		if items[j].Name == ".." {
			return false
		}
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})
}

func (a *AppState) OpenFileInBuiltInEditor(item FilerItem) {
	if item.Size > 4*1024*1024 {
		a.StatusBanner.Set("File exceeds 4 MB built-in editor safety limit; use Download instead.")
		return
	}
	vfs := a.activeVFS
	if existing := a.FindExistingEditorTab(vfs, item.Path); existing != nil {
		a.SetActiveTab(existing.ID)
		SyncEditorTelemetrySignals(existing)
		a.StatusBanner.Set("Focused " + item.Name)
		return
	}
	connTimeout := a.Settings.ResolvedConnectTimeout()
	go func() {
		var content []byte
		var err error
		if vfs == nil {
			content, err = ReadBoundedLocalEditorFile(item.Path, MaxBuiltInEditorFileBytes)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), connTimeout)
			defer cancel()
			rc, oErr := vfs.OpenReader(ctx, item.Path, 0)
			if oErr != nil {
				err = oErr
			} else {
				content, err = ReadBoundedEditorBytes(rc, MaxBuiltInEditorFileBytes)
				_ = rc.Close()
			}
		}
		if err != nil {
			a.PostUI(func() { a.StatusBanner.Set("Open editor failed: " + err.Error()) })
			return
		}

		a.PostUI(func() {
			buf := editor.NewBuffer(string(content))
			if lang := editor.LanguageFor(item.Name); lang != nil {
				buf.SetLanguage(lang)
			}
			edState := &editor.State{
				Buffer:     buf,
				LineHeight: 1.35,
				TabSize:    4,
			}
			scope := "local"
			if vfs != nil {
				scope = vfs.Protocol()
			}
			tab := a.newBlankTab(item.Name, scope+" › "+item.Path, "", "#f97316", ViewModeVT)
			tab.Kind = TabKindEditor
			tab.EditorState = edState
			tab.EditorPath = item.Path
			tab.EditorRemote = vfs
			tab.EditorDirty = ui.NewSignal(false)
			tab.StateText.Set("editor")
			SyncEditorTelemetrySignals(tab)
			a.mountTab(tab)
			a.StatusBanner.Set("Opened " + item.Name)
		})
	}()
}

func (a *AppState) SaveEditorTab(tab *TabSession) {
	if tab == nil || tab.Kind != TabKindEditor || tab.EditorState == nil {
		return
	}
	data := []byte(tab.EditorState.Buffer.String())
	targetPath := tab.EditorPath
	vfs := tab.EditorRemote

	go func() {
		var err error
		if vfs == nil {
			err = os.WriteFile(targetPath, data, 0644)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			wc, oErr := vfs.OpenWriter(ctx, targetPath, protocol.WriteOptions{
				Perm:      0644,
				Overwrite: true,
				TotalSize: int64(len(data)),
			})
			if oErr != nil {
				err = oErr
			} else {
				_, wErr := wc.Write(data)
				cErr := wc.Close()
				if wErr != nil {
					err = wErr
				} else {
					err = cErr
				}
			}
		}

		a.PostUI(func() {
			if err != nil {
				a.StatusBanner.Set("Save failed: " + err.Error())
				return
			}
			tab.EditorState.Buffer.MarkSaved()
			tab.EditorDirty.Set(false)
			SyncEditorTelemetrySignals(tab)
			a.StatusBanner.Set(fmt.Sprintf("Saved %s (%d B)", targetPath, len(data)))
			a.RefreshFiler(a.FilerDir.Peek())
		})
	}()
}

// --- Session Opening & Lifecycle ---

func (a *AppState) OpenBookmark(bm Bookmark) {
	if bm.URI == "shell://local" {
		a.OpenLocalShellTab(bm.Name, bm.BadgeHex)
		return
	}
	if IsLibvirtWholeHostStudioURI(bm.URI) {
		parsed, _ := ParseLibvirtConnectionURI(bm.URI)
		a.OpenKVMWorkbenchTab(bm.URI, nil, parsed.VMName)
		return
	}
	if IsPVEScheme(bm.URI) {
		a.OpenPVEWorkbenchTab(bm.URI, nil)
		return
	}
	if IsVSphereScheme(bm.URI) {
		a.OpenVSphereWorkbenchTab(bm.URI)
		return
	}
	caps := CapabilitiesForURI(bm.URI)
	mode := caps.SanitizeView(bm.DefaultMode)
	var framerCfg protocol.ConfigMap
	if caps.AllowFraming {
		framerCfg = bm.FramerCfg
	}
	tab := a.OpenProtocolSessionAsync(CleanBookmarkDisplayName(bm), bm.URI, BookmarkEffectiveAccentHex(bm), mode, framerCfg, nil)
	if tab != nil && len(bm.Forwards) > 0 {
		for _, fw := range bm.Forwards {
			tab.RecordTabPortForward(protocol.ForwardType(fw.Type), fw.BindAddr, fw.TargetAddr)
		}
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			a.RestoreTabSelfHealingState(tab, sshSess)
		}
	}
}

func (a *AppState) newBlankTab(title, subtitle, rawURI, badgeHex string, mode ViewMode) *TabSession {
	id := fmt.Sprintf("tab-%d", a.tabSeq.Add(1))
	if badgeHex == "" {
		badgeHex = "#3b82f6"
	}
	return &TabSession{
		App:                a,
		ID:                 id,
		Kind:               TabKindSession,
		RawURI:             rawURI,
		Title:              ui.NewSignal(title),
		Subtitle:           ui.NewSignal(subtitle),
		BadgeHex:           badgeHex,
		BadgeColor:         ui.NewSignal(badgeHex),
		Pinned:             ui.NewSignal(false),
		CustomTitleLocked:  ui.NewSignal(false),
		SessionRev:         ui.NewSignal[uint64](0),
		SerialVFSMounted:   ui.NewSignal(false),
		Disconnected:       ui.NewSignal(false),
		Connecting:         ui.NewSignal(false),
		DisconnectReason:   ui.NewSignal(""),
		DisconnectedAt:     ui.NewSignal(""),
		Mode:               ui.NewSignal(string(mode)),
		SplitPercent:       ui.NewSignal[float32](50),
		SyncChannel:        ui.NewSignal(0),
		StateText:          ui.NewSignal("connecting"),
		StatsText:          ui.NewSignal("RX 0 B · TX 0 B"),
		PeersList:          ui.NewSignalFunc([]protocol.PeerInfo{}, nil),
		ForwardsList:       ui.NewSignalFunc([]*protocol.PortForwardRule{}, nil),
		SelectedPeer:       ui.NewSignal(""),
		FindBarOpen:        ui.NewSignal(false),
		FindQuery:          ui.NewSignal(""),
		FindStatus:         ui.NewSignal(""),
		LocalComposerOn:    ui.NewSignal(false),
		LocalCmdDraft:      ui.NewSignal(""),
		ComposeScope:       ui.NewSignal("current"),
		LastSelectedText:   ui.NewSignal(""),
		DetectedPVEVersion: ui.NewSignal(""),
		TermPromptPrefix:   ui.NewSignal(""),
		TermSuggestions:    ui.NewSignalFunc([]string{}, nil),
		TermLSPItems:       ui.NewSignalFunc([]LSPCompletionItem{}, nil),
		TermSuggestionIdx:  ui.NewSignal(0),
		TermCursorAnchor:   ui.NewSignalFunc(CursorPopupAnchor{}, nil),
		OpsState:           NewOpsManagerState(),
		DesktopView: func() *RemoteDesktopViewState {
			if mode == ViewModeDesktop || isGraphicalDesktopSchemeName(ExtractURIScheme(rawURI)) {
				return NewRemoteDesktopViewState()
			}
			return nil
		}(),
		TargetOS:            ui.NewSignal(""),
		HostInfo:            ui.NewSignalFunc(HostTelemetrySnapshot{}, nil),
		HostProbing:         ui.NewSignal(false),
		hostDelta:           NewHostDeltaState(),
		PinDTR:              ui.NewSignal(true),
		PinRTS:              ui.NewSignal(true),
		ModemStatus:         ui.NewSignal("CTS:- DSR:- DCD:-"),
		XYVariant:           ui.NewSignal(string(transfer.VariantYModem)),
		TransferMsg:         ui.NewSignal(""),
		ZModemActive:        ui.NewSignal(false),
		LoggingActive:       ui.NewSignal(false),
		CastRecording:       ui.NewSignal(false),
		Frames:              ui.NewSignalFunc([]FrameRow{}, nil),
		FrameFilter:         ui.NewSignal(""),
		SelectedSeq:         ui.NewSignal[uint64](0),
		AutoScrollHex:       ui.NewSignal(true),
		HexReverseOrder:     ui.NewSignal(false),
		PauseCapture:        ui.NewSignal(false),
		SendInput:           ui.NewSignal("01 03 00 00 00 0A"),
		SendFormat:          ui.NewSignal("Hex"),
		SendLineEnding:      ui.NewSignal("None"),
		SendBroadcast:       ui.NewSignal(false),
		TimerInterval:       ui.NewSignal("1000"),
		TimerRunning:        ui.NewSignal(false),
		TriggerEnabled:      ui.NewSignal(false),
		TriggerMatch:        ui.NewSignal("PING"),
		TriggerReply:        ui.NewSignal("PONG\\r\\n"),
		OutlineItems:        ui.NewSignalFunc([]OutlineItem{}, nil),
		ExpectMatcher:       expectrule.NewSessionMatcher(rawURI),
		AutoReconnectPaused: ui.NewSignal(false),
		AutoReconnectStatus: ui.NewSignal(""),
	}
}

func (a *AppState) defaultTerminalTheme() *terminal.Theme {
	if th := a.TermTheme.Peek(); th != nil {
		return th
	}
	_, th := DeriveWorkbenchTheme(a.TerminalThemeName.Peek())
	return th
}

// makeTerminalKeyHook handles unified workbench hotkeys (including Enter-to-Reconnect and Alt+Enter completion),
// records executed shell commands into CommandHistory, and schedules live prompt suggestion syncing.
func (a *AppState) makeTerminalKeyHook(tab *TabSession) func(ui.Modifiers, ui.Key) bool {
	return func(mods ui.Modifiers, key ui.Key) bool {
		a.RecordUserActivity()

		// 1. Dispatch global workbench hotkeys & Enter-on-Disconnect / Alt+Enter completion first!
		if a.HandleWorkbenchHotkey(tab, mods, key) {
			return true
		}

		// 1b. Ctrl+Shift+C: let the terminal VT engine copy any live selection first; if none was active, copy fallback selection/frame!
		if mods == (ui.Ctrl|ui.Shift) && key == ui.KeyC {
			epochBefore := tab.copyEpoch.Load()
			a.PostUI(func() {
				if tab.copyEpoch.Load() == epochBefore {
					a.CopyActiveSelectionShortcut()
				}
			})
			return false
		}
		if tab.Term == nil || tab.Disconnected.Peek() {
			return false
		}

		// 2. Enter submits command -> record to CommandHistory and clear prompt suggestion popup
		if key == ui.KeyEnter && mods == 0 {
			recorded := false
			vp := tab.Term.Viewport()
			if !vp.Alt && vp.Rows > 0 {
				absRow, alt := tab.Term.CursorRow()
				if !alt {
					shownRow := absRow - vp.Top
					if shownRow >= 0 && shownRow < vp.Rows {
						if cmd, ok := ExtractShellPromptCommand(tab.Term.RowText(shownRow)); ok {
							a.RecordCommandHistory(cmd)
							recorded = true
						}
					}
				}
			}
			if !recorded {
				if opt := strings.TrimSpace(tab.getOptimisticTyped()); len(opt) >= 2 {
					a.RecordCommandHistory(opt)
				}
			}
			tab.setOptimisticTyped("")
			a.clearTabLSPSuggestions(tab)
			return false
		}

		// 3. Backspace updates optimistic typed prefix immediately
		if key == ui.KeyBackspace && mods == 0 {
			a.onTerminalBackspaceKey(tab)
			return false
		}

		// 4. Ctrl+C / Ctrl+U clears active LSP suggestion popup (Escape when popup open is handled in HandleWorkbenchHotkey)
		if mods == ui.Ctrl && (key == ui.KeyC || key == ui.KeyU) {
			tab.setOptimisticTyped("")
			a.clearTabLSPSuggestions(tab)
			return false
		}

		a.schedulePromptSuggestionSync(tab)
		return false
	}
}

func (a *AppState) schedulePromptSuggestionSync(tab *TabSession) {
	if tab == nil || !tab.CapabilitiesPeek().AllowVT {
		return
	}
	if !tab.suggestPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		time.Sleep(28 * time.Millisecond)
		a.PostUI(func() {
			if a.ActiveTabID.Peek() == tab.ID {
				a.SyncTerminalPromptSuggestions(tab)
			}
		})
		time.Sleep(65 * time.Millisecond)
		tab.suggestPending.Store(false)
		a.PostUI(func() {
			if a.ActiveTabID.Peek() == tab.ID {
				a.SyncTerminalPromptSuggestions(tab)
			}
		})
	}()
}

func (a *AppState) OpenLocalShellTab(title, badgeHex string) *TabSession {
	return a.OpenLocalShellTabInDir(title, badgeHex, "")
}

func (a *AppState) OpenLocalShellTabInDir(title, badgeHex, workDir string) *TabSession {
	subtitle := "local › login-shell"
	if workDir != "" {
		subtitle = "shell › " + workDir
	}
	tab := a.newBlankTab(title, subtitle, "shell://local", badgeHex, ViewModeVT)
	tab.IsLocalTerm = true
	a.EnsureTabCommandTracker(tab)
	if workDir != "" {
		tab.setWorkDir(workDir)
	}
	gen := tab.connGen.Add(1)

	term, err := terminal.New(a.buildTerminalOptionsForTab(tab, gen, nil, workDir))
	if err != nil {
		tab.Disconnected.Set(true)
		tab.DisconnectReason.Set(err.Error())
		tab.StateText.Set("error")
		a.mountTab(tab)
		a.StatusBanner.Set("Terminal launch error: " + err.Error())
		return tab
	}

	tab.Term = term
	tab.StateText.Set("running")
	tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
	a.mountTab(tab)
	if a.HostAutoRefresh == nil || a.HostAutoRefresh.Peek() {
		a.RefreshActiveHostTelemetry(tab)
	}
	return tab
}

func (a *AppState) OpenProtocolSessionWithBoundSSHAsync(
	title, rawURI, badgeHex string,
	defaultMode ViewMode,
	framerCfg protocol.ConfigMap,
	extraMiddlewares []protocol.TransportMiddleware,
	boundSSH *protocol.SSHSession,
) *TabSession {
	tab := a.openProtocolSessionInternal(title, rawURI, badgeHex, defaultMode, framerCfg, extraMiddlewares, boundSSH)
	return tab
}

func (a *AppState) OpenProtocolSessionAsync(
	title, rawURI, badgeHex string,
	defaultMode ViewMode,
	framerCfg protocol.ConfigMap,
	extraMiddlewares []protocol.TransportMiddleware,
) *TabSession {
	return a.openProtocolSessionInternal(title, rawURI, badgeHex, defaultMode, framerCfg, extraMiddlewares, nil)
}

func (a *AppState) openProtocolSessionInternal(
	title, rawURI, badgeHex string,
	defaultMode ViewMode,
	framerCfg protocol.ConfigMap,
	extraMiddlewares []protocol.TransportMiddleware,
	boundSSH *protocol.SSHSession,
) *TabSession {
	if IsLibvirtWholeHostStudioURI(rawURI) {
		parsed, _ := ParseLibvirtConnectionURI(rawURI)
		return a.OpenKVMWorkbenchTab(rawURI, nil, parsed.VMName)
	}
	if sch := ExtractURIScheme(rawURI); sch == "pve" || sch == "proxmox" || sch == "pve+ssh" || sch == "proxmox+ssh" {
		return a.OpenPVEWorkbenchTab(rawURI, nil)
	}
	if IsVSphereScheme(rawURI) {
		return a.OpenVSphereWorkbenchTab(rawURI)
	}
	if k8sproto.IsK8sURI(rawURI) && !k8sproto.IsPodSessionURI(rawURI) {
		return a.OpenK8sWorkbenchTab(rawURI)
	}
	if ipmi.IsIPMIURI(rawURI) && !ipmi.IsDirectSOLURI(rawURI) {
		return a.OpenBMCWorkbenchTab(rawURI)
	}
	caps := CapabilitiesForURI(rawURI)
	safeMode := caps.SanitizeView(defaultMode)
	if !caps.AllowFraming {
		framerCfg = nil
	}

	tab := a.newBlankTab(title, rawURI, rawURI, badgeHex, safeMode)
	tab.SavedFramerCfg = cloneConfigMap(framerCfg)
	tab.SavedMiddlewares = append([]protocol.TransportMiddleware(nil), extraMiddlewares...)
	tab.BoundRemoteSSH = boundSSH
	tab.Connecting.Set(true)
	gen := tab.connGen.Add(1)

	a.mountTab(tab)
	a.StatusBanner.Set("Connecting " + CompactEndpoint(rawURI) + " …")
	connTimeout := a.Settings.ResolvedConnectTimeout()
	if ExtractURIScheme(rawURI) == "mydesk" && connTimeout < 42*time.Second {
		connTimeout = 42 * time.Second
	}
	hkCB := a.HostKeyCallbackForConnect()
	boundRemoteSSH := tab.BoundRemoteSSH

	go func() {
		var pipe *framer.Pipeline
		if len(framerCfg) > 0 && caps.AllowFraming {
			p, err := framer.BuildFromConfig(framerCfg)
			if err != nil {
				a.PostUI(func() {
					if tab.connGen.Load() != gen {
						return
					}
					tab.Connecting.Set(false)
					tab.Disconnected.Set(true)
					tab.DisconnectReason.Set(err.Error())
					tab.StateText.Set("framer error")
					tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
					a.StatusBanner.Set("Framer error: " + err.Error())
				})
				return
			}
			pipe = p
		}

		baseCtx := context.Background()
		if boundRemoteSSH != nil {
			baseCtx = protocol.ContextWithBoundSSHSession(baseCtx, boundRemoteSSH)
		}
		ctx, cancel := context.WithTimeout(baseCtx, connTimeout)
		defer cancel()

		var opts []protocol.OpenOption
		if hkCB != nil {
			opts = append(opts, protocol.WithHostKeyCallback(hkCB))
		}
		opts = append(opts, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
		if pipe != nil {
			opts = append(opts, protocol.WithFrameSplitter(pipe))
		}
		if len(extraMiddlewares) > 0 {
			opts = append(opts, protocol.WithMiddlewares(extraMiddlewares...))
		}

		if krOverrides, lockedVaultName, krErr := a.ResolveKeyringForURI(rawURI); krErr != nil {
			a.PostUI(func() {
				if tab.connGen.Load() != gen {
					return
				}
				tab.Connecting.Set(false)
				tab.Disconnected.Set(true)
				tab.DisconnectReason.Set(krErr.Error())
				tab.StateText.Set("keyring locked")
				tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
				if lockedVaultName != "" {
					a.StatusBanner.Set(a.TP("kr.locked_kdbx_prompt") + " (" + lockedVaultName + ")")
					a.OpenKeyringStudio("vaults")
				} else {
					a.StatusBanner.Set(krErr.Error())
				}
			})
			return
		} else if len(krOverrides) > 0 {
			opts = append(opts, protocol.WithConfigOverrides(krOverrides))
		}

		sess, err := a.Registry.OpenURI(ctx, rawURI, opts...)
		if err != nil {
			_ = a.MaybeInterceptHostKeyMismatch(tab, err)
			a.PostUI(func() {
				if tab.connGen.Load() != gen {
					return
				}
				tab.Connecting.Set(false)
				tab.Disconnected.Set(true)
				tab.DisconnectReason.Set(err.Error())
				tab.StateText.Set("error")
				tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
				a.onTabConnectionFailureUI(tab, err.Error())
				a.appendOutline(tab, "Connection Failed", err.Error(), 0, 0)
			})
			return
		}

		if tab.connGen.Load() != gen {
			go func(s protocol.Session) { _ = s.Close() }(sess)
			return
		}

		if pipe != nil && sess.Protocol() == "raw-udp" {
			if pktSess, ok := sess.(protocol.PacketSession); ok {
				sess = framer.WrapPacketSession(pktSess, pipe)
			}
		}

		var term *terminal.Terminal
		var serialBridge *serialvfs.Bridge
		var streamFilter *TerminalStreamFilter
		if caps.AllowVT {
			if streamSess, ok := sess.(protocol.StreamSession); ok {
				connForTerm := streamSess
				if caps.AllowSerialVFS {
					serialBridge = a.newSerialBridgeForTab(tab, streamSess)
					connForTerm = serialBridge
				}
				streamFilter = NewTerminalStreamFilter(a, tab, connForTerm)
				t, tErr := terminal.New(a.buildTerminalOptionsForTab(tab, gen, streamFilter, ""))
				if tErr == nil {
					term = t
				}
			}
		}

		unsubTap := sess.Tap(func(f protocol.Frame) {
			a.onSessionFrame(tab, f)
		})
		unsubState := sess.OnStateChange(func(st protocol.SessionState, stErr error) {
			a.PostUI(func() {
				if tab.connGen.Load() != gen {
					return
				}
				label := string(st)
				if stErr != nil {
					label += ": " + stErr.Error()
				}
				tab.StateText.Set(label)
				if st == protocol.StateClosed || st == protocol.StateError {
					reason := string(st)
					if stErr != nil {
						reason = stErr.Error()
					}
					a.markTabDisconnected(tab, gen, reason)
				}
			})
		})

		tab.sessMu.Lock()
		tab.unsubTap = unsubTap
		tab.unsubState = unsubState
		tab.sessMu.Unlock()

		a.PostUI(func() {
			if tab.connGen.Load() != gen {
				unsubTap()
				unsubState()
				go func(tm *terminal.Terminal, sf *TerminalStreamFilter, sb *serialvfs.Bridge, ps protocol.Session) {
					if sf != nil {
						_ = sf.Close()
					}
					if tm != nil {
						_ = tm.Close()
					}
					if sb != nil {
						_ = sb.Close()
					}
					if ps != nil {
						_ = ps.Close()
					}
				}(term, streamFilter, serialBridge, sess)
				return
			}
			tab.sessMu.Lock()
			tab.ProtoSess = sess
			tab.SerialBridge = serialBridge
			tab.StreamFilter = streamFilter
			tab.Pipeline = pipe
			tab.Term = term
			tab.sessMu.Unlock()

			tab.Connecting.Set(false)
			tab.Disconnected.Set(false)
			tab.DisconnectReason.Set("")
			if ExtractURIScheme(rawURI) == "mydesk" && a.MyDeskUI != nil {
				a.MyDeskUI.ErrorText.Set("")
			}

			curCaps := tab.CapabilitiesPeek()
			nextMode := curCaps.SanitizeView(ViewMode(tab.Mode.Peek()))
			if sch := ExtractURIScheme(rawURI); sch == "libvirt" || sch == "libvirt+ssh" {
				if _, isDesk := sess.(remotedesk.DesktopSession); isDesk {
					nextMode = ViewModeDesktop
				} else {
					nextMode = ViewModeVT
				}
			}
			if nextMode == ViewModeDesktop || curCaps.IsGraphicalDesk {
				tab.EnsureDesktopView()
			}
			tab.Mode.Set(string(nextMode))
			tab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })

			tab.StateText.Set(string(sess.State()))
			if srv, ok := sess.(protocol.ServerSession); ok && curCaps.AllowPeers && srv.ListenAddr() != "" {
				tab.Subtitle.Set(sess.Protocol() + " › " + srv.ListenAddr())
			} else {
				tab.Subtitle.Set(sess.URI())
			}
			if mdSess, isMD := sess.(*mydesk.ClientSession); isMD && mdSess != nil && tab.TargetOS != nil {
				if ro := mdSess.RemoteOSName(); ro != "" {
					a.SetTabTargetOS(tab, ro)
				}
			} else if sshSess, isSSH := sess.(*protocol.SSHSession); isSSH && sshSess != nil {
				if ro := sshSess.DetectedServerOS(); ro != "" {
					a.SetTabTargetOS(tab, ro)
				} else {
					a.EnsureTabTargetOSDetected(tab)
				}
				if a.HasFeature(FeatPVE) {
					a.ProbeTabPVEAsync(tab, sshSess)
				}
			}
			a.RestoreTabSelfHealingState(tab, sess)
			if vfs, ok := sess.(protocol.VFSSession); ok && curCaps.AllowVFSFiler && a.ActiveTabID.Peek() == tab.ID {
				a.BindFilerToVFS(vfs, tab.CurrentWorkDir())
			} else if serialBridge != nil && strings.Contains(strings.ToLower(rawURI), "vfs=auto") && a.ActiveTabID.Peek() == tab.ID {
				a.MountSerialVFS(tab, "")
			}
			if a.Settings != nil && a.Settings.AutoStartDiskLog.Peek() && curCaps.AllowDiskLog && !tab.LoggingActive.Peek() {
				a.ToggleSessionDiskLog(tab)
			}

			if curCaps.AllowHostInfo {
				a.RefreshActiveHostTelemetry(tab)
			}
			if curCaps.AllowOpsManager && a.OpsExecHook == nil && a.OpsDialUnixHook == nil {
				a.ScheduleTabOpsCountsWarmup(tab, 420*time.Millisecond)
			}
			a.StatusBanner.Set("Connected " + CompactEndpoint(tab.Subtitle.Peek()))
			a.appendOutline(tab, "Session Active", CompactEndpoint(tab.Subtitle.Peek()), 0, 0)
		})
	}()

	return tab
}

func (a *AppState) mountTab(tab *TabSession) {
	cur := a.Tabs.Peek()
	next := make([]*TabSession, len(cur)+1)
	copy(next, cur)
	next[len(cur)] = tab
	a.Tabs.Set(next)
	a.ActiveTabID.Set(tab.ID)
	if a.WorkspaceSplitAxis.Peek() == "" {
		a.PrimaryTabID.Set(tab.ID)
	}
}

func (a *AppState) CloseTab(tabID string) {
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.ID == tabID {
			if t.IsPinnedPeek() {
				a.StatusBanner.Set(a.TP("tab.pinned_guard"))
				return
			}
			if t.Kind == TabKindCustom && t.CustomOnClose != nil {
				if !t.CustomOnClose() {
					return
				}
			}
			if t.Kind == TabKindPVE {
				if v, ok := pveTabState.LoadAndDelete(t); ok {
					v.(*PVEStudioState).closeResources()
				}
			}
			if t.Kind == TabKindVSphere {
				cleanupVSphereStudioForTab(t)
			}
			if t.Kind == TabKindK8s {
				cleanupK8sStudioForTab(t)
			}
			if t.Kind == TabKindBMC {
				cleanupBMCStudioForTab(t)
			}
			cleanupADBStudioForTab(t)
			ResetSessionAuthPasswordSudoAttempt(t.ID)
			if t.Kind == TabKindPacket && a.NetDiag != nil {
				a.RequestClosePacketAnalyzer(func() {
					a.closeTabImmediate(tabID)
				})
				return
			}
			break
		}
	}
	a.closeTabImmediate(tabID)
}

func (a *AppState) closeTabImmediate(tabID string) {
	a.closeDetachedTabWindowOnly(tabID)
	a.StopBridgesForTab(tabID)

	cur := a.Tabs.Peek()
	idx := -1
	var target *TabSession
	for i, t := range cur {
		if t.ID == tabID {
			idx = i
			target = t
			break
		}
	}
	if idx < 0 {
		return
	}
	if target != nil && target.IsPinnedPeek() {
		a.StatusBanner.Set(a.TP("tab.pinned_guard"))
		return
	}
	if target != nil {
		switch target.Kind {
		case TabKindRemoteTopo:
			a.StopRemoteHostTopology()
		case TabKindPacket:
			if a.NetDiag != nil {
				a.StopRemoteTcpdumpDiagnostic()
				if a.NetDiag.PacketTabID != nil && a.NetDiag.PacketTabID.Peek() == tabID {
					a.NetDiag.PacketTabID.Set("")
				}
			}
		}
	}
	if a.ZoomedSplitTabID != nil && a.ZoomedSplitTabID.Peek() == tabID {
		a.ZoomedSplitTabID.Set("")
	}

	// Cleanly collapse split pane if one of the split tabs is being closed
	if a.SplitRoot != nil && a.SplitRoot.Peek() != nil {
		a.CloseSplitPane(tabID)
	} else if a.WorkspaceSplitAxis.Peek() != "" {
		if a.PrimaryTabID.Peek() == tabID {
			sec := a.SecondaryTabID.Peek()
			a.PrimaryTabID.Set(sec)
			a.SecondaryTabID.Set("")
			a.WorkspaceSplitAxis.Set("")
			a.FocusedPane.Set(0)
		} else if a.SecondaryTabID.Peek() == tabID {
			a.SecondaryTabID.Set("")
			a.WorkspaceSplitAxis.Set("")
			a.FocusedPane.Set(0)
		}
	}

	if ps := target.Session(); ps != nil {
		if vfs, ok := ps.(protocol.VFSSession); ok && a.activeVFS == vfs {
			a.BindFilerToLocal("")
		}
	}
	target.userClosing.Store(true)
	target.autoReconnTimerGen.Add(1)
	target.connGen.Add(1)
	target.Shutdown()

	next := make([]*TabSession, 0, len(cur)-1)
	next = append(next, cur[:idx]...)
	next = append(next, cur[idx+1:]...)
	a.Tabs.Set(next)
	if target != nil && target.Kind == TabKindPacket && a.NetDiag != nil {
		a.StopRemoteTcpdumpDiagnostic()
		a.NetDiag.PacketTabID.Set("")
		if a.NetDiag.Open.Peek() {
			a.NetDiag.Open.Set(false)
		}
	}
	if target != nil && target.Kind == TabKindCrypto && target.CryptoState != nil {
		if target.CryptoState.Open.Peek() {
			target.CryptoState.Open.Set(false)
		}
	}
	if target != nil && target.Kind == TabKindRemoteTopo {
		a.CleanupRemoteHostTopology()
	}
	a.removeFloatingTabWindow(tabID)

	if a.LastFocusedSessionTabID != nil && a.LastFocusedSessionTabID.Peek() == tabID {
		a.LastFocusedSessionTabID.Set("")
	}
	if a.ActiveTabID.Peek() == tabID {
		if len(next) == 0 {
			a.ActiveTabID.Set("")
			a.PrimaryTabID.Set("")
			a.SetFocusedTab("")
		} else {
			picked := ""
			start := idx
			if start >= len(next) {
				start = len(next) - 1
			}
			for i := start; i < len(next); i++ {
				if c := next[i]; c != nil && !a.IsTabFloatingPeek(c.ID) && !a.IsTabDetachedOSPeek(c.ID) {
					picked = c.ID
					break
				}
			}
			if picked == "" {
				for i := start - 1; i >= 0; i-- {
					if c := next[i]; c != nil && !a.IsTabFloatingPeek(c.ID) && !a.IsTabDetachedOSPeek(c.ID) {
						picked = c.ID
						break
					}
				}
			}
			if picked == "" {
				picked = next[start].ID
			}
			a.SetActiveTab(picked)
		}
	} else if a.FocusedTabID != nil && a.FocusedTabID.Peek() == tabID {
		a.SetFocusedTab(a.ActiveTabID.Peek())
	}
}

func (t *TabSession) Shutdown() {
	if t == nil {
		return
	}
	if t.OpsState != nil {
		t.OpsState.sudoCacheMu.Lock()
		memguard.WipeBytes(t.OpsState.sudoCachedBuf)
		t.OpsState.sudoCachedBuf = nil
		t.OpsState.sudoCacheMu.Unlock()
		if t.OpsState.SudoPassword != nil {
			if t.App != nil {
				t.App.RunOnUI(func() {
					t.OpsState.SudoPassword.Set("")
				})
			} else {
				t.OpsState.SudoPassword.Set("")
			}
		}
	}
	CleanupTabTransferProgress(t)
	CleanupKVMStudioTabState(t)
	t.userClosing.Store(true)
	t.cancelLifecycle()
	t.autoReconnTimerGen.Add(1)
	t.connGen.Add(1)
	t.closeOnce.Do(func() {
		t.StopPeriodicSender()
		t.loggerMu.Lock()
		dlg := t.diskLogger
		t.diskLogger = nil
		crec := t.castRecorder
		t.castRecorder = nil
		t.loggerMu.Unlock()
		if dlg != nil {
			_ = dlg.Close()
		}
		if crec != nil {
			_ = crec.Close()
		}

		t.sessMu.Lock()
		uTap := t.unsubTap
		uState := t.unsubState
		term := t.Term
		sf := t.StreamFilter
		sb := t.SerialBridge
		ps := t.ProtoSess
		t.unsubTap = nil
		t.unsubState = nil
		t.StreamFilter = nil
		t.SerialBridge = nil
		t.ProtoSess = nil
		t.Term = nil
		t.sessMu.Unlock()

		if uTap != nil {
			uTap()
		}
		if uState != nil {
			uState()
		}
		// Always tear down network sessions, filters, bridges, and terminals on a background worker goroutine
		// so CloseTab / Quit on the Main UI Thread completes in microseconds even on blackholed dead TCP links.
		go func() {
			if sf != nil {
				_ = sf.Close()
			}
			if term != nil {
				_ = term.Close()
			}
			if sb != nil {
				_ = sb.Close()
			}
			if ps != nil {
				_ = ps.Close()
			}
		}()
	})
}

func (a *AppState) onSessionFrame(tab *TabSession, f protocol.Frame) {
	tab.loggerMu.Lock()
	lg := tab.diskLogger
	cr := tab.castRecorder
	tab.loggerMu.Unlock()
	if lg != nil && (f.Direction == protocol.DirRX || f.Direction == protocol.DirTX) {
		lg.WriteRecord(string(f.Direction), f.Timestamp, f.Payload)
	}
	if cr != nil && f.Direction == protocol.DirRX && len(f.Payload) > 0 {
		_ = cr.WriteOutput(f.Payload)
	}

	caps := tab.CapabilitiesPeek()

	if f.Direction == protocol.DirRX && len(f.Payload) > 0 {
		if !tab.IsLocalTerm && f.Seq <= 24 && !IsTabWindowsTarget(tab) {
			if detOS := DetectTargetOSFromTerminalBanner(f.Payload); detOS == "windows" {
				a.PostUI(func() {
					if !IsTabWindowsTarget(tab) {
						a.SetTabTargetOS(tab, "windows")
						if tab.CapabilitiesPeek().AllowHostInfo {
							a.RefreshActiveHostTelemetry(tab)
						}
					}
				})
			}
		}
		if caps.AllowPacketTx && tab.TriggerEnabled.Peek() {
			a.checkAutoReplyTrigger(tab, f.Payload, f.PeerID)
		}
	}

	if caps.AllowVT && (f.Direction == protocol.DirRX || f.Direction == protocol.DirTX) {
		a.schedulePromptSuggestionSync(tab)
	}

	if tab.PauseCapture.Peek() {
		return
	}

	// Fast bypass for pure VT-only sessions (e.g. SSH): skip Hex FrameRow string allocation completely!
	if !caps.AllowHex && f.Direction != protocol.DirSystem {
		if tab.flushPending.CompareAndSwap(false, true) {
			go func() {
				time.Sleep(80 * time.Millisecond)
				tab.flushPending.Store(false)
				if ps := tab.Session(); ps != nil {
					stSnap := ps.Stats()
					a.PostUI(func() {
						tab.StatsText.Set(fmt.Sprintf("RX %s (%d) · TX %s (%d)",
							formatByteCount(stSnap.RXBytes), stSnap.RXFrames,
							formatByteCount(stSnap.TXBytes), stSnap.TXFrames))
					})
				}
			}()
		}
		return
	}

	peer := f.RemoteAddr
	if peer == "" {
		peer = f.LocalAddr
	}
	crcStatus := ""
	crcDetail := ""
	if len(f.Meta) > 0 {
		crcStatus = f.Meta["crc_status"]
		if algo := f.Meta["crc_algo"]; algo != "" {
			if crcStatus == "mismatch" {
				crcDetail = algo + " ERR (" + f.Meta["crc_actual"] + " != " + f.Meta["crc_expected"] + ")"
			} else if crcStatus == "ok" {
				crcDetail = algo + " OK (" + f.Meta["crc_actual"] + ")"
			}
		}
	}

	row := FrameRow{
		Seq:        f.Seq,
		TimeText:   FormatClockMicrosFast(f.Timestamp),
		DeltaText:  FormatDeltaFast(f.Delta),
		Direction:  f.Direction,
		PeerAddr:   peer,
		Length:     len(f.Payload),
		HexPreview: FormatHexInlineFast(f.Payload, 44),
		ASCIIText:  FormatASCIIPreviewFast(f.Payload, 40),
		CRCStatus:  crcStatus,
		CRCDetail:  crcDetail,
		Raw:        f.Payload,
	}

	maxPending := 1024
	if a.Settings != nil {
		maxPending = max(256, a.Settings.ResolvedMaxFrames())
	}
	tab.batchMu.Lock()
	tab.pendingRows = append(tab.pendingRows, row)
	if len(tab.pendingRows) > maxPending {
		dropN := len(tab.pendingRows) - maxPending
		tab.pendingRows = append([]FrameRow(nil), tab.pendingRows[dropN:]...)
	}
	tab.batchMu.Unlock()

	if tab.flushPending.CompareAndSwap(false, true) {
		tab.SafeGo(a, "flush-frame-rows", func(ctx context.Context) {
			tmr := time.NewTimer(33 * time.Millisecond)
			defer tmr.Stop()
			select {
			case <-ctx.Done():
				tab.flushPending.Store(false)
				return
			case <-tmr.C:
			}
			tab.flushPending.Store(false)

			tab.batchMu.Lock()
			batch := tab.pendingRows
			tab.pendingRows = nil
			tab.batchMu.Unlock()

			if len(batch) == 0 {
				return
			}

			var peersSnap []protocol.PeerInfo
			var statsSnap protocol.SessionStats
			var modemText string
			curCaps := tab.CapabilitiesPeek()
			if ps := tab.Session(); ps != nil {
				statsSnap = ps.Stats()
				if curCaps.AllowPeers {
					if srv, ok := ps.(protocol.ServerSession); ok {
						peersSnap = srv.Peers()
					}
				}
				if curCaps.AllowSerialPin {
					if stSess, ok := ps.(protocol.StreamSession); ok {
						if lines, lErr := stSess.ControlLines(); lErr == nil {
							modemText = fmt.Sprintf("CTS:%v DSR:%v DCD:%v",
								boolPin(lines[protocol.LineCTS]),
								boolPin(lines[protocol.LineDSR]),
								boolPin(lines[protocol.LineDCD]))
						}
					}
				}
			}

			a.PostUI(func() {
				if curCaps.AllowHex {
					maxBuf := a.Settings.ResolvedMaxFrames()
					combined := MergeFrameWindowFast(tab.Frames.Peek(), batch, maxBuf)
					tab.Frames.Set(combined)

					if tab.AutoScrollHex.Peek() && len(combined) > 0 {
						tab.SelectedSeq.Set(combined[len(combined)-1].Seq)
					}
				}

				for _, r := range batch {
					if r.Direction == protocol.DirSystem || (curCaps.AllowHex && r.Direction == protocol.DirTX) {
						title := r.ASCIIText
						if r.Direction == protocol.DirTX {
							title = "TX [" + strconv.Itoa(r.Length) + "B] " + r.HexPreview
						}
						a.appendOutline(tab, title, r.TimeText, r.Seq, 0)
					}
				}

				if tab.Session() != nil {
					if curCaps.AllowPeers {
						tab.StatsText.Set(fmt.Sprintf("RX %s (%d) · TX %s (%d) · Peers %d",
							formatByteCount(statsSnap.RXBytes), statsSnap.RXFrames,
							formatByteCount(statsSnap.TXBytes), statsSnap.TXFrames,
							statsSnap.ActivePeers))
						if peersSnap != nil {
							tab.PeersList.Set(peersSnap)
						}
					} else {
						tab.StatsText.Set(fmt.Sprintf("RX %s (%d) · TX %s (%d)",
							formatByteCount(statsSnap.RXBytes), statsSnap.RXFrames,
							formatByteCount(statsSnap.TXBytes), statsSnap.TXFrames))
					}
					if modemText != "" {
						tab.ModemStatus.Set(modemText)
					}
				}
			})
		})
	}
}

func boolPin(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (a *AppState) checkAutoReplyTrigger(tab *TabSession, rxPayload []byte, peerID string) {
	pat := parseFlexiblePattern(tab.TriggerMatch.Peek())
	if len(pat) == 0 || !bytes.Contains(rxPayload, pat) {
		return
	}
	reply := parseFlexiblePattern(tab.TriggerReply.Peek())
	if len(reply) == 0 {
		return
	}
	go a.sendPayloadToTab(tab, reply, protocol.SendOptions{TargetPeerID: peerID})
}

func parseFlexiblePattern(s string) []byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(s), "hex:") {
		clean := strings.NewReplacer(" ", "", "0x", "").Replace(s[4:])
		if b, err := hex.DecodeString(clean); err == nil {
			return b
		}
	}
	expanded := strings.NewReplacer(`\r`, "\r", `\n`, "\n", `\t`, "\t").Replace(s)
	return []byte(expanded)
}

func (a *AppState) appendOutline(tab *TabSession, title, subtitle string, seq uint64, termRow int) {
	item := OutlineItem{
		ID:       tab.outlineSeq.Add(1),
		TimeText: time.Now().Format("15:04:05"),
		Title:    title,
		Subtitle: subtitle,
		FrameSeq: seq,
		TermRow:  termRow,
	}
	cur := tab.OutlineItems.Peek()
	const maxOutline = 500
	var next []OutlineItem
	if len(cur) >= maxOutline {
		next = append(next, cur[1:]...)
	} else {
		next = make([]OutlineItem, len(cur), len(cur)+1)
		copy(next, cur)
	}
	next = append(next, item)
	tab.OutlineItems.Set(next)
}

func (a *AppState) ToggleSessionDiskLog(tab *TabSession) {
	if tab == nil || !tab.CapabilitiesPeek().AllowDiskLog {
		return
	}
	tab.loggerMu.Lock()
	if tab.diskLogger != nil {
		p := tab.diskLogger.Path()
		_ = tab.diskLogger.Close()
		tab.diskLogger = nil
		tab.loggerMu.Unlock()
		tab.LoggingActive.Set(false)
		a.StatusBanner.Set("Stopped session log: " + p)
		return
	}
	tab.loggerMu.Unlock()

	logDir := a.defaultExportDir()
	logPath := filepath.Join(logDir, fmt.Sprintf("%s-%s.log", tab.ID, time.Now().Format("20060102-150405")))
	hexLog := !tab.IsLocalTerm && !tab.CapabilitiesPeek().AllowVT
	lg, err := transfer.NewSessionLogger(logPath, hexLog)
	if err != nil {
		a.StatusBanner.Set("Logger error: " + err.Error())
		return
	}
	if a.Settings != nil {
		lg.SetLineTimestamps(a.Settings.LogLineTimestamps.Peek())
		if rotMB := a.Settings.ResolvedLogRotateMaxMB(); rotMB > 0 {
			lg.SetMaxRotateBytes(uint64(rotMB)*1024*1024, 5)
		}
	}
	if a.Settings == nil || a.Settings.RedactSecretsInLogs.Peek() {
		lg.SetRedactor(dataprotect.RedactSensitiveBytes)
	}
	tab.loggerMu.Lock()
	tab.diskLogger = lg
	tab.loggerMu.Unlock()
	tab.LoggingActive.Set(true)
	a.StatusBanner.Set("Recording session log -> " + logPath)
}

func (a *AppState) StartXYModemSendDialog(tab *TabSession) {
	if tab == nil || !tab.CapabilitiesPeek().AllowXYModem {
		a.StatusBanner.Set("X/YModem transfer is only supported on Serial / UART sessions")
		return
	}
	ps := tab.Session()
	streamSess, ok := ps.(protocol.StreamSession)
	if !ok {
		a.StatusBanner.Set("Active session does not support stream X/YModem transfer")
		return
	}
	variant := transfer.XYVariant(tab.XYVariant.Peek())
	win := a.Window()

	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      win,
			Title:       "Select Firmware / File for " + strings.ToUpper(string(variant)) + " Send",
			ButtonLabel: "Send File",
		})
		if err != nil || len(paths) == 0 {
			return
		}
		filePath := paths[0]
		data, rErr := os.ReadFile(filePath)
		if rErr != nil {
			a.PostUI(func() { a.StatusBanner.Set("Read file error: " + rErr.Error()) })
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()

		tabProg := TabTransferProgressState(tab)
		vLabel := strings.ToUpper(string(variant)) + " ↑ " + filepath.Base(filePath)
		err = transfer.SendXYModem(ctx, streamSess, variant, filePath, data, func(sent, total int64, blk int, status string) {
			a.UpdateLiveTransferProgress(vLabel, sent, total, 0, tabProg)
			a.PostUI(func() {
				msg := fmt.Sprintf("%s: %s (%d/%d B)", strings.ToUpper(string(variant)), status, sent, total)
				tab.TransferMsg.Set(msg)
				a.StatusBanner.Set(msg)
			})
		})
		a.CompleteLiveTransferProgress(vLabel, int64(len(data)), err, tabProg)
		if err != nil {
			a.PostUI(func() {
				msg := "X/YModem error: " + err.Error()
				tab.TransferMsg.Set(msg)
				a.StatusBanner.Set(msg)
			})
		}
	}()
}

func (a *AppState) ExecuteQuickCommand(qc vault.QuickCommand) {
	a.DispatchQuickCommandWithOptions(qc, false)
}

// JumpActiveTerminalToFilerDir synchronizes the active Shell/SSH terminal's working directory with dirPath from Filer.
func (a *AppState) JumpActiveTerminalToFilerDir(dirPath string) {
	dirPath = strings.TrimSpace(dirPath)
	if dirPath == "" {
		dirPath = strings.TrimSpace(a.FilerDir.Peek())
	}
	if dirPath == "" {
		return
	}
	tab := a.ActiveTab()
	if tab == nil || tab.Kind != TabKindSession || !tab.CapabilitiesPeek().AllowVT {
		if !a.IsRemoteFiler() {
			a.OpenLocalShellTabInDir(a.TP("shell.local_default"), "#10b981", dirPath)
		}
		return
	}
	targetOS := PeekTabTargetOS(tab)
	isCmdExe := false
	if targetOS == "windows" && strings.Contains(strings.ToLower(tab.Title.Peek()+" "+tab.RawURI), "cmd.exe") {
		isCmdExe = true
	}
	cdLine, err := sysfallback.BuildSafeTerminalCdCommand(dirPath, targetOS, isCmdExe)
	if err != nil {
		a.StatusBanner.Set("Rejected unsafe directory path: " + err.Error())
		return
	}
	a.dispatchBytesWithSync(tab, []byte(cdLine))
	a.StatusBanner.Set("cd " + sysfallback.SanitizePeerDisplayString(dirPath, 120))
}

func (a *AppState) DispatchPacketFromComposer(tab *TabSession) {
	if tab == nil || !tab.CapabilitiesPeek().AllowPacketTx {
		return
	}
	rawText := tab.SendInput.Peek()
	if rawText == "" {
		return
	}

	var payload []byte
	if tab.SendFormat.Peek() == "Hex" {
		cleaned := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "", "0x", "", "0X", "", ",", "").Replace(rawText)
		decoded, err := hex.DecodeString(cleaned)
		if err != nil {
			a.StatusBanner.Set("Invalid Hex input: " + err.Error())
			return
		}
		payload = decoded
		a.RecordPacketHistory(rawText)
	} else {
		payload = []byte(rawText)
		switch tab.SendLineEnding.Peek() {
		case "LF (\\n)":
			payload = append(payload, '\n')
		case "CRLF (\\r\\n)":
			payload = append(payload, '\r', '\n')
		}
		a.RecordCommandHistory(rawText)
	}
	a.dispatchBytesWithSync(tab, payload)
}

// CountBroadcastTerminalTargets returns the number of live terminal session tabs eligible for "all" broadcast.
func (a *AppState) CountBroadcastTerminalTargets() int {
	if a == nil || a.Tabs == nil {
		return 0
	}
	n := 0
	for _, candidate := range a.Tabs.Get() {
		if candidate != nil && candidate.Kind == TabKindSession && !candidate.Disconnected.Get() && candidate.Capabilities().AllowSyncInput {
			n++
		}
	}
	return n
}

// DispatchBytesByScope dispatches payload to either the current tab ("current"), the active tab's sync group ("sync"),
// or ALL connected interactive terminal tabs ("all", including Local Shell, SSH, Telnet, and Serial).
func (a *AppState) DispatchBytesByScope(tab *TabSession, scope string, payload []byte) {
	if a == nil || tab == nil || len(payload) == 0 {
		return
	}
	switch scope {
	case "all":
		for _, candidate := range a.Tabs.Peek() {
			if candidate != nil && candidate.Kind == TabKindSession && !candidate.Disconnected.Peek() && candidate.CapabilitiesPeek().AllowSyncInput {
				go a.sendPayloadToTab(candidate, payload, protocol.SendOptions{})
			}
		}
	case "sync":
		a.dispatchBytesWithSync(tab, payload)
	default:
		if tab.CapabilitiesPeek().AllowSyncInput && tab.SyncChannel.Peek() > 0 && scope == "" {
			a.dispatchBytesWithSync(tab, payload)
			return
		}
		opts := protocol.SendOptions{}
		if tab.CapabilitiesPeek().AllowPeers {
			opts.TargetPeerID = tab.SelectedPeer.Peek()
		}
		if tab.CapabilitiesPeek().AllowBroadcast {
			opts.Broadcast = tab.SendBroadcast.Peek()
		}
		go a.sendPayloadToTab(tab, payload, opts)
	}
}

// FocusTabTerminal moves keyboard focus straight into `tab`'s active terminal viewport (or input bar)
// so pressing Enter immediately after staging a Quick Command executes in the terminal instead of re-clicking the button.
func (a *AppState) FocusTabTerminal(tab *TabSession) {
	if a == nil || tab == nil {
		return
	}
	if a.ActiveTabID != nil && a.ActiveTabID.Peek() != tab.ID {
		a.SetActiveTab(tab.ID)
	}
	tab.EnsureTermFocusSignal().Update(func(v uint64) uint64 { return v + 1 })
	if tab.Term != nil {
		tab.Term.Focus()
	}
	a.PostUI(func() {
		tab.EnsureTermFocusSignal().Update(func(v uint64) uint64 { return v + 1 })
		if tab.Term != nil {
			tab.Term.Focus()
		}
	})
}

// DispatchShellCommandExecute dispatches an interactive shell command and triggers authentic Enter execution
// across `tab` (and any synchronized tabs on the same SyncChannel). On Windows ConPTY / PowerShell PSReadLine,
// it separates command text from the Enter keystroke and never transmits raw LF (0x0A, Ctrl+J AddLine -> `>> `).
func (a *AppState) DispatchShellCommandExecute(tab *TabSession, cmdText string, configuredEOL string, forceWindowsShell bool) {
	if a == nil || tab == nil {
		return
	}
	caps := tab.CapabilitiesPeek()
	if caps.IsPureVFS {
		return
	}
	syncCh := 0
	if caps.AllowSyncInput {
		syncCh = tab.SyncChannel.Peek()
	}
	targets := []*TabSession{tab}
	if syncCh > 0 {
		targets = nil
		for _, candidate := range a.Tabs.Peek() {
			if candidate.Kind == TabKindSession && candidate.CapabilitiesPeek().AllowSyncInput && candidate.SyncChannel.Peek() == syncCh {
				targets = append(targets, candidate)
			}
		}
	}

	opts := protocol.SendOptions{}
	if caps.AllowPeers {
		opts.TargetPeerID = tab.SelectedPeer.Peek()
	}
	if caps.AllowBroadcast {
		opts.Broadcast = tab.SendBroadcast.Peek()
	}

	cleanCmd := strings.TrimRight(cmdText, "\r\n")
	isPSPayload := looksLikeNativePowerShellPayload(cleanCmd)

	for _, tgt := range targets {
		tgt := tgt
		tgtCaps := tgt.CapabilitiesPeek()
		scheme := ExtractURIScheme(tgt.RawURI)
		if tgtCaps.AllowPacketTx || scheme == "serial" {
			eol := configuredEOL
			if eol == "" {
				if scheme == "serial" {
					eol = "\r\n"
				} else {
					eol = "\n"
				}
			}
			go a.sendPayloadToTab(tgt, []byte(cleanCmd+eol), opts)
			continue
		}

		w32Term := tgt.Term != nil && tgt.Term.IsWin32InputMode()
		isWinTarget := forceWindowsShell || isPSPayload || w32Term || IsTabWindowsTarget(tgt)
		if isWinTarget {
			go func() {
				if tgt.IsLocalTerm && tgt.Term != nil {
					if cleanCmd != "" {
						tgt.Term.Paste(cleanCmd)
						time.Sleep(18 * time.Millisecond)
					}
					tgt.Term.SendEnterKey()
					return
				}
				crBody := strings.ReplaceAll(strings.ReplaceAll(cleanCmd, "\r\n", "\r"), "\n", "\r")
				if crBody != "" {
					a.sendPayloadToTab(tgt, []byte(crBody), opts)
					time.Sleep(18 * time.Millisecond)
				}
				a.sendPayloadToTab(tgt, []byte("\r"), opts)
			}()
			continue
		}

		go func() {
			if tgt.IsLocalTerm && tgt.Term != nil {
				if cleanCmd != "" {
					tgt.Term.Send([]byte(cleanCmd))
				}
				tgt.Term.SendEnterKey()
				return
			}
			eol := configuredEOL
			if eol == "" || eol == "\r\n" {
				eol = "\n"
			}
			a.sendPayloadToTab(tgt, []byte(cleanCmd+eol), opts)
		}()
	}
}

func (a *AppState) dispatchBytesWithSync(tab *TabSession, payload []byte) {
	caps := tab.CapabilitiesPeek()
	if caps.IsPureVFS {
		return
	}
	syncCh := 0
	if caps.AllowSyncInput {
		syncCh = tab.SyncChannel.Peek()
	}
	targets := []*TabSession{tab}
	if syncCh > 0 {
		targets = nil
		for _, candidate := range a.Tabs.Peek() {
			if candidate.Kind == TabKindSession && candidate.CapabilitiesPeek().AllowSyncInput && candidate.SyncChannel.Peek() == syncCh {
				targets = append(targets, candidate)
			}
		}
	}

	opts := protocol.SendOptions{}
	if caps.AllowPeers {
		opts.TargetPeerID = tab.SelectedPeer.Peek()
	}
	if caps.AllowBroadcast {
		opts.Broadcast = tab.SendBroadcast.Peek()
	}
	for _, tgt := range targets {
		go a.sendPayloadToTab(tgt, payload, opts)
	}
}

func (a *AppState) sendPayloadToTab(tab *TabSession, payload []byte, opts protocol.SendOptions) {
	if tab.IsLocalTerm && tab.Term != nil {
		tab.Term.Send(payload)
		return
	}
	ps := tab.Session()
	if ps == nil {
		return
	}
	if pkt, ok := ps.(protocol.PacketSession); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pkt.SendFrame(ctx, payload, opts); err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Send error (" + tab.Title.Peek() + "): " + err.Error())
			})
		}
		return
	}
	if tab.StreamFilter != nil {
		if _, err := tab.StreamFilter.Write(payload); err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Send error (" + tab.Title.Peek() + "): " + err.Error())
			})
		}
		return
	}
	if ss, ok := ps.(protocol.StreamSession); ok {
		if _, err := ss.Write(payload); err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Send error (" + tab.Title.Peek() + "): " + err.Error())
			})
		}
		return
	}
	if w, ok := ps.(io.Writer); ok {
		if _, err := w.Write(payload); err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Send error (" + tab.Title.Peek() + "): " + err.Error())
			})
		}
	}
}

func (a *AppState) TogglePeriodicSender(tab *TabSession) {
	if tab == nil || !tab.CapabilitiesPeek().AllowPacketTx {
		return
	}
	if tab.TimerRunning.Peek() {
		tab.StopPeriodicSender()
		tab.TimerRunning.Set(false)
		return
	}
	ms, err := strconv.Atoi(strings.TrimSpace(tab.TimerInterval.Peek()))
	if err != nil || ms < 5 {
		a.StatusBanner.Set("Timer interval must be >= 5 ms")
		return
	}
	stopCh := make(chan struct{})
	tab.timerMu.Lock()
	if tab.timerStopCh != nil {
		close(tab.timerStopCh)
	}
	tab.timerStopCh = stopCh
	tab.timerMu.Unlock()
	tab.TimerRunning.Set(true)

	tab.SafeGo(a, "periodic-packet-sender", func(ctx context.Context) {
		ticker := time.NewTicker(time.Duration(ms) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				a.RunOnUI(func() {
					if tab.TimerRunning.Peek() {
						a.DispatchPacketFromComposer(tab)
					}
				})
			}
		}
	})
}

func (t *TabSession) StopPeriodicSender() {
	t.timerMu.Lock()
	if t.timerStopCh != nil {
		close(t.timerStopCh)
		t.timerStopCh = nil
	}
	t.timerMu.Unlock()
}

// --- Formatting Helpers ---

func BadgeStyle(hexColor string) s.Attr {
	return s.Of(
		s.Width(7),
		s.Height(7),
		s.Radius(99),
		s.Background(s.Hex(hexColor)),
		s.Shrink(0),
	)
}

func formatByteCount(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatDelta(d time.Duration) string               { return FormatDeltaFast(d) }
func formatHexInline(data []byte, limit int) string    { return FormatHexInlineFast(data, limit) }
func formatASCIIPreview(data []byte, limit int) string { return FormatASCIIPreviewFast(data, limit) }
func FormatHexDumpBlock(data []byte) string            { return FormatHexDumpBlockFast(data) }

func (a *AppState) newSerialBridgeForTab(tab *TabSession, streamSess protocol.StreamSession) *serialvfs.Bridge {
	return serialvfs.NewBridge(streamSess, serialvfs.Options{
		OnProgress: func(tp serialvfs.TransferProgress) {
			a.PostUI(func() {
				arrow := "↑"
				if tp.Direction == "download" {
					arrow = "↓"
				}
				pct := 0
				if tp.TotalBytes > 0 {
					pct = int((tp.DoneBytes * 100) / tp.TotalBytes)
					if pct > 100 {
						pct = 100
					}
				} else if tp.Done {
					pct = 100
				}
				base := path.Base(tp.Path)
				var msg string
				if tp.Err != nil {
					msg = fmt.Sprintf("SERIAL %s %s ERR: %v", arrow, base, tp.Err)
				} else if tp.Done {
					msg = fmt.Sprintf("SERIAL %s %s · 100%% (%s · %s/s · %s OK)",
						arrow, base, formatByteCount(uint64(tp.TotalBytes)), formatByteCount(uint64(tp.BytesPerSec)), tp.Codec)
				} else {
					msg = fmt.Sprintf("SERIAL %s %s · %d%% (%s / %s · %s/s)",
						arrow, base, pct, formatByteCount(uint64(tp.DoneBytes)), formatByteCount(uint64(tp.TotalBytes)), formatByteCount(uint64(tp.BytesPerSec)))
				}
				tab.TransferMsg.Set(msg)
				a.FilerTransferPct.Set(pct)
				a.FilerTransferText.Set(msg)
				if tp.Done && tp.Err == nil {
					a.StatusBanner.Set(msg)
				}
			})
		},
	})
}

// MountSerialVFS binds the left Filer panel graphically to the active serial tab's MYTP-1 SerialBridge!
func (a *AppState) MountSerialVFS(tab *TabSession, dir string) bool {
	if tab == nil {
		tab = a.ActiveTab()
	}
	if tab == nil || !tab.CapabilitiesPeek().AllowSerialVFS {
		return false
	}
	tab.sessMu.RLock()
	sb := tab.SerialBridge
	tab.sessMu.RUnlock()
	if sb == nil {
		a.StatusBanner.Set("Serial session is not connected yet")
		return false
	}
	tab.SerialVFSMounted.Set(true)
	a.RevealPanel(PanelFiler)
	a.BindFilerToVFS(sb, dir)
	a.StatusBanner.Set("Mounted Graphical Serial File System (MYTP-1) on " + CompactEndpoint(tab.RawURI))
	return true
}

// SetRemoteFullscreen enters or exits immersive fullscreen mode for the active remote connection,
// syncing the native OS window (`Window.SetFullScreen`) and hiding outer chrome/sidebars.
func (a *AppState) SetRemoteFullscreen(on bool) {
	if a == nil {
		return
	}
	if on && len(a.Tabs.Peek()) == 0 {
		return
	}
	a.RemoteFullscreen.Set(on)
	if on && a.FullscreenHudCollapsed != nil {
		a.FullscreenHudCollapsed.Set(false)
	}
	if w := a.Window(); w != nil {
		w.SetFullScreen(on)
	}
}

// ToggleRemoteFullscreen toggles immersive fullscreen operation for the active connection.
func (a *AppState) ToggleRemoteFullscreen() {
	if a == nil {
		return
	}
	a.SetRemoteFullscreen(!a.RemoteFullscreen.Peek())
}

// ToggleRightSidebar shows or hides the Right Dock sidebar (exiting FocusMode if active and ensuring at least one panel is docked).
func (a *AppState) ToggleRightSidebar() {
	if a == nil {
		return
	}
	if a.FocusMode.Peek() {
		a.FocusMode.Set(false)
		a.RightDockOpen.Set(true)
	} else {
		next := !a.RightDockOpen.Peek()
		a.RightDockOpen.Set(next)
	}
	if a.RightDockOpen.Peek() && !a.ZoneHasPanels(ZoneRightTop) && !a.ZoneHasPanels(ZoneRightBottom) {
		a.MovePanelToZone(PanelOutline, ZoneRightTop)
		a.MovePanelToZone(PanelTunnels, ZoneRightBottom)
	}
	_ = a.SaveVault()
}

func (a *AppState) resolveTabVFS(tab *TabSession) protocol.VFSSession {
	if a == nil || tab == nil {
		return nil
	}
	tab.sessMu.RLock()
	sb := tab.SerialBridge
	parentID := tab.BoundParentTabID
	tab.sessMu.RUnlock()
	if sb != nil && tab.SerialVFSMounted.Peek() {
		return sb
	}
	if ps := tab.Session(); ps != nil {
		if vfs, ok := ps.(protocol.VFSSession); ok {
			return vfs
		}
	}
	if parentID != "" {
		for _, pt := range a.Tabs.Peek() {
			if pt != nil && pt.ID == parentID && pt.ID != tab.ID {
				pt.sessMu.RLock()
				psb := pt.SerialBridge
				pt.sessMu.RUnlock()
				if psb != nil && pt.SerialVFSMounted.Peek() {
					return psb
				}
				if pps := pt.Session(); pps != nil {
					if pvfs, ok := pps.(protocol.VFSSession); ok {
						return pvfs
					}
				}
				break
			}
		}
	}
	return nil
}

// ActiveTabRemoteVFS returns the active tab's VFSSession (or its parent desktop tab's VFSSession for `SH · MyDesk` / `PS · RDP` shells).
func (a *AppState) ActiveTabRemoteVFS() protocol.VFSSession {
	if a == nil {
		return nil
	}
	return a.resolveTabVFS(a.ActiveTab())
}

// BindActiveTabVFS switches Filer back from local mode to the active tab's remote VFSSession.
func (a *AppState) BindActiveTabVFS() bool {
	vfs := a.ActiveTabRemoteVFS()
	if vfs == nil {
		return false
	}
	a.BindFilerToVFS(vfs, "")
	return true
}

// EffectivePanelSidebarWidth returns the current live dock width (in logical pixels) for `panel`,
// allowing sidebar toolbars to adapt gracefully when the user narrows Left or Right sidebars.
func (a *AppState) EffectivePanelSidebarWidth(panel PanelID) float32 {
	if a == nil || a.PanelZones == nil {
		return 284
	}
	zones := a.PanelZones.Get()
	z, ok := zones[panel]
	if !ok {
		return 284
	}
	switch z {
	case ZoneLeftTop, ZoneLeftBottom:
		if a.LeftSidebarWidth != nil {
			if w := a.LeftSidebarWidth.Get(); w > 0 {
				return w
			}
		}
		return 284
	case ZoneRightTop, ZoneRightBottom:
		if a.RightSidebarWidth != nil {
			if w := a.RightSidebarWidth.Get(); w > 0 {
				return w
			}
		}
		return 296
	default:
		return 640
	}
}

func (a *AppState) bumpLazyStudiosRev() {
	if a == nil || a.lazyStudiosRev == nil {
		return
	}
	a.RunOnUI(func() {
		a.lazyStudiosRev.Update(func(v uint64) uint64 { return v + 1 })
	})
}
