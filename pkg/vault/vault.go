/**
 * @file vault.go
 * @brief AES-256-GCM + PBKDF2-SHA256 authenticated vault storage, folder persistence, and portable backup bundles.
 * @ingroup vault
 */
// Package vault provides AES-256-GCM + PBKDF2-SHA256 authenticated encrypted persistence,
// configurable KDF hardening, portable encrypted/sanitized backup bundles, metadata inspection,
// and cryptographic file shredding for myterm.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"myterm/pkg/cryptolab"
	"myterm/pkg/dataprotect"
	"myterm/pkg/expectrule"
	"myterm/pkg/keyring"
	"myterm/pkg/playbook"
	"myterm/pkg/wireguard"
)

const (
	KDFStandardIterations = 120000
	KDFParanoidIterations = 600000
	currentEnvelopeVer    = 2
	portableBundleMagic   = "myterm-backup-v2"
)

// ExplorerFolderProtoSpec persists per-folder (and "__root__") protocol category grouping settings in Explorer.
type ExplorerFolderProtoSpec struct {
	Enabled  bool     `json:"enabled"`
	Families []string `json:"families,omitempty"`
}

// StoredBookmark serializes a saved Explorer connection entry.
type StoredBookmark struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Folder      string                  `json:"folder,omitempty"`
	Group       string                  `json:"group"`
	URI         string                  `json:"uri"`
	BadgeHex    string                  `json:"badge_hex"`
	DefaultMode string                  `json:"default_mode"`
	FramerCfg   map[string]any          `json:"framer_cfg,omitempty"`
	Notes       string                  `json:"notes,omitempty"`
	Forwards    []StoredPortForwardSpec `json:"forwards,omitempty"`
}

// QuickCommand serializes a QuickBar command snippet or hex macro item.
type QuickCommand struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	LabelEN       string   `json:"label_en,omitempty"`
	Folder        string   `json:"folder,omitempty"`
	FolderEN      string   `json:"folder_en,omitempty"`
	Trigger       string   `json:"trigger,omitempty"`
	Description   string   `json:"description,omitempty"`
	DescriptionEN string   `json:"description_en,omitempty"`
	Payload      string   `json:"payload"`
	IsHex        bool     `json:"is_hex"`
	AppendLF     bool     `json:"append_lf"`
	LineEnding   string   `json:"line_ending,omitempty"` // "lf", "crlf", "cr", "none"
	AutoSend     *bool    `json:"auto_send,omitempty"`
	Pinned       bool     `json:"pinned,omitempty"`
	Source       string   `json:"source,omitempty"`        // e.g. "local", "file:ops.json", "url:https://..."
	Untrusted    bool     `json:"untrusted,omitempty"`     // true for remote URL subscriptions (blocks blind auto-exec!)
	RiskWarnings []string `json:"risk_warnings,omitempty"` // Anti-injection audit warnings
}

// SnippetSubscription persists a remote URL quick-command subscription feed.
type SnippetSubscription struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	URL          string `json:"url"`
	TargetFolder string `json:"target_folder,omitempty"`
	AllowHTTP    bool   `json:"allow_http,omitempty"`
	LastSynced   string `json:"last_synced,omitempty"`
	SHA256Short  string `json:"sha256_short,omitempty"`
	ItemCount    int    `json:"item_count,omitempty"`
}

// StoredRelayRule serializes a cross-protocol bidirectional/simplex stream bridge pipeline.
type StoredRelayRule struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	LeftURI        string         `json:"left_uri"`
	RightURI       string         `json:"right_uri"`
	Direction      string         `json:"direction"` // "bi", "a_to_b", "b_to_a"
	BroadcastPeers bool           `json:"broadcast_peers,omitempty"`
	AutoReconnect  bool           `json:"auto_reconnect,omitempty"`
	AutoStart      bool           `json:"auto_start,omitempty"`
	LeftFramerCfg  map[string]any `json:"left_framer_cfg,omitempty"`
	RightFramerCfg map[string]any `json:"right_framer_cfg,omitempty"`
}

// StoredChainHop serializes one hop level inside a persisted multi-hop Forwarding Chain.
type StoredChainHop struct {
	Name     string   `json:"name,omitempty"`
	Nodes    []string `json:"nodes"`
	Strategy string   `json:"strategy,omitempty"` // "round", "fifo", "rand"
}

// StoredChainServiceRule serializes a modular Service + Listener + Handler + Forwarder + Multi-Hop Chain rule.
type StoredChainServiceRule struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	ListenerType string           `json:"listener_type"` // "tcp", "tls", "ws", "unix", "udp"
	ListenAddr   string           `json:"listen_addr"`
	WSPath       string           `json:"ws_path,omitempty"`
	HandlerType  string           `json:"handler_type"` // "auto", "socks5", "http", "tcp", "udp"
	AuthUser     string           `json:"auth_user,omitempty"`
	AuthPass     string           `json:"auth_pass,omitempty"`
	Targets      []string         `json:"targets,omitempty"`
	Strategy     string           `json:"strategy,omitempty"` // "round", "fifo", "rand"
	Hops         []StoredChainHop `json:"hops,omitempty"`
}

// StoredPortForwardSpec persists one SSH `-L / -R / -D` port-forward tunnel attached to a tab.
type StoredPortForwardSpec struct {
	Type       string `json:"type"` // "local", "remote", "dynamic"
	BindAddr   string `json:"bind_addr"`
	TargetAddr string `json:"target_addr,omitempty"`
}

// StoredProfileTab persists one open session tab inside a saved multi-pane Workspace Profile.
type StoredProfileTab struct {
	SlotID      string                  `json:"slot_id"`
	Title       string                  `json:"title"`
	URI         string                  `json:"uri"`
	BadgeHex    string                  `json:"badge_hex,omitempty"`
	Mode        string                  `json:"mode,omitempty"`
	WorkDir     string                  `json:"work_dir,omitempty"`
	SyncChannel int                     `json:"sync_channel,omitempty"`
	FramerCfg   map[string]any          `json:"framer_cfg,omitempty"`
	Forwards    []StoredPortForwardSpec `json:"forwards,omitempty"`
}

// StoredSplitNode serializes the recursive 4-directional workspace split tree inside a Workspace Profile.
type StoredSplitNode struct {
	SlotID string           `json:"slot_id,omitempty"` // Non-empty on leaf nodes
	Axis   string           `json:"axis,omitempty"`    // "horizontal" or "vertical" on internal nodes
	Pct    float32          `json:"pct,omitempty"`
	First  *StoredSplitNode `json:"first,omitempty"`
	Second *StoredSplitNode `json:"second,omitempty"`
}

// StoredWorkspaceProfile persists a named multi-tab, multi-pane split layout snapshot (Session Groups).
type StoredWorkspaceProfile struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	CreatedAt    string             `json:"created_at,omitempty"`
	Tabs         []StoredProfileTab `json:"tabs"`
	ActiveSlotID string             `json:"active_slot_id,omitempty"`
	SplitTree    *StoredSplitNode   `json:"split_tree,omitempty"`
}

// CustomThemeSpec serializes a user-imported or edited 16-color terminal ANSI palette.
type CustomThemeSpec struct {
	Name       string     `json:"name"`
	Background string     `json:"background"`
	Foreground string     `json:"foreground"`
	Cursor     string     `json:"cursor,omitempty"`
	Selection  string     `json:"selection,omitempty"`
	Palette    [16]string `json:"palette"`
}

// StoredMyDeskRelayServer persists one configured MyDesk Public NAT Relay Hub entry in the multi-relay registry.
type StoredMyDeskRelayServer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Addr      string `json:"addr"`
	Token     string `json:"token,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
}

// StoredMyDeskConfig persists MyDesk Host Server, Public NAT Relay Hub, and Quick-Connect Client settings across restarts.
type StoredMyDeskConfig struct {
	DeviceID           string `json:"device_id,omitempty"`
	AccessPassword     string `json:"access_password,omitempty"`
	SelectedNIC        string `json:"selected_nic,omitempty"`
	BindAddr           string `json:"bind_addr,omitempty"`
	SourceDisplay      string `json:"source_display,omitempty"`
	QualityMode        string `json:"quality_mode,omitempty"`
	TargetFPS          int    `json:"target_fps,omitempty"`
	FPSMigratedV146    bool   `json:"fps_migrated_v146,omitempty"`
	AllowInput         *bool  `json:"allow_input,omitempty"`
	AllowFiles         *bool  `json:"allow_files,omitempty"`
	AllowShell         *bool  `json:"allow_shell,omitempty"`
	RequireApproval    *bool  `json:"require_approval,omitempty"`
	AllowMultiViewers  *bool  `json:"allow_multi_viewers,omitempty"`
	PreferUDPP2P       *bool  `json:"prefer_udp_p2p,omitempty"`
	AutoConsoleHandoff     *bool  `json:"auto_console_handoff,omitempty"`
	AllowViewOnlyDowngrade *bool  `json:"allow_view_only_downgrade,omitempty"`
	WaylandRestoreToken    string `json:"wayland_restore_token,omitempty"`
	SharedRootDir      string `json:"shared_root_dir,omitempty"`
	RelayAddr          string                    `json:"relay_addr,omitempty"`
	RelayToken         string                    `json:"relay_token,omitempty"`
	RelayServers       []StoredMyDeskRelayServer `json:"relay_servers,omitempty"`
	ActiveHostRelayID  string                    `json:"active_host_relay_id,omitempty"`
	HubSectionOpen     *bool  `json:"hub_section_open,omitempty"`
	HubBindAddr        string `json:"hub_bind_addr,omitempty"`
	HubToken           string `json:"hub_token,omitempty"`
	RemoteTarget       string `json:"remote_target,omitempty"`
	RemoteViewOnly     *bool  `json:"remote_view_only,omitempty"`
}

// AppSettings persists all General, Terminal/Protocol, and Data Protection preferences.
type AppSettings struct {
	// General & Appearance
	UIZoomPct            int    `json:"ui_zoom_pct,omitempty"`
	StartupLocalShell    *bool  `json:"startup_local_shell,omitempty"`
	LaunchAtLogin        *bool  `json:"launch_at_login,omitempty"`
	HostRefreshSec       int    `json:"host_refresh_sec,omitempty"`
	DefaultLogDir          string `json:"default_log_dir,omitempty"`
	ExperimentalFeatures   *bool  `json:"experimental_features,omitempty"`
	ShowStatusBarServices    *bool  `json:"show_statusbar_services,omitempty"`
	ShowGeoIPBadges          *bool  `json:"show_geoip_badges,omitempty"`
	GeoIPSourceURL           string `json:"geoip_source_url,omitempty"`
	UpdateChannel            string `json:"update_channel,omitempty"` // "stable" or "prerelease"
	WinFirewallAuthorizedExe string `json:"win_firewall_authorized_exe,omitempty"`

	// Terminal & Protocol
	FontFamily            string  `json:"font_family,omitempty"`
	FontSize              float64 `json:"font_size,omitempty"`
	LineHeight            float64 `json:"line_height,omitempty"`
	CursorShape           string  `json:"cursor_shape,omitempty"` // "block", "bar", "underline"
	CursorBlink           *bool   `json:"cursor_blink,omitempty"`
	CursorSmoothAnim      *bool   `json:"cursor_smooth_anim,omitempty"`
	CopyOnSelect          *bool   `json:"copy_on_select,omitempty"`
	RightClickAction      string  `json:"right_click_action,omitempty"` // "menu", "copy_or_paste", "paste", "copy"
	MinContrast           float64 `json:"min_contrast,omitempty"`
	ConnectTimeoutSec     int     `json:"connect_timeout_sec,omitempty"`
	MaxFramesPerTab       int     `json:"max_frames_per_tab,omitempty"`
	AutoStartDiskLog      *bool   `json:"auto_start_disk_log,omitempty"`
	LiveTypingSuggestions *bool   `json:"live_typing_suggestions,omitempty"`
	AutoZModem            *bool   `json:"auto_zmodem,omitempty"`
	ZModemDownloadDir     string  `json:"zmodem_download_dir,omitempty"`
	KeywordHighlight      *bool   `json:"keyword_highlight,omitempty"`
	HighlightCustomWords  string  `json:"highlight_custom_words,omitempty"`
	AntiIdleSec           *int    `json:"anti_idle_sec,omitempty"`
	AutoReconnect         *bool   `json:"auto_reconnect,omitempty"`
	ExternalEditorCmd     string  `json:"external_editor_cmd,omitempty"`
	FilerFollowTerminal   *bool   `json:"filer_follow_terminal,omitempty"`
	SnippetBilingual      *bool   `json:"snippet_bilingual,omitempty"`

	// Data Protection & Security
	KDFProfile             string            `json:"kdf_profile,omitempty"` // "standard" (120k) or "paranoid" (600k)
	MaskCredentialsInUI    *bool             `json:"mask_credentials_in_ui,omitempty"`
	RedactSecretsInLogs    *bool             `json:"redact_secrets_in_logs,omitempty"`
	RecordHistory          *bool             `json:"record_history,omitempty"`
	ConfirmMultilinePaste  *bool             `json:"confirm_multiline_paste,omitempty"`
	GuardDangerousPaste    *bool             `json:"guard_dangerous_paste,omitempty"`
	AllowOSC52Write        *bool             `json:"allow_osc52_write,omitempty"`
	AutoLockMinutes        int               `json:"auto_lock_minutes,omitempty"`
	ClipboardClearSec      int               `json:"clipboard_clear_sec,omitempty"`
	HostKeyPolicy          string            `json:"host_key_policy,omitempty"` // "tofu", "strict", "accept-any"
	RememberMasterKeychain *bool             `json:"remember_master_keychain,omitempty"`
	LogLineTimestamps      *bool             `json:"log_line_timestamps,omitempty"`
	LogRotateMaxMB         int               `json:"log_rotate_max_mb,omitempty"`
	CustomKeybindings      map[string]string `json:"custom_keybindings,omitempty"`

	// Data Sync (Peer IP / HTTP Endpoint) & OSS Cloud Backup
	SyncAutoOnOpen   *bool  `json:"sync_auto_on_open,omitempty"`
	SyncMode         string `json:"sync_mode,omitempty"` // "peer_ip" or "oss"
	SyncPeerEndpoint string `json:"sync_peer_endpoint,omitempty"`
	SyncPeerToken    string `json:"sync_peer_token,omitempty"`
	SyncPassphrase   string `json:"sync_passphrase,omitempty"`
	SyncMergeOnPull  *bool  `json:"sync_merge_on_pull,omitempty"`
	SyncOSSEndpoint  string `json:"sync_oss_endpoint,omitempty"`
	SyncOSSRegion    string `json:"sync_oss_region,omitempty"`
	SyncOSSBucket    string `json:"sync_oss_bucket,omitempty"`
	SyncOSSObjectKey string `json:"sync_oss_object_key,omitempty"`
	SyncOSSAccessKey string `json:"sync_oss_access_key,omitempty"`
	SyncOSSSecretKey string `json:"sync_oss_secret_key,omitempty"`
	SyncOSSAuthStyle string `json:"sync_oss_auth_style,omitempty"` // "s3v4" or "aliyun"
	SyncOSSPathStyle *bool  `json:"sync_oss_path_style,omitempty"`
}

// StoredCloudflareConfig persists user-configured non-account Cloudflare Quick, Token, and Access settings.
type StoredCloudflareConfig struct {
	ActiveTab         string `json:"active_tab,omitempty"`
	BinaryPath        string `json:"binary_path,omitempty"`
	EdgeIPVersion     string `json:"edge_ip_version,omitempty"`
	PostQuantum       bool   `json:"post_quantum,omitempty"`
	QuickOriginURL    string `json:"quick_origin_url,omitempty"`
	QuickProtocol     string `json:"quick_protocol,omitempty"`
	QuickNoTLSVerify  bool   `json:"quick_no_tls_verify,omitempty"`
	QuickHostHeader   string `json:"quick_host_header,omitempty"`
	QuickAllowedMail  string `json:"quick_allowed_mail,omitempty"`
	TokenName         string `json:"token_name,omitempty"`
	TunnelToken       string `json:"tunnel_token,omitempty"`
	TokenProtocol     string `json:"token_protocol,omitempty"`
	AccessHostname    string `json:"access_hostname,omitempty"`
	AccessScheme      string `json:"access_scheme,omitempty"`
	AccessUser        string `json:"access_user,omitempty"`
	AccessLocalBind   string `json:"access_local_bind,omitempty"`
	AccessTokenID     string `json:"access_token_id,omitempty"`
	AccessTokenSecret string `json:"access_token_secret,omitempty"`
	AccessUseCLI      bool   `json:"access_use_cli,omitempty"`
}

// StoredCryptoRecipe serializes a user-saved visual pipeline recipe in the Crypto Workbench Studio.
type StoredCryptoRecipe struct {
	ID    string                  `json:"id"`
	Name  string                  `json:"name"`
	Steps []cryptolab.RecipeStep `json:"steps"`
}

// Payload is the decrypted workspace configuration persisted on disk.

// StoredStandaloneNote persists a host-unbound Markdown note or foldered runbook inside the encrypted vault.
type StoredStandaloneNote struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Folder    string `json:"folder,omitempty"`
	Content   string `json:"content"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// StoredRsyncDaemonConfig persists the embedded Toolkit Rsync Daemon configuration.
type StoredRsyncDaemonConfig struct {
	BindHost     string `json:"bind_host,omitempty"`
	CustomBindIP string `json:"custom_bind_ip,omitempty"`
	BindPort     string `json:"bind_port,omitempty"`
	ModuleName   string `json:"module_name,omitempty"`
	RootDir      string `json:"root_dir,omitempty"`
	AuthUser     string `json:"auth_user,omitempty"`
	AuthPass     string `json:"auth_pass,omitempty"`
	Writable     bool   `json:"writable,omitempty"`
	UseNative    bool   `json:"use_native,omitempty"`
}

type Payload struct {
	Bookmarks                []StoredBookmark                    `json:"bookmarks"`
	BookmarkFolders          []string                            `json:"bookmark_folders,omitempty"`
	BookmarkFolderProtoSpecs map[string]ExplorerFolderProtoSpec `json:"bookmark_folder_proto_specs,omitempty"`
	FilerBookmarks           []string                            `json:"filer_bookmarks,omitempty"`
	QuickCommands            []QuickCommand                      `json:"quick_commands"`
	SnippetFolders           []string                            `json:"snippet_folders,omitempty"`
	SnippetCustomFolderOrder *bool                               `json:"snippet_custom_folder_order,omitempty"`
	SnippetSubscriptions     []SnippetSubscription               `json:"snippet_subscriptions,omitempty"`
	RelayRules               []StoredRelayRule                   `json:"relay_rules,omitempty"`
	ChainServiceRules        []StoredChainServiceRule            `json:"chain_service_rules,omitempty"`
	WorkspaceProfiles        []StoredWorkspaceProfile            `json:"workspace_profiles,omitempty"`
	ExpectRules              []expectrule.Rule                   `json:"expect_rules,omitempty"`
	TargetNotes              map[string]string                   `json:"target_notes,omitempty"`
	StandaloneNotes          []StoredStandaloneNote              `json:"standalone_notes,omitempty"`
	CustomThemes             []CustomThemeSpec                   `json:"custom_themes,omitempty"`
	Playbooks                []playbook.Spec                     `json:"playbooks,omitempty"`
	CommandHistory           []string                            `json:"command_history,omitempty"`
	PacketHistory            []string                            `json:"packet_history,omitempty"`
	ShowHiddenFiles          *bool                               `json:"show_hidden_files,omitempty"`
	HostAutoRefresh          *bool                               `json:"host_auto_refresh,omitempty"`
	ThemeName                string                              `json:"theme_name"`
	Language                 string                              `json:"language,omitempty"`
	PanelZones               map[string]string                   `json:"panel_zones,omitempty"`
	ActiveZonePanel          map[string]string                   `json:"active_zone_panel,omitempty"`
	CollapsedZones           map[string]bool                     `json:"collapsed_zones,omitempty"`
	LeftDockOpen             *bool                               `json:"left_dock_open,omitempty"`
	RightDockOpen            *bool                               `json:"right_dock_open,omitempty"`
	BottomDockOpen           *bool                               `json:"bottom_dock_open,omitempty"`
	CompactHeaderMode        *bool                               `json:"compact_header_mode,omitempty"`
	Settings                 *AppSettings                        `json:"settings,omitempty"`
	MyDesk                   *StoredMyDeskConfig                 `json:"mydesk,omitempty"`
	Cloudflare               *StoredCloudflareConfig             `json:"cloudflare,omitempty"`
	RsyncDaemon              *StoredRsyncDaemonConfig            `json:"rsync_daemon,omitempty"`
	WireGuard                *WireGuardVaultSection              `json:"wireguard,omitempty"`
	KeyringEntries           []keyring.Entry                     `json:"keyring_entries,omitempty"`
	MountedKDBXPaths         []string                            `json:"mounted_kdbx_paths,omitempty"`
	CryptoRecipes            []StoredCryptoRecipe                `json:"crypto_recipes,omitempty"`
}

type diskEnvelope struct {
	Magic     string `json:"magic,omitempty"`
	Version   int    `json:"version,omitempty"`
	Encrypted bool   `json:"encrypted"`
	KDF       string `json:"kdf,omitempty"`
	KDFIters  int    `json:"kdf_iters,omitempty"`
	Sanitized bool   `json:"sanitized,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	SaltB64   string `json:"salt_b64,omitempty"`
	NonceB64  string `json:"nonce_b64,omitempty"`
	DataB64   string `json:"data_b64"`
}

// VaultFileMetadata summarizes on-disk vault encryption & integrity posture without exposing secrets.
type VaultFileMetadata struct {
	Exists      bool
	Encrypted   bool
	Version     int
	KDF         string
	KDFIters    int
	SizeBytes   int64
	SHA256Short string
	UpdatedAt   string
}

var testDefaultVaultSeq atomic.Uint64

// DefaultPath returns the user's config path (~/.config/myterm/vault.json),
// isolating unconfigured `go test` runs so unit tests never overwrite or cross-pollute the host user's real vault.
var startupXDGConfigHome = os.Getenv("XDG_CONFIG_HOME")

func DefaultPath() string {
	if testing.Testing() {
		curXDG := os.Getenv("XDG_CONFIG_HOME")
		if curXDG == "" || curXDG == startupXDGConfigHome {
			return filepath.Join(os.TempDir(), fmt.Sprintf("myterm-test-vault-%d-%d.json", os.Getpid(), testDefaultVaultSeq.Add(1)))
		}
	}
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "myterm", "vault.json")
}

// ResolveKDFIterations maps a KDF profile name ("standard" / "paranoid") to PBKDF2-SHA256 iteration count.
func ResolveKDFIterations(profile string) int {
	if profile == "paranoid" {
		return KDFParanoidIterations
	}
	return KDFStandardIterations
}

func envelopeAAD(magic string, ver int, kdf string, iters int) []byte {
	if ver < 2 {
		return nil
	}
	return []byte(fmt.Sprintf("%s|v%d|%s|%d", magic, ver, kdf, iters))
}

func sealEnvelope(data Payload, password string, kdfIters int, magic string, sanitized bool) ([]byte, error) {
	rawJSON, err := json.MarshalIndent(data, "", "  ")
	defer WipeBytes(rawJSON)
	if err != nil {
		return nil, err
	}

	if kdfIters < KDFStandardIterations {
		kdfIters = KDFStandardIterations
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)

	var env diskEnvelope
	if password == "" {
		env = diskEnvelope{
			Magic:     magic,
			Version:   currentEnvelopeVer,
			Encrypted: false,
			Sanitized: sanitized,
			UpdatedAt: nowStr,
			DataB64:   base64.StdEncoding.EncodeToString(rawJSON),
		}
	} else {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		key := pbkdf2.Key([]byte(password), salt, kdfIters, 32, sha256.New)
		defer WipeBytes(key)

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		aad := envelopeAAD(magic, currentEnvelopeVer, "pbkdf2-sha256", kdfIters)
		ct := gcm.Seal(nil, nonce, rawJSON, aad)
		env = diskEnvelope{
			Magic:     magic,
			Version:   currentEnvelopeVer,
			Encrypted: true,
			KDF:       "pbkdf2-sha256",
			KDFIters:  kdfIters,
			Sanitized: sanitized,
			UpdatedAt: nowStr,
			SaltB64:   base64.StdEncoding.EncodeToString(salt),
			NonceB64:  base64.StdEncoding.EncodeToString(nonce),
			DataB64:   base64.StdEncoding.EncodeToString(ct),
		}
	}

	return json.MarshalIndent(env, "", "  ")
}

func openEnvelope(raw []byte, password string) (Payload, diskEnvelope, error) {
	var env diskEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Payload{}, env, fmt.Errorf("vault parse: %w", err)
	}
	blob, err := base64.StdEncoding.DecodeString(env.DataB64)
	if err != nil {
		return Payload{}, env, err
	}

	var plain []byte
	if !env.Encrypted {
		plain = blob
	} else {
		if password == "" {
			return Payload{}, env, ErrPasswordRequired
		}
		salt, err := base64.StdEncoding.DecodeString(env.SaltB64)
		if err != nil {
			return Payload{}, env, err
		}
		nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
		if err != nil {
			return Payload{}, env, err
		}
		const (
			minVaultKDFIterations = 10_000
			maxVaultKDFIterations = 10_000_000
		)
		iters := env.KDFIters
		if iters == 0 {
			iters = KDFStandardIterations
		}
		if iters < minVaultKDFIterations || iters > maxVaultKDFIterations {
			return Payload{}, env, fmt.Errorf("vault: kdf_iters %d outside safe bounds [%d, %d]", iters, minVaultKDFIterations, maxVaultKDFIterations)
		}
		kdfName := env.KDF
		if kdfName == "" {
			kdfName = "pbkdf2-sha256"
		}
		key := pbkdf2.Key([]byte(password), salt, iters, 32, sha256.New)
		defer WipeBytes(key)

		block, err := aes.NewCipher(key)
		if err != nil {
			return Payload{}, env, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil || len(nonce) != gcm.NonceSize() {
			return Payload{}, env, ErrPasswordRequired
		}
		aad := envelopeAAD(env.Magic, env.Version, kdfName, iters)
		plain, err = gcm.Open(nil, nonce, blob, aad)
		if err != nil {
			return Payload{}, env, ErrPasswordRequired
		}
		defer WipeBytes(plain)
	}

	var out Payload
	if err := json.Unmarshal(plain, &out); err != nil {
		return Payload{}, env, err
	}
	return out, env, nil
}

// Save writes payload to path using KDFStandardIterations (or Settings.KDFProfile when present).
func Save(path, masterPassword string, data Payload) error {
	iters := KDFStandardIterations
	if data.Settings != nil {
		iters = ResolveKDFIterations(data.Settings.KDFProfile)
	}
	return SaveWithOptions(path, masterPassword, iters, data)
}

// SaveWithOptions atomically writes payload to path under the single-writer file lock with explicit PBKDF2-SHA256 iterations and 0600 permissions.
func SaveWithOptions(path, masterPassword string, kdfIters int, data Payload) error {
	return WithVaultFileLock(path, DefaultVaultLockTimeout, func() error {
		return saveWithOptionsUnlocked(path, masterPassword, kdfIters, data)
	})
}

func saveWithOptionsUnlocked(path, masterPassword string, kdfIters int, data Payload) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
			return fmt.Errorf("vault: refusing to overwrite symlink or directory %q", path)
		}
	}
	if kdfIters > 0 && kdfIters < 10_000 {
		kdfIters = 10_000
	} else if kdfIters > 10_000_000 {
		kdfIters = 10_000_000
	}
	envBytes, err := sealEnvelope(data, masterPassword, kdfIters, "", false)
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(envBytes); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(path)
			if err2 := os.Rename(tmpName, path); err2 == nil {
				cleanup = false
				return nil
			}
		}
		return err
	}
	cleanup = false
	return nil
}

var ErrPasswordRequired = errors.New("vault: master password required or incorrect")

// Load reads and decrypts Payload from path (supporting both v1 and v2 authenticated envelopes).
func Load(path, masterPassword string) (Payload, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Payload{}, false, err
	}
	out, env, err := openEnvelope(raw, masterPassword)
	return out, env.Encrypted, err
}

// InspectFile reads non-sensitive cryptographic header & SHA-256 integrity metadata from path.
func InspectFile(path string) (VaultFileMetadata, error) {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return VaultFileMetadata{Exists: false}, nil
		}
		return VaultFileMetadata{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return VaultFileMetadata{}, err
	}
	sum := sha256.Sum256(raw)
	shortHash := hex.EncodeToString(sum[:8])

	var env diskEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return VaultFileMetadata{
			Exists:      true,
			SizeBytes:   st.Size(),
			SHA256Short: shortHash,
		}, err
	}
	ver := env.Version
	if ver == 0 {
		ver = 1
	}
	iters := env.KDFIters
	if env.Encrypted && iters == 0 {
		iters = KDFStandardIterations
	}
	upd := env.UpdatedAt
	if upd == "" {
		upd = st.ModTime().Format("2006-01-02 15:04:05")
	}
	return VaultFileMetadata{
		Exists:      true,
		Encrypted:   env.Encrypted,
		Version:     ver,
		KDF:         env.KDF,
		KDFIters:    iters,
		SizeBytes:   st.Size(),
		SHA256Short: shortHash,
		UpdatedAt:   upd,
	}, nil
}

// SanitizePayloadForShare returns a deep-sanitized copy of data with all URI passwords/tokens
// and command/packet histories stripped for safe sharing across engineering teams.
func SanitizePayloadForShare(data Payload) Payload {
	cp := data
	cp.CommandHistory = nil
	cp.PacketHistory = nil
	cp.KeyringEntries = nil
	cp.MountedKDBXPaths = nil
	cp.CryptoRecipes = nil
	if data.Settings != nil {
		stCopy := *data.Settings
		stCopy.SyncPeerToken = ""
		stCopy.SyncPassphrase = ""
		stCopy.SyncOSSAccessKey = ""
		stCopy.SyncOSSSecretKey = ""
		if len(data.Settings.CustomKeybindings) > 0 {
			kbCopy := make(map[string]string, len(data.Settings.CustomKeybindings))
			for k, v := range data.Settings.CustomKeybindings {
				kbCopy[k] = v
			}
			stCopy.CustomKeybindings = kbCopy
		}
		cp.Settings = &stCopy
	}
	if len(data.StandaloneNotes) > 0 {
		notes := make([]StoredStandaloneNote, len(data.StandaloneNotes))
		for i, n := range data.StandaloneNotes {
			if n.Title != "" {
				n.Title = string(dataprotect.RedactSensitiveBytes([]byte(n.Title)))
			}
			if n.Content != "" {
				n.Content = string(dataprotect.RedactSensitiveBytes([]byte(n.Content)))
			}
			notes[i] = n
		}
		cp.StandaloneNotes = notes
	}
	if data.MyDesk != nil {
		mdCopy := *data.MyDesk
		mdCopy.AccessPassword = ""
		mdCopy.RelayToken = ""
		mdCopy.HubToken = ""
		mdCopy.WaylandRestoreToken = ""
		if len(data.MyDesk.RelayServers) > 0 {
			rsCopy := make([]StoredMyDeskRelayServer, len(data.MyDesk.RelayServers))
			copy(rsCopy, data.MyDesk.RelayServers)
			for i := range rsCopy {
				rsCopy[i].Token = ""
			}
			mdCopy.RelayServers = rsCopy
		}
		cp.MyDesk = &mdCopy
	}
	if data.Cloudflare != nil {
		cfCopy := *data.Cloudflare
		cfCopy.TunnelToken = ""
		cfCopy.AccessTokenSecret = ""
		cp.Cloudflare = &cfCopy
	}
	if data.RsyncDaemon != nil {
		rdCopy := *data.RsyncDaemon
		rdCopy.AuthPass = ""
		cp.RsyncDaemon = &rdCopy
	}
	if data.WireGuard != nil {
		wgCopy := *data.WireGuard
		wgCopy.Server.PrivateKey = ""
		if len(data.WireGuard.Server.Tenants) > 0 {
			tns := make([]wireguard.TenantConfig, len(data.WireGuard.Server.Tenants))
			copy(tns, data.WireGuard.Server.Tenants)
			for i := range tns {
				tns[i].PrivateKey = ""
				tns[i].PresharedKey = ""
			}
			wgCopy.Server.Tenants = tns
		}
		if len(data.WireGuard.ClientProfiles) > 0 {
			cps := make([]wireguard.ClientProfileConfig, len(data.WireGuard.ClientProfiles))
			copy(cps, data.WireGuard.ClientProfiles)
			for i := range cps {
				cps[i].PrivateKey = ""
				cps[i].PresharedKey = ""
			}
			wgCopy.ClientProfiles = cps
		}
		cp.WireGuard = &wgCopy
	}
	if len(data.Bookmarks) > 0 {
		bms := make([]StoredBookmark, len(data.Bookmarks))
		for i, b := range data.Bookmarks {
			b.URI = dataprotect.StripURISecrets(b.URI)
			if b.Notes != "" {
				b.Notes = string(dataprotect.RedactSensitiveBytes([]byte(b.Notes)))
			}
			bms[i] = b
		}
		cp.Bookmarks = bms
	}
	if len(data.TargetNotes) > 0 {
		tn := make(map[string]string, len(data.TargetNotes))
		for k, v := range data.TargetNotes {
			sk := dataprotect.StripURISecrets(k)
			tn[sk] = string(dataprotect.RedactSensitiveBytes([]byte(v)))
		}
		cp.TargetNotes = tn
	}
	if len(data.RelayRules) > 0 {
		rr := make([]StoredRelayRule, len(data.RelayRules))
		for i, r := range data.RelayRules {
			r.LeftURI = dataprotect.StripURISecrets(r.LeftURI)
			r.RightURI = dataprotect.StripURISecrets(r.RightURI)
			rr[i] = r
		}
		cp.RelayRules = rr
	}
	if len(data.ChainServiceRules) > 0 {
		cs := make([]StoredChainServiceRule, len(data.ChainServiceRules))
		for i, r := range data.ChainServiceRules {
			r.AuthPass = ""
			if len(r.Hops) > 0 {
				hops := make([]StoredChainHop, len(r.Hops))
				for j, h := range r.Hops {
					nodes := make([]string, len(h.Nodes))
					for k, n := range h.Nodes {
						nodes[k] = dataprotect.StripURISecrets(n)
					}
					h.Nodes = nodes
					hops[j] = h
				}
				r.Hops = hops
			}
			cs[i] = r
		}
		cp.ChainServiceRules = cs
	}
	if len(data.WorkspaceProfiles) > 0 {
		wps := make([]StoredWorkspaceProfile, len(data.WorkspaceProfiles))
		for i, wp := range data.WorkspaceProfiles {
			if len(wp.Tabs) > 0 {
				tabs := make([]StoredProfileTab, len(wp.Tabs))
				for j, tb := range wp.Tabs {
					tb.URI = dataprotect.StripURISecrets(tb.URI)
					tabs[j] = tb
				}
				wp.Tabs = tabs
			}
			wps[i] = wp
		}
		cp.WorkspaceProfiles = wps
	}
	if len(data.ExpectRules) > 0 {
		ers := make([]expectrule.Rule, 0, len(data.ExpectRules))
		for _, er := range data.ExpectRules {
			if er.Secret {
				continue
			}
			ers = append(ers, er)
		}
		cp.ExpectRules = ers
	}
	return cp
}

// ExportPortableBundle creates a portable `.mytermvault` backup blob (optionally encrypted and/or secret-stripped).
func ExportPortableBundle(data Payload, passphrase string, stripSecrets bool) ([]byte, error) {
	target := data
	if stripSecrets {
		target = SanitizePayloadForShare(data)
	}
	iters := KDFStandardIterations
	if data.Settings != nil {
		iters = ResolveKDFIterations(data.Settings.KDFProfile)
	}
	return sealEnvelope(target, passphrase, iters, portableBundleMagic, stripSecrets)
}

// ImportPortableBundle parses and decrypts a `.mytermvault` backup bundle (or standard vault.json file).
func ImportPortableBundle(bundleBytes []byte, passphrase string) (Payload, bool, error) {
	out, env, err := openEnvelope(bundleBytes, passphrase)
	return out, env.Sanitized, err
}

// SecureWipeFile overwrites a sensitive file on disk with CSPRNG random bytes, then zeros, syncs, and unlinks it.
func SecureWipeFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	sz := st.Size()
	if sz > 0 && sz <= 64*1024*1024 {
		f, oErr := os.OpenFile(path, os.O_WRONLY, 0600)
		if oErr == nil {
			buf := make([]byte, sz)
			_, _ = rand.Read(buf)
			_, _ = f.WriteAt(buf, 0)
			_ = f.Sync()
			WipeBytes(buf)
			_, _ = f.WriteAt(buf, 0)
			_ = f.Sync()
			_ = f.Close()
		}
	}
	return os.Remove(path)
}

// WipeBytes zeroes a sensitive byte slice in memory.
func WipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
