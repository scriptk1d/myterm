// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
	"myterm/pkg/workbench"
)

// Startup stage identifiers displayed on the progressive launch splash screen.
const (
	StartupStageConfig  = 1
	StartupStageDesktop = 2
	StartupStageSession = 3
	StartupStageReady   = 4
)

// BootstrapWindowHint holds lightweight pre-window theme and locale metadata
// resolved in sub-millisecond time before full Kernel and Vault initialization.
type BootstrapWindowHint struct {
	Title     string
	Version   string
	Locale    string
	ThemeName string
	UITheme   *ui.Theme
	BgHex     string
	Width     int
	Height    int
}

type fastVaultEnvelopePeek struct {
	Encrypted bool   `json:"encrypted"`
	DataB64   string `json:"data_b64"`
}

type fastVaultThemeLocalePeek struct {
	ThemeName string `json:"theme_name"`
	Language  string `json:"language"`
}

// PeekBootstrapWindowHint inspects Spec defaults, environment locale, and any unencrypted
// on-disk vault header so the instant-open native window matches the user's saved theme
// background and language on Frame 1 with zero light/dark color flash.
func PeekBootstrapWindowHint(spec AppSpec) BootstrapWindowHint {
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		if strings.TrimSpace(spec.ID) != "" {
			title = strings.TrimSpace(spec.ID)
		} else {
			title = "myterm"
		}
	}
	ver := strings.TrimSpace(spec.Version)
	if ver == "" {
		ver = workbench.AppVersion
	}
	width := spec.Width
	if width <= 0 {
		width = 1440
	}
	height := spec.Height
	if height <= 0 {
		height = 880
	}

	locale := strings.TrimSpace(spec.DefaultLocale)
	if locale == "" {
		locale = workbench.DetectSystemLanguage()
	}
	themeName := strings.TrimSpace(spec.DefaultTheme)
	if themeName == "" {
		themeName = "Catppuccin Mocha"
	}

	if !spec.EphemeralVault {
		vaultPath := resolveSpecVaultPeekPath(spec)
		if vaultPath != "" {
			if st, err := os.Stat(vaultPath); err == nil && !st.IsDir() && st.Size() > 0 && st.Size() <= 4*1024*1024 {
				if raw, rErr := os.ReadFile(vaultPath); rErr == nil {
					var env fastVaultEnvelopePeek
					if json.Unmarshal(raw, &env) == nil && !env.Encrypted && env.DataB64 != "" {
						if plain, dErr := base64.StdEncoding.DecodeString(env.DataB64); dErr == nil {
							var peek fastVaultThemeLocalePeek
							if json.Unmarshal(plain, &peek) == nil {
								if strings.TrimSpace(peek.ThemeName) != "" {
									themeName = strings.TrimSpace(peek.ThemeName)
								}
								if strings.TrimSpace(peek.Language) != "" && os.Getenv("MYTERM_LANG") == "" {
									locale = workbench.NormalizeSupportedLanguage(peek.Language)
								}
							}
						}
					}
				}
			}
		}
	}

	uiTheme, _ := DeriveThemeFromTerminal(themeName)
	bg := uiTheme.Background
	return BootstrapWindowHint{
		Title:     title,
		Version:   ver,
		Locale:    locale,
		ThemeName: themeName,
		UITheme:   uiTheme,
		BgHex:     fmt.Sprintf("#%02x%02x%02x", bg.R, bg.G, bg.B),
		Width:     width,
		Height:    height,
	}
}

func resolveSpecVaultPeekPath(spec AppSpec) string {
	storeDir := strings.TrimSpace(spec.StoreDir)
	if storeDir != "" {
		return filepath.Join(storeDir, "vault.json")
	}
	id := strings.TrimSpace(spec.ID)
	if id == "" || strings.EqualFold(id, "myterm") {
		return vault.DefaultPath()
	}
	if cfgBase, err := os.UserConfigDir(); err == nil && cfgBase != "" {
		return filepath.Join(cfgBase, sanitizeNamespace(id), "vault.json")
	}
	return ""
}

// ParseFastGUILaunchFlags parses standard GUI launch flags without constructing a full Kernel.
// It returns ok=false whenever any unknown flag, --version, --help, or headless daemon flag is present,
// ensuring CLI subcommands and daemon modes fall through to synchronous DispatchCLI handling.
func ParseFastGUILaunchFlags(args []string) (opts guiLaunchCLIFlags, ok bool) {
	if len(args) == 0 {
		return opts, true
	}
	positionalCount := 0
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			if positionalCount == 0 && strings.Contains(arg, "://") {
				if opts.connectURI == "" {
					opts.connectURI = arg
				}
				positionalCount++
				continue
			}
			return guiLaunchCLIFlags{}, false
		}
		trimmed := strings.TrimLeft(arg, "-")
		if len(arg)-len(trimmed) > 2 || trimmed == "" {
			return guiLaunchCLIFlags{}, false
		}
		name, inlineVal, hasEq := strings.Cut(trimmed, "=")
		nextVal := func() (string, bool) {
			if hasEq {
				return inlineVal, true
			}
			if i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		nextBool := func() (bool, bool) {
			if !hasEq {
				return true, true
			}
			v, err := strconv.ParseBool(strings.TrimSpace(inlineVal))
			if err != nil {
				return false, false
			}
			return v, true
		}

		switch name {
		case "connect":
			v, valid := nextVal()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.connectURI = v
		case "mode":
			v, valid := nextVal()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.connectMode = v
		case "workdir":
			v, valid := nextVal()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.workDir = v
		case "zoom":
			v, valid := nextVal()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.initZoom = v
		case "devtools":
			v, valid := nextBool()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.devTools = v
		case "experimental":
			v, valid := nextBool()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.experimental = v
		case "autostart":
			v, valid := nextBool()
			if !valid {
				return guiLaunchCLIFlags{}, false
			}
			opts.autostart = v
		default:
			return guiLaunchCLIFlags{}, false
		}
	}
	return opts, true
}

// StartupStageLabel returns a plain, user-friendly localized status message for each launch stage.
func StartupStageLabel(lang string, stage int) string {
	norm := workbench.NormalizeSupportedLanguage(lang)
	switch norm {
	case "zh-CN":
		switch stage {
		case StartupStageConfig:
			return "正在加载工作区配置…"
		case StartupStageDesktop:
			return "正在准备桌面环境…"
		case StartupStageSession:
			return "正在开启终端会话…"
		default:
			return "准备就绪，即将进入工作区…"
		}
	case "zh-TW":
		switch stage {
		case StartupStageConfig:
			return "正在載入工作區設定…"
		case StartupStageDesktop:
			return "正在準備桌面環境…"
		case StartupStageSession:
			return "正在開啟終端工作階段…"
		default:
			return "準備就緒，即將進入工作區…"
		}
	case "ja":
		switch stage {
		case StartupStageConfig:
			return "ワークスペース設定を読み込んでいます…"
		case StartupStageDesktop:
			return "デスクトップ環境を準備しています…"
		case StartupStageSession:
			return "ターミナルセッションを開始しています…"
		default:
			return "まもなくワークスペースを開きます…"
		}
	default:
		switch stage {
		case StartupStageConfig:
			return "Loading workspace settings…"
		case StartupStageDesktop:
			return "Preparing desktop environment…"
		case StartupStageSession:
			return "Starting terminal session…"
		default:
			return "Ready, opening workspace…"
		}
	}
}

func stageForDisplayedPct(pct float32, backendStage int, backendDone bool) int {
	var visualStage int
	switch {
	case pct < 34:
		visualStage = StartupStageConfig
	case pct < 66:
		visualStage = StartupStageDesktop
	case pct < 92:
		visualStage = StartupStageSession
	default:
		visualStage = StartupStageReady
	}
	if !backendDone && backendStage > 0 {
		return backendStage
	}
	return visualStage
}

// StartupBootState coordinates the instant-open Frame 1 loading screen, 60 FPS progress
// interpolation, and in-place handoff to the live Kernel workbench once bootstrap completes.
type StartupBootState struct {
	Title   string
	Version string

	Locale       *ui.Signal[string]
	UITheme      *ui.Signal[*ui.Theme]
	Stage        *ui.Signal[int]
	TargetPct    *ui.Signal[float32]
	DisplayPct   *ui.Signal[float32]
	DisplayInt   *ui.Signal[int]
	ShimmerPhase *ui.Signal[float32]
	Ready        *ui.Signal[bool]
	ErrorText    *ui.Signal[string]

	mu           sync.Mutex
	uiCtx        *ui.Context
	pendingPosts []func()
	backendStage atomic.Int32
	kernel       atomic.Pointer[Kernel]
	bootReady    atomic.Bool
	closed       atomic.Bool
}

// NewStartupBootState constructs reactive splash signals seeded from hint.
func NewStartupBootState(hint BootstrapWindowHint) *StartupBootState {
	uiTheme := hint.UITheme
	if uiTheme == nil {
		uiTheme, _ = DeriveThemeFromTerminal("Catppuccin Mocha")
	}
	lang := hint.Locale
	if lang == "" {
		lang = "zh-CN"
	}
	title := hint.Title
	if title == "" {
		title = "myterm"
	}
	ver := hint.Version
	if ver == "" {
		ver = workbench.AppVersion
	}
	st := &StartupBootState{
		Title:        title,
		Version:      ver,
		Locale:       ui.NewSignal(lang),
		UITheme:      ui.NewSignalFunc(uiTheme, nil),
		Stage:        ui.NewSignal(StartupStageConfig),
		TargetPct:    ui.NewSignal[float32](16),
		DisplayPct:   ui.NewSignal[float32](10),
		DisplayInt:   ui.NewSignal(10),
		ShimmerPhase: ui.NewSignal[float32](0),
		Ready:        ui.NewSignal(false),
		ErrorText:    ui.NewSignal(""),
	}
	st.backendStage.Store(StartupStageConfig)
	return st
}

// BindUIContext attaches the live MyGo UI context and flushes any queued UI callbacks.
func (b *StartupBootState) BindUIContext(ctx *ui.Context) {
	if b == nil || ctx == nil {
		return
	}
	b.mu.Lock()
	b.uiCtx = ctx
	pending := b.pendingPosts
	b.pendingPosts = nil
	b.mu.Unlock()

	for _, fn := range pending {
		if fn != nil {
			ctx.Post(fn)
		}
	}
}

// PostUI schedules fn on the bound UI thread (or queues it until Frame 1 binds the UI context).
func (b *StartupBootState) PostUI(fn func()) {
	if b == nil || fn == nil {
		return
	}
	b.mu.Lock()
	ctx := b.uiCtx
	if ctx == nil {
		b.pendingPosts = append(b.pendingPosts, fn)
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	ctx.Post(fn)
}

// AdvanceStage updates the active bootstrap stage and target progress percentage on the UI thread.
func (b *StartupBootState) AdvanceStage(stage int, targetPct float32) {
	if b == nil {
		return
	}
	if targetPct < 0 {
		targetPct = 0
	}
	if targetPct > 100 {
		targetPct = 100
	}
	for {
		cur := b.backendStage.Load()
		if int32(stage) <= cur || b.backendStage.CompareAndSwap(cur, int32(stage)) {
			break
		}
	}
	b.PostUI(func() {
		if targetPct > b.TargetPct.Peek() {
			b.TargetPct.Set(targetPct)
		}
		if !b.bootReady.Load() && stage > b.Stage.Peek() {
			b.Stage.Set(stage)
		}
	})
}

// SetBackendReady marks background Kernel initialization as finished so the progress
// interpolator smoothly completes to 100% and hands off to the workspace.
func (b *StartupBootState) SetBackendReady(k *Kernel) {
	if b == nil {
		return
	}
	if k != nil {
		b.kernel.Store(k)
	}
	b.backendStage.Store(StartupStageReady)
	b.bootReady.Store(true)
	b.PostUI(func() {
		b.TargetPct.Set(100)
	})
}

// CompleteImmediately binds k and transitions directly to the interactive workspace.
func (b *StartupBootState) CompleteImmediately(k *Kernel) {
	if b == nil {
		return
	}
	if k != nil {
		b.kernel.Store(k)
	}
	b.backendStage.Store(StartupStageReady)
	b.bootReady.Store(true)
	b.Stage.Set(StartupStageReady)
	b.TargetPct.Set(100)
	b.DisplayPct.Set(100)
	b.DisplayInt.Set(100)
	b.Ready.Set(true)
}

// Kernel returns the initialized Kernel once available.
func (b *StartupBootState) Kernel() *Kernel {
	if b == nil {
		return nil
	}
	return b.kernel.Load()
}

// MarkClosed records that the window was closed during or after startup.
func (b *StartupBootState) MarkClosed() {
	if b != nil {
		b.closed.Store(true)
	}
}

// IsClosed reports whether the window has been closed.
func (b *StartupBootState) IsClosed() bool {
	return b != nil && b.closed.Load()
}

// StepAnimationOnUI advances eased progress and shimmer phase by one frame on the UI thread.
// Calling StepAnimationOnUI(allowFinish) uses pacedRatio=1.0 when allowFinish is true.
func (b *StartupBootState) StepAnimationOnUI(allowFinish bool) bool {
	ratio := float32(1.0)
	if !allowFinish {
		ratio = 0.85
	}
	return b.StepPacedAnimationOnUI(ratio, allowFinish)
}

// StepPacedAnimationOnUI advances eased progress synchronized with both backend stage progress
// and minimum visual glide ratio (0..1) so bar width, stage pills, stage text, and percentage
// always remain 100% locked together.
func (b *StartupBootState) StepPacedAnimationOnUI(pacedRatio float32, allowFinish bool) bool {
	if b == nil || b.Ready.Peek() {
		return true
	}
	if pacedRatio < 0 {
		pacedRatio = 0
	}
	if pacedRatio > 1 {
		pacedRatio = 1
	}

	cur := b.DisplayPct.Peek()
	target := b.TargetPct.Peek()
	backendDone := b.bootReady.Load()

	// Quadratic ease-out envelope over minSplashDur so fast startups glide smoothly 10% -> 100%
	inv := 1.0 - pacedRatio
	pacedCap := 10.0 + 90.0*(1.0-inv*inv)

	var next float32
	if backendDone {
		goal := min(float32(100), pacedCap)
		if allowFinish {
			step := max(float32(6.5), (100.0-cur)*0.42)
			next = min(float32(100), max(goal, cur+step))
		} else {
			if goal > cur {
				next = cur + max(float32(1.2), (goal-cur)*0.35)
				if next > goal {
					next = goal
				}
			} else {
				next = cur
			}
		}
	} else {
		effTarget := min(pacedCap, max(target, min(float32(94), cur+0.6)))
		if effTarget > cur {
			next = cur + max(float32(0.9), (effTarget-cur)*0.24)
			if next > effTarget {
				next = effTarget
			}
		} else {
			next = cur
		}
	}

	b.DisplayPct.Set(next)
	pctInt := int(next + 0.5)
	if pctInt > 100 {
		pctInt = 100
	}
	if (!backendDone || !allowFinish) && pctInt >= 100 {
		pctInt = 99
	}
	if pctInt != b.DisplayInt.Peek() {
		b.DisplayInt.Set(pctInt)
	}

	visStage := stageForDisplayedPct(next, int(b.backendStage.Load()), backendDone)
	if visStage != b.Stage.Peek() {
		b.Stage.Set(visStage)
	}

	phase := b.ShimmerPhase.Peek() + 0.045
	if phase > 1.0 {
		phase -= 1.0
	}
	b.ShimmerPhase.Set(phase)

	if backendDone && allowFinish && next >= 99.5 && b.Kernel() != nil {
		b.DisplayPct.Set(100)
		b.DisplayInt.Set(100)
		b.Stage.Set(StartupStageReady)
		b.Ready.Set(true)
		return true
	}
	return false
}

func resolveSplashMinDuration() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("MYTERM_SPLASH_MIN_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 0 && ms <= 10000 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return 180 * time.Millisecond
}

// RenderProgressiveShell displays the lightweight animated startup progress bar on Frame 1
// and transitions in-place to RenderShell(k) once background initialization completes.
func RenderProgressiveShell(boot *StartupBootState, onCloseWindow func()) {
	if boot == nil {
		return
	}
	ctx := ui.Current()
	boot.BindUIContext(ctx)

	ui.Dynamic(func() {
		if boot.Ready.Get() {
			if k := boot.Kernel(); k != nil {
				RenderShell(k)
				return
			}
		}
		RenderStartupSplash(boot, onCloseWindow)
	})
}

// RenderStartupSplash renders the sharp-cornered, themed Frame 1 loading view with
// animated progress bar, stage indicators, and plain localized status text.
func RenderStartupSplash(boot *StartupBootState, onCloseWindow func()) {
	if boot == nil {
		return
	}
	ctx := ui.Current()

	root := ui.Themed(boot.UITheme)
	ui.Effect(func() {
		root.Lang(boot.Locale.Get())
	})
	root.Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Radius(0),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Justify(s.SpaceBetween),
			s.Align(s.Center),
			s.Radius(0),
		).Children(func() {
			// Top window drag bar with optional close button on Windows/Linux so the window is immediately movable/closable.
			tb := ctx.TitleBar()
			ui.Row().DragWindow().Style(
				s.Dynamic(func() s.Attr {
					b := tb.Get()
					return s.Of(
						s.Width(s.Fill),
						s.Height(max(b.Height, 32)),
						s.Padding(0, max(b.Right, 8), 0, max(b.Left, 12)),
						s.Align(s.Center),
						s.Justify(s.End),
					)
				}),
			).Children(func() {
				if runtime.GOOS != "darwin" && onCloseWindow != nil {
					ui.ButtonBase().
						Label("Close").
						OnClick(onCloseWindow).
						Style(
							s.Width(26),
							s.Height(24),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.Danger), s.TextColor(s.RGB(255, 255, 255))),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Icon(workbench.IconClose).Style(s.Width(12), s.Height(12))
						})
				}
			})

			// Center Brand Emblem + Smooth Animated Progress Card
			ui.Column().Style(
				s.Width(380),
				s.MaxWidth(s.Percent(86)),
				s.Align(s.Center),
				s.Gap(20),
			).Children(func() {
				// Brand Mark + Title
				ui.Column().Style(s.Align(s.Center), s.Gap(10)).Children(func() {
					workbench.RenderAppBrandLogo(48)
					ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
						ui.Text(boot.Title).Style(
							s.FontSize(20),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Text),
							s.SingleLine(true),
						)
						ui.Box().Style(
							s.Padding(1, 6),
							s.Radius(4),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text("v" + boot.Version).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
							)
						})
					})
				})

				// Progress Track + Stage Status + 4-Step Indicator Pills
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(14, 16),
					s.Gap(10),
					s.Radius(6),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Align(s.Center),
						s.Justify(s.SpaceBetween),
						s.Gap(8),
					).Children(func() {
						ui.Text(func() string {
							if errTxt := strings.TrimSpace(boot.ErrorText.Get()); errTxt != "" {
								return errTxt
							}
							return StartupStageLabel(boot.Locale.Get(), boot.Stage.Get())
						}).Style(
							s.FontSize(12),
							s.FontWeight(s.Medium),
							s.TextColor(s.Palette.TextMuted),
							s.SingleLine(true),
							s.Grow(1),
							s.MinWidth(0),
						)

						ui.Text(func() string {
							return strconv.Itoa(boot.DisplayInt.Get()) + "%"
						}).Style(
							s.Font("monospace"),
							s.FontSize(11.5),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Accent),
							s.SingleLine(true),
							s.Shrink(0),
						)
					})

					// Reactive progress track & animated fill bar (s.Dynamic guarantees reactive layout & paint every frame!)
					ui.Box().
						Label("Startup Progress").
						Role(ui.RoleStatus).
						Style(
							s.Width(s.Fill),
							s.Height(6),
							s.Radius(3),
							s.Background(s.Palette.SurfaceHover),
							s.Overflow(s.Clip),
						).
						Children(func() {
							ui.Box().
								Style(
									s.Dynamic(func() s.Attr {
										pct := boot.DisplayPct.Get()
										_ = boot.ShimmerPhase.Get()
										if pct < 2 {
											pct = 2
										}
										if pct > 100 {
											pct = 100
										}
										return s.Of(
											s.Width(s.Percent(pct)),
											s.Height(s.Fill),
											s.Radius(3),
											s.Background(s.Palette.Accent),
										)
									}),
								).
								Draw(func(p *ui.Painter, r ui.Rect) {
									phase := boot.ShimmerPhase.Peek()
									if r.W > 18 {
										bandW := min(r.W*0.38, float32(64))
										travel := r.W + bandW
										bandX := r.X - bandW + phase*travel
										visStart := max(r.X, bandX)
										visEnd := min(r.X+r.W, bandX+bandW)
										if visEnd > visStart+2 {
											p.Fill(ui.Rect{X: visStart, Y: r.Y, W: visEnd - visStart, H: r.H}, s.RGBA(255, 255, 255, 0.28), r.H*0.5)
										}
									}
								})
						})

					// 4 aligned stage progress pills
					ui.Dynamic(func() {
						curStage := boot.Stage.Get()
						ui.Row().Style(
							s.Width(s.Fill),
							s.Gap(6),
							s.Align(s.Center),
						).Children(func() {
							for idx := 1; idx <= 4; idx++ {
								col := s.Palette.SurfaceHover
								if idx <= curStage {
									col = s.Palette.Accent
								}
								ui.Box().Style(
									s.Grow(1),
									s.Basis(0),
									s.Height(2.5),
									s.Radius(1.25),
									s.Background(col),
								)
							}
						})
					})
				})
			})

			// Balanced bottom spacer keeping center card optically centered
			ui.Box().Style(s.Width(s.Fill), s.Height(28))
		})
	})
}
