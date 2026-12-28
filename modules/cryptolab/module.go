// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package cryptolab provides a standalone Cryptography, Hashing, AEAD, and
// Encoding Recipe Studio module for the composable workbench kernel. Powered by
// pkg/cryptolab, it implements wb.CryptoServiceCap so sibling modules (such as
// File Browser or KeePass) can hand off payloads or compute digests without
// direct package coupling.
package cryptolab

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"golang.org/x/crypto/blake2b"

	cl "myterm/pkg/cryptolab"
	"myterm/pkg/wb"
)

const ModuleID = "cryptolab"

// Config controls startup defaults for the CryptoLab module.
type Config struct {
	AutoOpenTab  bool
	InitialInput string
}

// Option customizes a CryptoLab Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the CryptoLab Studio tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// Module implements wb.Module and wb.CryptoServiceCap.
type Module struct {
	cfg          Config
	kernel       *wb.Kernel
	searchSig    *ui.Signal[string]
	categorySig  *ui.Signal[string]
	stepsSig     *ui.Signal[[]cl.RecipeStep]
	inputSig     *ui.Signal[string]
	outputSig    *ui.Signal[string]
	metaSig      *ui.Signal[string]
	sourceLblSig *ui.Signal[string]
}

// New constructs a decoupled Cryptography Studio module.
func New(opts ...Option) *Module {
	cfg := Config{
		InitialInput: "myterm composable cryptography workbench",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	m := &Module{
		cfg:          cfg,
		searchSig:    ui.NewSignal(""),
		categorySig:  ui.NewSignal("ALL"),
		stepsSig:     ui.NewSignalFunc([]cl.RecipeStep{}, nil),
		inputSig:     ui.NewSignal(cfg.InitialInput),
		outputSig:    ui.NewSignal(""),
		metaSig:      ui.NewSignal(""),
		sourceLblSig: ui.NewSignal("Interactive Buffer"),
	}
	m.rebake()
	return m
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	m.kernel = k
	k.RegisterCatalog(cryptoCatalog())

	var savedSteps []cl.RecipeStep
	if ok, err := k.Store.LoadJSON(ModuleID, &savedSteps); err == nil && ok && len(savedSteps) > 0 {
		m.stepsSig.Set(savedSteps)
		m.rebake()
	}

	wb.Provide[wb.CryptoServiceCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "cryptolab.open_studio",
		ModuleID:      ModuleID,
		TitleKey:      "crypto.launcher_title",
		FallbackTitle: "CryptoLab",
		DescKey:       "crypto.launcher_desc",
		FallbackDesc:  "Chain hashes, AEAD ciphers, KDFs, signatures, and binary encodings.",
		Badge:         "CRYPTO",
		AccentHex:     "#A855F7",
		Order:         40,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "cryptolab.open",
		ModuleID:      ModuleID,
		TitleKey:      "crypto.cmd_open",
		FallbackTitle: "Open CryptoLab Recipe Studio",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenStudio(kern)
			}
		},
	})

	return nil
}

// OpenStudio focuses or mounts the CryptoLab workspace tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("cryptolab.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "cryptolab-main",
		Kind:      "cryptolab.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("crypto.launcher_title", "CryptoLab")),
		Badge:     "CRYPTO",
		AccentHex: "#A855F7",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// AddStep appends an operation by ID with its default parameters and re-bakes.
func (m *Module) AddStep(k *wb.Kernel, opID string) bool {
	spec, ok := cl.LookupOp(opID)
	if !ok {
		return false
	}
	params := make(map[string]string, len(spec.Params))
	for _, p := range spec.Params {
		params[p.Key] = p.Default
	}
	id := opID
	if k != nil {
		id = k.NextID("step")
	}
	next := append([]cl.RecipeStep(nil), m.stepsSig.Peek()...)
	next = append(next, cl.RecipeStep{
		ID:     id,
		OpID:   spec.ID,
		Params: params,
	})
	m.stepsSig.Set(next)
	if k != nil {
		_ = k.Store.SaveJSON(ModuleID, next)
	}
	m.rebake()
	return true
}

// OutputText returns the current baked output string.
func (m *Module) OutputText() string {
	return m.outputSig.Peek()
}

func (m *Module) rebake() {
	inBytes := []byte(m.inputSig.Peek())
	steps := m.stepsSig.Peek()
	res, err := cl.Bake(context.Background(), inBytes, steps)
	if err != nil {
		m.outputSig.Set("ERROR: " + err.Error())
		m.metaSig.Set(fmt.Sprintf("Input: %d B | Recipe failed", len(inBytes)))
		return
	}
	if res.IsUTF8 {
		m.outputSig.Set(string(res.Output))
	} else {
		m.outputSig.Set(res.HexPreview)
	}
	m.metaSig.Set(fmt.Sprintf("In: %d B -> Out: %d B | Entropy: %.2f bits/B | %d us",
		len(inBytes), len(res.Output), res.EntropyBitsPerByte, res.TotalMicros))
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		wb.SectionHeader(func() string {
			return k.T("crypto.launcher_title", "CryptoLab") + " — " + m.sourceLblSig.Get()
		}, func() {
			for _, preset := range cl.BuiltinPresets() {
				pr := preset
				if len(pr.Steps) == 0 {
					continue
				}
				wb.CompactButton(pr.Name, false, func() {
					m.stepsSig.Set(append([]cl.RecipeStep(nil), pr.Steps...))
					if pr.SampleInput != "" && m.inputSig.Peek() == "" {
						m.inputSig.Set(pr.SampleInput)
					}
					m.rebake()
				})
				break
			}
			wb.CompactButton(func() string { return k.T("crypto.invert", "Invert") }, false, func() {
				if inv, ok := cl.InvertRecipe(m.stepsSig.Peek()); ok {
					m.inputSig.Set(m.outputSig.Peek())
					m.stepsSig.Set(inv)
					m.rebake()
				}
			})
			wb.CompactButton(func() string { return k.T("crypto.clear", "Clear Recipe") }, false, func() {
				m.stepsSig.Set([]cl.RecipeStep{})
				_ = k.Store.SaveJSON(ModuleID, []cl.RecipeStep{})
				m.rebake()
			})
			wb.PrimaryButton("Bake", func() {
				m.rebake()
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			// Column 1: Operations Catalog
			ui.Column().Style(
				s.Width(260),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(6), s.Shrink(0)).Children(func() {
					wb.FullWidthInput(m.searchSig, k.TP("crypto.search_ops", "Search operations..."))
					ui.Dynamic(func() {
						curCat := m.categorySig.Get()
						ui.Row().Style(s.Gap(4), s.Wrap(true)).Children(func() {
							wb.CompactButton("ALL", curCat == "ALL", func() { m.categorySig.Set("ALL") })
							for _, cat := range cl.Categories() {
								cid := string(cat.ID)
								if cid == "favorites" {
									continue
								}
								wb.CompactButton(cid, curCat == cid, func() { m.categorySig.Set(cid) })
							}
						})
					})
				})

				ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Padding(8), s.Gap(5)).Children(func() {
						ui.Dynamic(func() {
							q := strings.ToLower(strings.TrimSpace(m.searchSig.Get()))
							cat := m.categorySig.Get()
							for _, op := range cl.Catalog() {
								spec := op
								if cat != "ALL" && string(spec.Category) != cat {
									continue
								}
								if q != "" && !strings.Contains(strings.ToLower(spec.Name), q) && !strings.Contains(strings.ToLower(spec.ID), q) {
									continue
								}
								ui.Row().Style(
									s.Width(s.Fill),
									s.Padding(6, 8),
									s.Radius(4),
									s.Align(s.Center),
									s.Justify(s.SpaceBetween),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Hover(s.BorderColor(s.Palette.Accent)),
									s.Cursor(s.CursorPointer),
								).OnClick(func() {
									m.AddStep(k, spec.ID)
								}).Children(func() {
									ui.Text(spec.Name).Style(s.FontSize(11.5), s.SingleLine(true))
									ui.Text("+").Style(s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
								})
							}
						})
					})
				})
			})

			// Column 2: Active Recipe Pipeline
			ui.Column().Style(
				s.Width(280),
				s.Height(s.Fill),
				s.BorderWidth(0, 1, 0, 0),
				s.BorderColor(s.Palette.Border),
				s.Shrink(0),
			).Children(func() {
				ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					ui.Column().Style(s.Width(s.Fill), s.Padding(10), s.Gap(8)).Children(func() {
						ui.Dynamic(func() {
							steps := m.stepsSig.Get()
							if len(steps) == 0 {
								ui.Text(k.T("crypto.empty_recipe", "Click any operation on the left to build a pipeline.")).Style(
									s.FontSize(11.5),
									s.TextColor(s.Palette.TextMuted),
								)
								return
							}
							for idx, step := range steps {
								stIdx := idx
								st := step
								spec, _ := cl.LookupOp(st.OpID)
								ui.Column().Style(
									s.Width(s.Fill),
									s.Padding(8, 10),
									s.Gap(6),
									s.Radius(4),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.BorderStrong),
								).Children(func() {
									ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
										ui.Text(fmt.Sprintf("%d. %s", stIdx+1, spec.Name)).Style(
											s.FontSize(11.5),
											s.FontWeight(s.Semibold),
											s.SingleLine(true),
										)
										wb.CompactButton("x", false, func() {
											cur := append([]cl.RecipeStep(nil), m.stepsSig.Peek()...)
											if stIdx < len(cur) {
												cur = append(cur[:stIdx], cur[stIdx+1:]...)
												m.stepsSig.Set(cur)
												_ = k.Store.SaveJSON(ModuleID, cur)
												m.rebake()
											}
										})
									})
									for _, pSpec := range spec.Params {
										ps := pSpec
										if !ps.VisibleFor(st.Params) {
											continue
										}
										valSig := ui.NewSignal(st.Params[ps.Key])
										ui.Effect(func() {
											v := valSig.Get()
											cur := m.stepsSig.Peek()
											if stIdx < len(cur) && cur[stIdx].Params[ps.Key] != v {
												cur[stIdx].Params[ps.Key] = v
												m.rebake()
											}
										})
										wb.FullWidthInput(valSig, ps.Label)
									}
								})
							}
						})
					})
				})
			})

			// Column 3: Input & Output Buffers
			ui.Column().Style(s.Width(0), s.Grow(1), s.Height(s.Fill), s.Padding(12), s.Gap(10)).Children(func() {
				ui.Effect(func() {
					_ = m.inputSig.Get()
					m.rebake()
				})
				ui.Text("Input").Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
				ui.TextArea(m.inputSig).Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.Padding(8),
					s.Radius(4),
					s.Font("monospace"),
					s.FontSize(11.5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.TextColor(s.Palette.Text),
				)

				ui.Row().Style(s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
					ui.Text("Output").Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
					ui.Row().Style(s.Align(s.Center), s.Gap(8)).Children(func() {
						ui.Text(func() string { return m.metaSig.Get() }).Style(
							s.Font("monospace"),
							s.FontSize(10.5),
							s.TextColor(s.Palette.TextMuted),
						)
						wb.CompactButton("Copy Output", false, func() {
							if ctx := ui.Current(); ctx != nil {
								ctx.WriteClipboard(m.outputSig.Peek())
							}
							k.SetStatus("[CryptoLab] Copied output")
						})
					})
				})

				ui.TextArea(m.outputSig).Style(
					s.Width(s.Fill),
					s.Height(0),
					s.Grow(1),
					s.Padding(8),
					s.Radius(4),
					s.Font("monospace"),
					s.FontSize(11.5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.BorderStrong),
					s.TextColor(s.Palette.Text),
				)
			})
		})
	})
}

// --- wb.CryptoServiceCap implementation ---

func (m *Module) OpenPayloadInStudio(k *wb.Kernel, sourceLabel string, payload []byte, initialOpID string) {
	if sourceLabel != "" {
		m.sourceLblSig.Set(sourceLabel)
	}
	m.inputSig.Set(string(payload))
	if initialOpID != "" {
		if spec, ok := cl.LookupOp(initialOpID); ok {
			params := make(map[string]string, len(spec.Params))
			for _, p := range spec.Params {
				params[p.Key] = p.Default
			}
			m.stepsSig.Set([]cl.RecipeStep{{ID: k.NextID("step"), OpID: spec.ID, Params: params}})
		}
	}
	m.rebake()
	m.OpenStudio(k)
}

func (m *Module) ComputeDigestHex(alg string, payload []byte) (string, error) {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "sha256", "sha-256":
		sum := sha256.Sum256(payload)
		return hex.EncodeToString(sum[:]), nil
	case "sha512", "sha-512":
		sum := sha512.Sum512(payload)
		return hex.EncodeToString(sum[:]), nil
	case "blake2b", "blake2b-256":
		sum := blake2b.Sum256(payload)
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("cryptolab: unsupported quick digest %q", alg)
	}
}

func cryptoCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"crypto.launcher_title": "CryptoLab",
			"crypto.launcher_desc":  "Chain hashes, AEAD ciphers, KDFs, signatures, and binary encodings.",
			"crypto.cmd_open":       "Open CryptoLab Recipe Studio",
			"crypto.search_ops":     "Search operations...",
			"crypto.invert":         "Invert",
			"crypto.clear":          "Clear Recipe",
			"crypto.empty_recipe":   "Click any operation on the left to build a pipeline.",
		},
		"zh-CN": {
			"crypto.launcher_title": "密码学工坊",
			"crypto.launcher_desc":  "可视化编排哈希、对称加密 AEAD、密钥派生、签名验签与编码流水线。",
			"crypto.cmd_open":       "打开密码学流水线工坊",
			"crypto.search_ops":     "搜索算法与编码算子...",
			"crypto.invert":         "逆向流水线",
			"crypto.clear":          "清空配方",
			"crypto.empty_recipe":   "点击左侧任意算法算子，按序串联你的密码学处理流水线。",
		},
		"zh-TW": {
			"crypto.launcher_title": "密碼學工坊",
			"crypto.launcher_desc":  "串聯雜湊、AEAD 對稱加密、金鑰衍生與編碼流水線。",
			"crypto.cmd_open":       "開啟密碼學工坊",
			"crypto.search_ops":     "搜尋演算法算子...",
			"crypto.invert":         "逆向配方",
			"crypto.clear":          "清除配方",
			"crypto.empty_recipe":   "點擊左側演算法算子以建立處理管線。",
		},
		"ja": {
			"crypto.launcher_title": "暗号ラボ",
			"crypto.launcher_desc":  "ハッシュ、AEAD暗号、KDF、エンコードパイプラインを実行します。",
			"crypto.cmd_open":       "暗号ラボを開く",
			"crypto.search_ops":     "オペレーション検索...",
			"crypto.invert":         "逆変換",
			"crypto.clear":          "クリア",
			"crypto.empty_recipe":   "左側の操作をクリックしてレシピを構築します。",
		},
	}
}
