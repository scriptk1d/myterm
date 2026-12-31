// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
)

func TestParseFastGUILaunchFlags(t *testing.T) {
	opts, ok := ParseFastGUILaunchFlags(nil)
	if !ok || opts.connectURI != "" {
		t.Fatalf("expected empty args to take fast GUI path, got ok=%v opts=%+v", ok, opts)
	}

	opts, ok = ParseFastGUILaunchFlags([]string{"--experimental", "--zoom=125%", "--workdir", "/tmp", "ssh://root@10.0.0.1:22"})
	if !ok || !opts.experimental || opts.initZoom != "125%" || opts.workDir != "/tmp" || opts.connectURI != "ssh://root@10.0.0.1:22" {
		t.Fatalf("unexpected parsed GUI flags: ok=%v opts=%+v", ok, opts)
	}

	for _, cliArgs := range [][]string{
		{"--version"},
		{"-h"},
		{"--help"},
		{"--mydesk-service"},
		{"--mydesk-uac-helper"},
		{"subcommand"},
	} {
		if _, fast := ParseFastGUILaunchFlags(cliArgs); fast {
			t.Fatalf("expected CLI args %v to bypass fast GUI path and run synchronous DispatchCLI", cliArgs)
		}
	}
}

func TestPeekBootstrapWindowHintReadsSavedVaultThemeAndLocale(t *testing.T) {
	tmpDir := t.TempDir()
	vPath := filepath.Join(tmpDir, "vault.json")
	p := vault.Payload{
		ThemeName: "GitHub Light",
		Language:  "en",
	}
	if err := vault.Save(vPath, "", p); err != nil {
		t.Fatalf("vault.Save: %v", err)
	}

	t.Setenv("MYTERM_LANG", "")
	hint := PeekBootstrapWindowHint(AppSpec{
		ID:       "myterm-test",
		Title:    "myterm",
		StoreDir: tmpDir,
	})
	if hint.ThemeName != "GitHub Light" {
		t.Fatalf("expected saved theme GitHub Light, got %q", hint.ThemeName)
	}
	if hint.Locale != "en" {
		t.Fatalf("expected saved locale en, got %q", hint.Locale)
	}
	if hint.BgHex == "" || !strings.HasPrefix(hint.BgHex, "#") {
		t.Fatalf("expected valid hex background, got %q", hint.BgHex)
	}
}

func TestProgressiveStartupSplashAnimationAndHandoff(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en", "zh-TW", "ja"} {
		for stage := StartupStageConfig; stage <= StartupStageReady; stage++ {
			lbl := StartupStageLabel(lang, stage)
			if lbl == "" {
				t.Fatalf("empty stage label for lang=%s stage=%d", lang, stage)
			}
			for _, banned := range []string{"Pure-Go", "CGO", "MyGo", "GPU", "OKLab", "SIMD", "PTY"} {
				if strings.Contains(strings.ToLower(lbl), strings.ToLower(banned)) {
					t.Fatalf("stage label %q leaked technical jargon %q", lbl, banned)
				}
			}
		}
	}

	tmpDir := t.TempDir()
	spec := AppSpec{
		ID:            "myterm-splash-test",
		Title:         "myterm",
		StoreDir:      tmpDir,
		DefaultLocale: "zh-CN",
	}
	hint := PeekBootstrapWindowHint(spec)
	boot := NewStartupBootState(hint)

	t0 := time.Now()
	tester := ui.NewTester(func() {
		RenderProgressiveShell(boot, nil)
	}, 1440, 880)
	firstSplashMount := time.Since(t0)

	if _, ok := tester.Find("正在加载工作区配置…"); !ok {
		t.Fatalf("expected Frame 1 splash stage text to be visible immediately (mounted in %v)", firstSplashMount)
	}

	boot.AdvanceStage(StartupStageSession, 82)
	for i := 0; i < 6; i++ {
		boot.StepAnimationOnUI(false)
		tester.Frame()
	}
	if boot.DisplayPct.Peek() <= 20 || boot.DisplayPct.Peek() >= 100 {
		t.Fatalf("expected smooth intermediate progress, got %.2f%%", boot.DisplayPct.Peek())
	}
	if _, ok := tester.Find("正在开启终端会话…"); !ok {
		t.Fatalf("expected updated session stage text on splash screen")
	}

	k, err := NewKernel(spec)
	if err != nil {
		t.Fatalf("NewKernel: %v", err)
	}
	defer k.Shutdown()
	k.Start()

	boot.SetBackendReady(k)
	finished := false
	for i := 0; i < 20; i++ {
		if boot.StepAnimationOnUI(true) {
			finished = true
			break
		}
		tester.Frame()
	}
	if !finished || !boot.Ready.Peek() {
		t.Fatalf("expected splash animation to reach 100%% and flip Ready=true (pct=%.2f)", boot.DisplayPct.Peek())
	}
	tester.Frame()
	if _, stillSplash := tester.Find("准备就绪，即将进入工作区…"); stillSplash {
		t.Fatalf("expected splash screen to hand off cleanly to RenderShell")
	}
}
