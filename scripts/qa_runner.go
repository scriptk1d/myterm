//go:build ignore

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file qa_runner.go
 * @brief Repository-wide non-stopping (Continue-on-Failure) full-report QA & CI/CD runner.
 *        Supports two modes:
 *          - `-mode=full` (default): 9-stage verification including C11 relay tests, external dependency
 *            contract suite, core `-race` suite, headless multi-locale GUI suite (reusing prebuilt
 *            `windows/amd64` executable via `MYTERM_PREBUILT_WIN_EXE`), fuzz smoke, benchmarks,
 *            `>= 80.0%` core statement coverage gate with per-package breakdown, and zero-CGO
 *            multi-OS/CPU cross-builds (`-cross-tier=smoke` or `-cross-tier=all`).
 *          - `-mode=deps`: fast 4-stage Dependency Upgrade Bot gate (`go mod verify`, `go vet ./...`,
 *            `-race` external dependency contracts, fuzz smoke, and 4-target zero-CGO cross-compile).
 */
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"myterm/pkg/qatrace"
	"myterm/pkg/sysfallback"
)

type buildTarget struct {
	goos   string
	goarch string
	ext    string
}

var coreCoveragePackages = []string{
	"./pkg/wireguard",
	"./pkg/updater",
	"./pkg/rsync",
	"./pkg/rsyncctl",
	"./pkg/libvirt",
	"./pkg/qatrace",
	"./pkg/vault",
	"./pkg/dataprotect",
	"./pkg/expectrule",
	"./pkg/knownhosts",
	"./pkg/cmdblock",
	"./pkg/asciicast",
	"./pkg/snippetsec",
}

func main() {
	outDir := flag.String("out", "qa-artifacts", "Directory to write qa-report.json, qa-report.md, logs, benchmarks, and coverage")
	mode := flag.String("mode", "full", "Pipeline mode: full (9-stage QA) or deps (fast dependency upgrade bot verification)")
	skipCross := flag.Bool("skip-cross", false, "Mark cross-architecture binary matrix stage as SKIPPED")
	crossTier := flag.String("cross-tier", "smoke", "Cross-build matrix tier for full mode: smoke (core 5 agents + 3 OSes) or all (17 agents + 10 OS/arch targets)")
	minCovPct := flag.Float64("min-core-coverage", 82.0, "Minimum aggregate statement coverage (%) across the 13 core audited packages")
	minPkgCovPct := flag.Float64("min-pkg-coverage", 70.0, "Minimum per-package statement coverage (%) across each of the 13 core audited packages")
	flag.Parse()

	normMode := strings.ToLower(strings.TrimSpace(*mode))
	if normMode != "full" && normMode != "deps" {
		fmt.Fprintf(os.Stderr, "qa_runner: invalid -mode %q (expected full or deps)\n", *mode)
		os.Exit(2)
	}
	normCrossTier := strings.ToLower(strings.TrimSpace(*crossTier))
	if normCrossTier != "smoke" && normCrossTier != "all" {
		fmt.Fprintf(os.Stderr, "qa_runner: invalid -cross-tier %q (expected smoke or all)\n", *crossTier)
		os.Exit(2)
	}

	repoRoot, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "qa_runner: getwd error: %v\n", err)
		os.Exit(2)
	}
	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		absOut = *outDir
	}

	rootCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	baseEnv := withEnv(os.Environ(), "XDG_CONFIG_HOME", "")
	zeroCGOEnv := withEnv(baseEnv, "CGO_ENABLED", "0")
	raceEnv := withEnv(os.Environ(), "CGO_ENABLED", "1")

	var stages []qatrace.StageSpec
	if normMode == "deps" {
		stages = buildDepsStages(repoRoot, absOut, zeroCGOEnv, raceEnv)
	} else {
		stages = buildFullStages(repoRoot, absOut, zeroCGOEnv, raceEnv, *skipCross, normCrossTier, *minCovPct, *minPkgCovPct)
	}

	orch := &qatrace.Orchestrator{
		OutDir: absOut,
		Stages: stages,
	}

	rep, runErr := orch.Run(rootCtx)
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "qa_runner orchestration error: %v\n", runErr)
		os.Exit(2)
	}

	fmt.Printf("\n====================================================================\n")
	fmt.Printf("Pipeline Mode           -> %s\n", normMode)
	fmt.Printf("Full QA Report Archived -> %s\n", filepath.Join(absOut, "qa-report.md"))
	fmt.Printf("JSON Traceability       -> %s\n", filepath.Join(absOut, "qa-report.json"))
	fmt.Printf("Overall Verdict         -> %s (ReleaseGatePass=%v)\n", rep.OverallStatus, rep.ReleaseGatePass)
	fmt.Printf("Stages: PASS=%d FAIL=%d ERR=%d TIMEOUT=%d SKIP=%d NOT_RUN=%d\n",
		rep.StageCounts.Passed, rep.StageCounts.Failed, rep.StageCounts.Error,
		rep.StageCounts.Timeout, rep.StageCounts.Skipped, rep.StageCounts.NotRun)
	fmt.Printf("Cases : PASS=%d FAIL=%d ERR=%d TIMEOUT=%d SKIP=%d NOT_RUN=%d\n",
		rep.CaseCounts.Passed, rep.CaseCounts.Failed, rep.CaseCounts.Error,
		rep.CaseCounts.Timeout, rep.CaseCounts.Skipped, rep.CaseCounts.NotRun)
	if rep.CoveragePct > 0 {
		fmt.Printf("Core Coverage           -> %.1f%%\n", rep.CoveragePct)
	}
	fmt.Printf("====================================================================\n")

	if !rep.ReleaseGatePass {
		os.Exit(1)
	}
}

func buildDepsStages(repoRoot, absOut string, zeroCGOEnv, raceEnv []string) []qatrace.StageSpec {
	return []qatrace.StageSpec{
		{
			ID:      "01_dep_static_and_vet",
			Title:   "Dependency Integrity (go mod verify), Zero-CGO go vet, Version Sync & 0-CJK Check",
			Timeout: 4 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				var cases []qatrace.CaseRecord

				tMod := time.Now()
				modOut, modErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "mod", "verify")
				logBuf.WriteString("=== go mod verify ===\n" + modOut + "\n")
				cases = append(cases, makeCase("go_mod_verify", tMod, modOut, modErr))

				cases = append(cases, runStaticHygieneCases(ctx, repoRoot, absOut, zeroCGOEnv, logBuf)...)
				return summarizeCaseSlice(cases)
			},
		},
		{
			ID:      "02_external_dep_contracts_race",
			Title:   "External Dependency Contract & Concurrency Safety Suite (-race)",
			Timeout: 4 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				return qatrace.RunGoTestJSON(ctx, repoRoot, raceEnv, []string{"-race", "-count=1", "-timeout=180s", "./pkg/depcontract/..."}, logBuf)
			},
		},
		{
			ID:      "03_dep_fuzz_smoke",
			Title:   "Dependency Parser & Codec Fuzz Smoke (Compression, Text Encoding, WireGuard Conf)",
			Timeout: 3 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				targets := []struct {
					pkg  string
					fuzz string
				}{
					{"./pkg/depcontract", "FuzzDepContractCompression"},
					{"./pkg/depcontract", "FuzzDepContractTextEncoding"},
					{"./pkg/wireguard", "FuzzWireGuardParseClientConf"},
				}
				return runFuzzTargets(ctx, repoRoot, zeroCGOEnv, targets, logBuf)
			},
		},
		{
			ID:      "04_dep_multi_os_compile_gate",
			Title:   "Zero-CGO 4-Target Compile Gate (linux/amd64, linux/arm64, windows/amd64, darwin/arm64)",
			Timeout: 6 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				targets := []buildTarget{
					{"linux", "amd64", ""},
					{"linux", "arm64", ""},
					{"windows", "amd64", ".exe"},
					{"darwin", "arm64", ""},
				}
				binOut := filepath.Join(stageOut, "bins")
				_ = os.MkdirAll(binOut, 0o755)
				return runCrossBuilds(ctx, repoRoot, zeroCGOEnv, binOut, targets, "", logBuf)
			},
		},
	}
}

func buildFullStages(
	repoRoot, absOut string,
	zeroCGOEnv, raceEnv []string,
	skipCross bool,
	crossTier string,
	minCovPct, minPkgCovPct float64,
) []qatrace.StageSpec {
	prebuiltWinExe := filepath.Join(absOut, "prebuilt-bins", "myterm-windows-amd64.exe")
	var prebuiltWinMu sync.Mutex
	prebuiltWinReady := false

	return []qatrace.StageSpec{
		// Stage 1: Static Analysis, Repository Hygiene & Version Invariance
		{
			ID:      "01_static_and_hygiene",
			Title:   "Zero-CGO Static Analysis (go vet), Dual License, 0-CJK Comments & Version Invariance",
			Timeout: 4 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				cases := runStaticHygieneCases(ctx, repoRoot, absOut, zeroCGOEnv, logBuf)
				return summarizeCaseSlice(cases)
			},
		},

		// Stage 2: Standalone C11 Relay & Host Test Suite
		{
			ID:      "02_c11_relay_suite",
			Title:   "Standalone C11 mydeskd Relay & Host Protocol Suite",
			Timeout: 3 * time.Minute,
			Prerequisite: func() (bool, string) {
				if _, err := os.Stat(filepath.Join(repoRoot, "mydesk-c", "Makefile")); err != nil {
					return false, "mydesk-c/Makefile not present"
				}
				if _, err := exec.LookPath("make"); err != nil {
					return false, "make executable not installed on host"
				}
				if _, err := exec.LookPath("cc"); err != nil {
					if _, gErr := exec.LookPath("gcc"); gErr != nil {
						if _, cErr := exec.LookPath("clang"); cErr != nil {
							return false, "no C11 compiler (cc/gcc/clang) installed on host"
						}
					}
				}
				return true, ""
			},
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				t0 := time.Now()
				cBuildDir := filepath.Join(stageOut, "c11-build")
				out, err := runCmd(ctx, repoRoot, os.Environ(), "make", "-C", "mydesk-c", "BUILD_DIR="+cBuildDir, "test")
				logBuf.WriteString(out)
				st := qatrace.StatusPassed
				why := ""
				if err != nil {
					st = qatrace.StatusFailed
					why = firstLine(out, err.Error())
				}
				return []qatrace.CaseRecord{{
					Package:    "mydesk-c",
					Name:       "C11_Relay_And_Host_Suite",
					Status:     st,
					DurationMs: time.Since(t0).Milliseconds(),
					Reason:     why,
				}}, st, why
			},
		},

		// Stage 3: Isolated External Dependency Contract Suite (-race)
		{
			ID:      "03_external_dep_contracts",
			Title:   "External Dependency Contract & Runtime Compatibility Suite (-race)",
			Timeout: 4 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				return qatrace.RunGoTestJSON(ctx, repoRoot, raceEnv, []string{"-race", "-count=1", "-timeout=180s", "./pkg/depcontract/..."}, logBuf)
			},
		},

		// Stage 4: Core & Protocol Race-Detector Unit/Integration Suite (excludes pkg/depcontract to avoid duplicate run)
		{
			ID:      "04_core_pkg_race_suite",
			Title:   "Core & Protocol Packages Unit + Concurrency Race Suite (-race)",
			Timeout: 8 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				listOut, listErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "list", ".", "./pkg/...")
				if listErr != nil {
					return qatrace.RunGoTestJSON(ctx, repoRoot, raceEnv, []string{"-race", "-count=1", "-timeout=300s", ".", "./pkg/..."}, logBuf)
				}
				args := []string{"-race", "-count=1", "-timeout=300s"}
				for _, ln := range strings.Split(listOut, "\n") {
					pkg := strings.TrimSpace(ln)
					if pkg == "" || pkg == "myterm/pkg/depcontract" || strings.HasPrefix(pkg, "myterm/pkg/depcontract/") || pkg == "myterm/pkg/workbench" || strings.HasPrefix(pkg, "myterm/pkg/workbench/") {
						continue
					}
					args = append(args, pkg)
				}
				cases, st, why := qatrace.RunGoTestJSON(ctx, repoRoot, raceEnv, args, logBuf)
				wbCases, wbSt, wbWhy := qatrace.RunGoTestJSON(
					ctx,
					repoRoot,
					raceEnv,
					[]string{
						"-race", "-count=1", "-timeout=240s",
						"-run", "TestPhase69|TestPhase87|TestPhase89_W3|TestTopologyFullRootViewUnifiedEntryAndNoCrash|TestPhase92",
						"./pkg/workbench",
					},
					logBuf,
				)
				cases = append(cases, wbCases...)
				if st == qatrace.StatusPassed && wbSt != qatrace.StatusPassed {
					st = wbSt
					why = wbWhy
				}
				return cases, st, why
			},
		},

		// Stage 5: Workbench Headless GUI Integration Suite (prebuilds windows/amd64 .exe once and shares via env)
		{
			ID:      "05_workbench_gui_suite",
			Title:   "Workbench Multi-Locale Headless GUI & Protocol Integration Suite",
			Timeout: 12 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				guiEnv := zeroCGOEnv
				if !skipCross {
					_ = os.MkdirAll(filepath.Dir(prebuiltWinExe), 0o755)
					winEnv := withEnv(withEnv(zeroCGOEnv, "GOOS", "windows"), "GOARCH", "amd64")
					bOut, bErr := runCmd(ctx, repoRoot, winEnv, "go", "build", "-trimpath", "-tags", "mygo_noinspector", "-ldflags=-s -w", "-o", prebuiltWinExe, ".")
					logBuf.WriteString("=== prebuild windows/amd64 for reuse ===\n" + bOut + "\n")
					if bErr == nil {
						prebuiltWinMu.Lock()
						prebuiltWinReady = true
						prebuiltWinMu.Unlock()
						guiEnv = withEnv(guiEnv, "MYTERM_PREBUILT_WIN_EXE", prebuiltWinExe)
					}
				}
				return qatrace.RunGoTestJSON(ctx, repoRoot, guiEnv, []string{"-count=1", "-timeout=600s", "./pkg/workbench/...", "./modules/..."}, logBuf)
			},
		},

		// Stage 6: Adversarial Security, Integer-Overflow & Fuzz Smoke Suite
		{
			ID:      "06_security_and_fuzz_suite",
			Title:   "Adversarial Wire-Frame Overflow, Path-Traversal & 25-Target Fuzz Smoke Verification",
			Timeout: 6 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				fuzzTargets := []struct {
					pkg  string
					fuzz string
				}{
					{"./pkg/rsync", "FuzzRsyncSafeJoinTraversalGuard"},
					{"./pkg/rsync", "FuzzRsyncDeltaRoundTrip"},
					{"./pkg/rsync", "FuzzRsyncMuxAndHandshakeWire"},
					{"./pkg/rsyncctl", "FuzzParseRsyncProgress"},
					{"./pkg/libvirt", "FuzzLibvirtSentinelStreamRelay"},
					{"./pkg/libvirt", "FuzzLibvirtXDRFrameDecode"},
					{"./pkg/libvirt", "FuzzParseDomainXMLP88"},
					{"./pkg/remotedesk", "FuzzVNCRFBReadLoopBoundary"},
					{"./pkg/wireguard", "FuzzWireGuardParseClientConf"},
					{"./pkg/wireguard", "FuzzAllocateNextTenantIP"},
					{"./pkg/mydesk", "FuzzMRLYRelayServerRawConn"},
					{"./pkg/mydesk", "FuzzMUDPWirePacket"},
					{"./pkg/mydesk", "FuzzNormalizeRelayAddr"},
					{"./pkg/relay", "FuzzChainServiceAutoListenerWire"},
					{"./pkg/httpfileshare", "FuzzHTTPFileShareRequestPath"},
					{"./pkg/updater", "FuzzCompareVersions"},
					{"./pkg/updater", "FuzzParseSHA256Sums"},
					{"./pkg/dataprotect", "FuzzRedactSensitiveBytes"},
					{"./pkg/snippetsec", "FuzzAuditSnippetBundle"},
					{"./pkg/knownhosts", "FuzzParseKnownHosts"},
					{"./pkg/cmdblock", "FuzzCmdBlockStream"},
					{"./pkg/asciicast", "FuzzParseAsciicast"},
					{"./pkg/expectrule", "FuzzExpectEngineFeed"},
					{"./pkg/depcontract", "FuzzDepContractCompression"},
					{"./pkg/depcontract", "FuzzDepContractTextEncoding"},
				}
				return runFuzzTargets(ctx, repoRoot, zeroCGOEnv, fuzzTargets, logBuf)
			},
		},

		// Stage 7: Performance Benchmarks
		{
			ID:      "07_performance_benchmarks",
			Title:   "Protocol Throughput & Delta-Sync Performance Benchmarks",
			Timeout: 4 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				t0 := time.Now()
				out, err := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "test", "-run=^$", "-bench=.", "-benchmem", "-benchtime=100ms", "./pkg/rsync", "./pkg/libvirt")
				logBuf.WriteString(out)
				_ = os.WriteFile(filepath.Join(stageOut, "benchmarks.txt"), []byte(out), 0o644)

				var cases []qatrace.CaseRecord
				benchRe := regexp.MustCompile(`^(Benchmark\S+)\s+(\d+)\s+([0-9.]+\s+ns/op.*)$`)
				sc := bufio.NewScanner(strings.NewReader(out))
				for sc.Scan() {
					ln := strings.TrimSpace(sc.Text())
					if m := benchRe.FindStringSubmatch(ln); len(m) == 4 {
						cases = append(cases, qatrace.CaseRecord{
							Name:       m[1],
							Status:     qatrace.StatusPassed,
							DurationMs: time.Since(t0).Milliseconds(),
							Metric:     strings.TrimSpace(m[3]),
						})
					}
				}
				if err != nil {
					cases = append(cases, qatrace.CaseRecord{
						Name:       "benchmark_runner",
						Status:     qatrace.StatusFailed,
						DurationMs: time.Since(t0).Milliseconds(),
						Reason:     firstLine(out, err.Error()),
					})
				}
				return summarizeCaseSlice(cases)
			},
		},

		// Stage 8: Statement Coverage Gate (13 core packages, aggregate >= 80.0%, per-package floor >= 70.0%)
		{
			ID:      "08_coverage_gate",
			Title:   fmt.Sprintf("Core Protocol & Security Statement Coverage Gate (aggregate >= %.1f%%, per-pkg >= %.1f%%)", minCovPct, minPkgCovPct),
			Timeout: 6 * time.Minute,
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				t0 := time.Now()
				covProfile := filepath.Join(stageOut, "coverage.out")
				args := append([]string{"test", "-count=1", "-covermode=atomic", "-coverprofile=" + covProfile}, coreCoveragePackages...)
				out, err := runCmd(ctx, repoRoot, zeroCGOEnv, "go", args...)
				logBuf.WriteString(out + "\n")
				if err != nil {
					return []qatrace.CaseRecord{{
						Name:       "core_coverage_collection",
						Status:     qatrace.StatusFailed,
						DurationMs: time.Since(t0).Milliseconds(),
						Reason:     firstLine(out, err.Error()),
					}}, qatrace.StatusFailed, firstLine(out, err.Error())
				}

				funcOut, fErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "tool", "cover", "-func="+covProfile)
				logBuf.WriteString("\n=== go tool cover -func ===\n" + funcOut)
				_ = os.WriteFile(filepath.Join(stageOut, "coverage_func.txt"), []byte(funcOut), 0o644)
				if fErr != nil {
					return nil, qatrace.StatusError, fErr.Error()
				}

				totalPct := parseTotalCoveragePct(funcOut)
				_ = os.WriteFile(filepath.Join(stageOut, "total_coverage_pct.txt"), []byte(fmt.Sprintf("%.2f\n", totalPct)), 0o644)

				pkgCov := parsePerPackageCoverage(out)
				var pkgLines []string
				var pkgKeys []string
				for k := range pkgCov {
					pkgKeys = append(pkgKeys, k)
				}
				sort.Strings(pkgKeys)

				var cases []qatrace.CaseRecord
				aggSt := qatrace.StatusPassed
				aggWhy := ""
				if totalPct < minCovPct {
					aggSt = qatrace.StatusFailed
					aggWhy = fmt.Sprintf("core statement coverage %.1f%% is below minimum threshold %.1f%%", totalPct, minCovPct)
				}
				cases = append(cases, qatrace.CaseRecord{
					Name:       "core_statement_coverage_gate",
					Status:     aggSt,
					DurationMs: time.Since(t0).Milliseconds(),
					Metric:     fmt.Sprintf("%.1f%% (threshold >= %.1f%%)", totalPct, minCovPct),
					Reason:     aggWhy,
				})

				for _, pkg := range pkgKeys {
					pct := pkgCov[pkg]
					pkgLines = append(pkgLines, fmt.Sprintf("%-30s %.1f%%", pkg, pct))
					st := qatrace.StatusPassed
					why := ""
					if pct < minPkgCovPct {
						st = qatrace.StatusFailed
						why = fmt.Sprintf("%s coverage %.1f%% < per-package floor %.1f%%", pkg, pct, minPkgCovPct)
					}
					cases = append(cases, qatrace.CaseRecord{
						Package:    pkg,
						Name:       "pkg_coverage_" + filepath.Base(pkg),
						Status:     st,
						DurationMs: 0,
						Metric:     fmt.Sprintf("%.1f%% (floor >= %.1f%%)", pct, minPkgCovPct),
						Reason:     why,
					})
				}
				_ = os.WriteFile(filepath.Join(stageOut, "coverage_by_pkg.txt"), []byte(strings.Join(pkgLines, "\n")+"\n"), 0o644)
				logBuf.WriteString("\n=== per-package coverage ===\n" + strings.Join(pkgLines, "\n") + "\n")

				return summarizeCaseSlice(cases)
			},
		},

		// Stage 9: Zero-CGO Multi-OS / Multi-Arch Cross-Compilation Verification
		{
			ID:      "09_zero_cgo_cross_builds",
			Title:   fmt.Sprintf("Zero-CGO Fileless Agents + Multi-OS/Arch Cross-Build Verification (tier=%s)", crossTier),
			Timeout: 15 * time.Minute,
			Prerequisite: func() (bool, string) {
				if skipCross {
					return false, "skipped via -skip-cross flag"
				}
				return true, ""
			},
			Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
				var cases []qatrace.CaseRecord
				binOut := filepath.Join(stageOut, "bins")
				_ = os.MkdirAll(binOut, 0o755)

				agentTier := "core"
				agentCaseName := "fileless_agents_core_5arch"
				if crossTier == "all" {
					agentTier = "all"
					agentCaseName = "fileless_agents_all_17arch"
				}

				tAgent := time.Now()
				agOut, agErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "run", "./scripts/build_agents.go", "-tier", agentTier, "-out", filepath.Join(binOut, "agents"))
				logBuf.WriteString(fmt.Sprintf("=== build_agents.go -tier %s ===\n%s\n", agentTier, agOut))
				cases = append(cases, makeCase(agentCaseName, tAgent, agOut, agErr))

				var targets []buildTarget
				if crossTier == "all" {
					targets = []buildTarget{
						{"linux", "amd64", ""},
						{"linux", "arm64", ""},
						{"linux", "riscv64", ""},
						{"linux", "loong64", ""},
						{"linux", "386", ""},
						{"windows", "amd64", ".exe"},
						{"windows", "arm64", ".exe"},
						{"windows", "386", ".exe"},
						{"darwin", "amd64", ""},
						{"darwin", "arm64", ""},
					}
				} else {
					targets = []buildTarget{
						{"linux", "amd64", ""},
						{"windows", "amd64", ".exe"},
						{"darwin", "arm64", ""},
					}
				}

				prebuiltWinMu.Lock()
				reuseWin := ""
				if prebuiltWinReady {
					reuseWin = prebuiltWinExe
				}
				prebuiltWinMu.Unlock()

				buildCases, _, _ := runCrossBuilds(ctx, repoRoot, zeroCGOEnv, binOut, targets, reuseWin, logBuf)
				cases = append(cases, buildCases...)
				return summarizeCaseSlice(cases)
			},
		},
	}
}

func runStaticHygieneCases(ctx context.Context, repoRoot, absOut string, zeroCGOEnv []string, logBuf *bytes.Buffer) []qatrace.CaseRecord {
	var cases []qatrace.CaseRecord

	t0 := time.Now()
	vetOut, vetErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "vet", "./...")
	logBuf.WriteString("=== go vet ./... ===\n" + vetOut + "\n")
	cases = append(cases, makeCase("go_vet_zero_cgo", t0, vetOut, vetErr))

	t1 := time.Now()
	verErr := checkVersionSync(repoRoot)
	if verErr != nil {
		logBuf.WriteString("version check failed: " + verErr.Error() + "\n")
		cases = append(cases, qatrace.CaseRecord{
			Name:       "version_sync_invariance",
			Status:     qatrace.StatusFailed,
			DurationMs: time.Since(t1).Milliseconds(),
			Reason:     verErr.Error(),
		})
	} else {
		cases = append(cases, qatrace.CaseRecord{
			Name:       "version_sync_invariance",
			Status:     qatrace.StatusPassed,
			DurationMs: time.Since(t1).Milliseconds(),
		})
	}

	t2 := time.Now()
	cjkViolations := scanCJKInGoCommentsAndYAML(repoRoot, absOut)
	if len(cjkViolations) > 0 {
		logBuf.WriteString("CJK comment/YAML violations:\n" + strings.Join(cjkViolations, "\n") + "\n")
		cases = append(cases, qatrace.CaseRecord{
			Name:       "zero_cjk_in_comments_and_yaml",
			Status:     qatrace.StatusFailed,
			DurationMs: time.Since(t2).Milliseconds(),
			Reason:     cjkViolations[0],
		})
	} else {
		cases = append(cases, qatrace.CaseRecord{
			Name:       "zero_cjk_in_comments_and_yaml",
			Status:     qatrace.StatusPassed,
			DurationMs: time.Since(t2).Milliseconds(),
		})
	}

	t3 := time.Now()
	mygoImportViolations := scanDirectMyGoImports(repoRoot)
	if len(mygoImportViolations) > 0 {
		logBuf.WriteString("Direct mygo import violations:\n" + strings.Join(mygoImportViolations, "\n") + "\n")
		cases = append(cases, qatrace.CaseRecord{
			Name:       "nothing_sole_ui_upstream",
			Status:     qatrace.StatusFailed,
			DurationMs: time.Since(t3).Milliseconds(),
			Reason:     mygoImportViolations[0],
		})
	} else {
		cases = append(cases, qatrace.CaseRecord{
			Name:       "nothing_sole_ui_upstream",
			Status:     qatrace.StatusPassed,
			DurationMs: time.Since(t3).Milliseconds(),
		})
	}

	return cases
}

func runFuzzTargets(ctx context.Context, repoRoot string, zeroCGOEnv []string, targets []struct {
	pkg  string
	fuzz string
}, logBuf *bytes.Buffer) ([]qatrace.CaseRecord, qatrace.Status, string) {
	var allCases []qatrace.CaseRecord
	for _, ft := range targets {
		t0 := time.Now()
		out, err := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "test", "-run=^$", "-fuzz=^"+ft.fuzz+"$", "-fuzztime=400ms", ft.pkg)
		logBuf.WriteString(fmt.Sprintf("=== %s %s ===\n%s\n", ft.pkg, ft.fuzz, out))
		st := qatrace.StatusPassed
		why := ""
		if err != nil {
			st = qatrace.StatusFailed
			if strings.Contains(out, "panic:") {
				st = qatrace.StatusError
			}
			why = firstLine(out, err.Error())
		}
		allCases = append(allCases, qatrace.CaseRecord{
			Package:    ft.pkg,
			Name:       ft.fuzz,
			Status:     st,
			DurationMs: time.Since(t0).Milliseconds(),
			Reason:     why,
		})
	}
	return summarizeCaseSlice(allCases)
}

func runCrossBuilds(ctx context.Context, repoRoot string, zeroCGOEnv []string, binOut string, targets []buildTarget, reuseWinExe string, logBuf *bytes.Buffer) ([]qatrace.CaseRecord, qatrace.Status, string) {
	buildRecs := make([]qatrace.CaseRecord, len(targets))
	buildLogs := make([]string, len(targets))
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for idx, tgItem := range targets {
		wg.Add(1)
		go func(i int, tg buildTarget) {
			defer wg.Done()
			if tg.goos == "windows" && tg.goarch == "amd64" && reuseWinExe != "" {
				if info, err := os.Stat(reuseWinExe); err == nil && info.Size() > 0 {
					buildLogs[i] = fmt.Sprintf("=== go build %s/%s ===\nreused prebuilt %s (%d bytes)\n", tg.goos, tg.goarch, reuseWinExe, info.Size())
					buildRecs[i] = qatrace.CaseRecord{
						Name:       fmt.Sprintf("cross_build_%s_%s", tg.goos, tg.goarch),
						Status:     qatrace.StatusPassed,
						DurationMs: 0,
						Metric:     "reused prebuilt",
					}
					return
				}
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			env := withEnv(withEnv(zeroCGOEnv, "GOOS", tg.goos), "GOARCH", tg.goarch)
			outBin := filepath.Join(binOut, fmt.Sprintf("myterm-%s-%s%s", tg.goos, tg.goarch, tg.ext))
			bOut, bErr := runCmd(ctx, repoRoot, env, "go", "build", "-trimpath", "-tags", "mygo_noinspector", "-o", outBin, ".")
			_ = os.Remove(outBin)
			buildLogs[i] = fmt.Sprintf("=== go build %s/%s ===\n%s\n", tg.goos, tg.goarch, bOut)
			buildRecs[i] = makeCase(fmt.Sprintf("cross_build_%s_%s", tg.goos, tg.goarch), t0, bOut, bErr)
		}(idx, tgItem)
	}
	wg.Wait()
	for i := range targets {
		logBuf.WriteString(buildLogs[i])
	}
	return summarizeCaseSlice(buildRecs)
}

func makeCase(name string, started time.Time, out string, err error) qatrace.CaseRecord {
	st := qatrace.StatusPassed
	why := ""
	if err != nil {
		st = qatrace.StatusFailed
		why = firstLine(out, err.Error())
	}
	return qatrace.CaseRecord{
		Name:       name,
		Status:     st,
		DurationMs: time.Since(started).Milliseconds(),
		Reason:     why,
	}
}

func runCmd(ctx context.Context, dir string, env []string, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func withEnv(base []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return append(out, prefix+val)
}

func firstLine(out, fallback string) string {
	for _, ln := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(ln)
		if tr != "" {
			if len(tr) > 180 {
				return tr[:180] + "..."
			}
			return tr
		}
	}
	return fallback
}

func summarizeCaseSlice(cases []qatrace.CaseRecord) ([]qatrace.CaseRecord, qatrace.Status, string) {
	var c qatrace.StatusCounts
	var firstBad string
	for _, item := range cases {
		c.Add(item.Status)
		if item.Status != qatrace.StatusPassed && item.Status != qatrace.StatusSkipped && firstBad == "" {
			firstBad = item.Name + ": " + item.Reason
		}
	}
	switch {
	case c.Error > 0:
		return cases, qatrace.StatusError, firstBad
	case c.Timeout > 0:
		return cases, qatrace.StatusTimeout, firstBad
	case c.Failed > 0:
		return cases, qatrace.StatusFailed, firstBad
	case c.NotRun > 0:
		return cases, qatrace.StatusNotRun, firstBad
	case c.Skipped > 0 && c.Passed == 0:
		return cases, qatrace.StatusSkipped, "all items skipped"
	default:
		return cases, qatrace.StatusPassed, ""
	}
}

func parseTotalCoveragePct(funcOut string) float64 {
	for _, ln := range strings.Split(funcOut, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "total:") {
			fields := strings.Fields(ln)
			if len(fields) > 0 {
				last := strings.TrimSuffix(fields[len(fields)-1], "%")
				if v, err := strconv.ParseFloat(last, 64); err == nil {
					return v
				}
			}
		}
	}
	return 0
}

func parsePerPackageCoverage(testOut string) map[string]float64 {
	res := make(map[string]float64)
	re := regexp.MustCompile(`^ok\s+(\S+)\s+[0-9.]+s\s+coverage:\s+([0-9.]+)%\s+of statements`)
	for _, ln := range strings.Split(testOut, "\n") {
		tr := strings.TrimSpace(ln)
		if m := re.FindStringSubmatch(tr); len(m) == 3 {
			if v, err := strconv.ParseFloat(m[2], 64); err == nil {
				res[m[1]] = v
			}
		}
	}
	return res
}

func checkVersionSync(repoRoot string) error {
	aboutBytes, err := os.ReadFile(filepath.Join(repoRoot, "pkg", "workbench", "about_view.go"))
	if err != nil {
		return err
	}
	re := regexp.MustCompile(`var\s+AppVersion\s*=\s*"([^"]+)"`)
	m := re.FindSubmatch(aboutBytes)
	if len(m) != 2 {
		return fmt.Errorf("AppVersion declaration not found in about_view.go")
	}
	appVer := string(m[1])

	mygoBytes, err := os.ReadFile(filepath.Join(repoRoot, "mygo.json"))
	if err != nil {
		return err
	}
	var meta struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(mygoBytes, &meta); err != nil {
		return err
	}
	if appVer != meta.Version {
		return fmt.Errorf("AppVersion (%q) != mygo.json version (%q)", appVer, meta.Version)
	}
	return nil
}

func isCJKRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}

func scanCJKInGoCommentsAndYAML(repoRoot, ignoreAbsOut string) []string {
	var violations []string
	fset := token.NewFileSet()
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "qa-artifacts" || path == ignoreAbsOut {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		rel, _ := filepath.Rel(repoRoot, path)
		if ext == ".yml" || ext == ".yaml" {
			data, rErr := os.ReadFile(path)
			if rErr != nil {
				return nil
			}
			for idx, ln := range strings.Split(string(data), "\n") {
				for _, r := range ln {
					if isCJKRune(r) {
						violations = append(violations, fmt.Sprintf("%s:%d contains CJK in YAML", rel, idx+1))
						break
					}
				}
			}
			return nil
		}
		if ext == ".go" && !strings.HasSuffix(path, "_test.go") {
			af, pErr := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if pErr != nil {
				return nil
			}
			for _, cg := range af.Comments {
				for _, c := range cg.List {
					for _, r := range c.Text {
						if isCJKRune(r) {
							pos := fset.Position(c.Pos())
							violations = append(violations, fmt.Sprintf("%s:%d contains CJK in Go comment", rel, pos.Line))
							break
						}
					}
				}
			}
		}
		return nil
	})
	return violations
}

func scanDirectMyGoImports(repoRoot string) []string {
	var violations []string
	fset := token.NewFileSet()
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "dist" || name == "qa-artifacts" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(repoRoot, path)
		for _, imp := range f.Imports {
			val := strings.Trim(imp.Path.Value, `"`)
			if val == "github.com/egoist/"+"mygo" || strings.HasPrefix(val, "github.com/egoist/"+"mygo/") {
				violations = append(violations, fmt.Sprintf("%s imports %q directly (must use github.com/scriptk1d/nothing/*)", rel, val))
			}
		}
		return nil
	})
	sort.Strings(violations)
	return violations
}
