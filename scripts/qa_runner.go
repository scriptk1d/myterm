//go:build ignore

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file qa_runner.go
 * @brief Repository-wide non-stopping (Continue-on-Failure) full-report QA & CI/CD runner.
 *        Executes static/hygiene checks, C11 relay tests, `-race` unit/protocol suites, headless GUI suites,
 *        adversarial security & fuzz suites, performance benchmarks, statement coverage gates, and zero-CGO
 *        multi-OS/CPU cross-builds, archiving complete `qa-report.json` + `qa-report.md` + logs + coverage.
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"myterm/pkg/qatrace"
	"myterm/pkg/sysfallback"
)

func main() {
	outDir := flag.String("out", "qa-artifacts", "Directory to write qa-report.json, qa-report.md, logs, benchmarks, and coverage")
	skipCross := flag.Bool("skip-cross", false, "Mark cross-architecture binary matrix stage as SKIPPED (e.g. when handled by dedicated CI matrix job)")
	minCovPct := flag.Float64("min-core-coverage", 55.0, "Minimum aggregate statement coverage (%) across core audited packages")
	flag.Parse()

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

	zeroCGOEnv := withEnv(os.Environ(), "CGO_ENABLED", "0")
	raceEnv := withEnv(os.Environ(), "CGO_ENABLED", "1")

	orch := &qatrace.Orchestrator{
		OutDir: absOut,
		Stages: []qatrace.StageSpec{
			// Stage 1: Static Analysis, Repository Hygiene & Version Invariance
			{
				ID:      "01_static_and_hygiene",
				Title:   "Zero-CGO Static Analysis (go vet), Dual License, 0-CJK Comments & Version Invariance",
				Timeout: 4 * time.Minute,
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					var cases []qatrace.CaseRecord

					// 1a. go vet ./...
					t0 := time.Now()
					vetOut, vetErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "vet", "./...")
					logBuf.WriteString("=== go vet ./... ===\n" + vetOut + "\n")
					if vetErr != nil {
						cases = append(cases, qatrace.CaseRecord{
							Name:       "go_vet_zero_cgo",
							Status:     qatrace.StatusFailed,
							DurationMs: time.Since(t0).Milliseconds(),
							Reason:     firstLine(vetOut, vetErr.Error()),
						})
					} else {
						cases = append(cases, qatrace.CaseRecord{
							Name:       "go_vet_zero_cgo",
							Status:     qatrace.StatusPassed,
							DurationMs: time.Since(t0).Milliseconds(),
						})
					}

					// 1b. Version invariance check (AppVersion & mygo.json must remain strictly synchronized and untouched unless explicitly bumped)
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

					// 1c. Zero CJK in Go comments and YAML workflows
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

			// Stage 3: Core & Protocol Race-Detector Unit/Integration Suite
			{
				ID:      "03_core_pkg_race_suite",
				Title:   "Core & Protocol Packages Unit + Concurrency Race Suite (-race)",
				Timeout: 8 * time.Minute,
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					return qatrace.RunGoTestJSON(ctx, repoRoot, raceEnv, []string{"-race", "-count=1", "-timeout=300s", ".", "./pkg/..."}, logBuf)
				},
			},

			// Stage 4: Workbench Headless GUI Integration Suite
			{
				ID:      "04_workbench_gui_suite",
				Title:   "Workbench Multi-Locale Headless GUI & Protocol Integration Suite",
				Timeout: 12 * time.Minute,
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					return qatrace.RunGoTestJSON(ctx, repoRoot, zeroCGOEnv, []string{"-count=1", "-timeout=600s", "./internal/workbench/..."}, logBuf)
				},
			},

			// Stage 5: Adversarial Security, Integer-Overflow & Fuzz Smoke Suite
			{
				ID:      "05_security_and_fuzz_suite",
				Title:   "Adversarial Wire-Frame Overflow, Path-Traversal & Fuzz Smoke Verification",
				Timeout: 4 * time.Minute,
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, _ string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					var allCases []qatrace.CaseRecord
					fuzzTargets := []struct {
						pkg  string
						fuzz string
					}{
						{"./pkg/rsync", "FuzzRsyncSafeJoinTraversalGuard"},
						{"./pkg/rsync", "FuzzRsyncDeltaRoundTrip"},
						{"./pkg/libvirt", "FuzzLibvirtSentinelStreamRelay"},
						{"./pkg/remotedesk", "FuzzVNCRFBReadLoopBoundary"},
						{"./pkg/wireguard", "FuzzWireGuardParseClientConf"},
					}
					for _, ft := range fuzzTargets {
						t0 := time.Now()
						out, err := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "test", "-run=^$", "-fuzz=^"+ft.fuzz+"$", "-fuzztime=1s", ft.pkg)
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
				},
			},

			// Stage 6: Performance Benchmarks
			{
				ID:      "06_performance_benchmarks",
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

			// Stage 7: Statement Coverage Gate
			{
				ID:      "07_coverage_gate",
				Title:   fmt.Sprintf("Core Protocol & Security Statement Coverage Gate (>= %.1f%%)", *minCovPct),
				Timeout: 5 * time.Minute,
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					t0 := time.Now()
					covProfile := filepath.Join(stageOut, "coverage.out")
					corePkgs := []string{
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
					}
					args := append([]string{"test", "-count=1", "-covermode=atomic", "-coverprofile=" + covProfile}, corePkgs...)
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

					st := qatrace.StatusPassed
					why := ""
					if totalPct < *minCovPct {
						st = qatrace.StatusFailed
						why = fmt.Sprintf("core statement coverage %.1f%% is below minimum threshold %.1f%%", totalPct, *minCovPct)
					}
					return []qatrace.CaseRecord{{
						Name:       "core_statement_coverage_gate",
						Status:     st,
						DurationMs: time.Since(t0).Milliseconds(),
						Metric:     fmt.Sprintf("%.1f%% (threshold >= %.1f%%)", totalPct, *minCovPct),
						Reason:     why,
					}}, st, why
				},
			},

			// Stage 8: Zero-CGO Multi-OS / Multi-Arch Cross-Compilation Verification
			{
				ID:      "08_zero_cgo_cross_builds",
				Title:   "Zero-CGO Fileless Agents + Linux / Windows / macOS Cross-Build Verification",
				Timeout: 6 * time.Minute,
				Prerequisite: func() (bool, string) {
					if *skipCross {
						return false, "skipped via -skip-cross flag (delegated to parallel CI matrix job)"
					}
					return true, ""
				},
				Execute: func(ctx context.Context, logBuf *bytes.Buffer, stageOut string) ([]qatrace.CaseRecord, qatrace.Status, string) {
					var cases []qatrace.CaseRecord
					binOut := filepath.Join(stageOut, "bins")
					_ = os.MkdirAll(binOut, 0o755)

					// 8a. Build embedded 5-arch fileless agents
					tAgent := time.Now()
					agOut, agErr := runCmd(ctx, repoRoot, zeroCGOEnv, "go", "run", "./scripts/build_agents.go", "-tier", "core", "-out", filepath.Join(binOut, "agents"))
					logBuf.WriteString("=== build_agents.go -tier core ===\n" + agOut + "\n")
					if agErr != nil {
						cases = append(cases, qatrace.CaseRecord{
							Name:       "fileless_agents_core_5arch",
							Status:     qatrace.StatusFailed,
							DurationMs: time.Since(tAgent).Milliseconds(),
							Reason:     firstLine(agOut, agErr.Error()),
						})
					} else {
						cases = append(cases, qatrace.CaseRecord{
							Name:       "fileless_agents_core_5arch",
							Status:     qatrace.StatusPassed,
							DurationMs: time.Since(tAgent).Milliseconds(),
						})
					}

					// 8b. Cross-compile main GUI binary across Linux, Windows, and macOS with CGO_ENABLED=0
					targets := []struct {
						goos, goarch, ext string
					}{
						{"linux", "amd64", ""},
						{"windows", "amd64", ".exe"},
						{"darwin", "arm64", ""},
					}
					buildRecs := make([]qatrace.CaseRecord, len(targets))
					buildLogs := make([]string, len(targets))
					sem := make(chan struct{}, 2)
					var wg sync.WaitGroup
					for idx, tgItem := range targets {
						wg.Add(1)
						go func(i int, tg struct{ goos, goarch, ext string }) {
							defer wg.Done()
							sem <- struct{}{}
							defer func() { <-sem }()
							t0 := time.Now()
							env := withEnv(withEnv(zeroCGOEnv, "GOOS", tg.goos), "GOARCH", tg.goarch)
							outBin := filepath.Join(binOut, fmt.Sprintf("myterm-%s-%s%s", tg.goos, tg.goarch, tg.ext))
							bOut, bErr := runCmd(ctx, repoRoot, env, "go", "build", "-trimpath", "-tags", "mygo_noinspector", "-o", outBin, ".")
							_ = os.Remove(outBin)
							buildLogs[i] = fmt.Sprintf("=== go build %s/%s ===\n%s\n", tg.goos, tg.goarch, bOut)
							st := qatrace.StatusPassed
							why := ""
							if bErr != nil {
								st = qatrace.StatusFailed
								why = firstLine(bOut, bErr.Error())
							}
							buildRecs[i] = qatrace.CaseRecord{
								Name:       fmt.Sprintf("cross_build_%s_%s", tg.goos, tg.goarch),
								Status:     st,
								DurationMs: time.Since(t0).Milliseconds(),
								Reason:     why,
							}
						}(idx, tgItem)
					}
					wg.Wait()
					for i := range targets {
						logBuf.WriteString(buildLogs[i])
						cases = append(cases, buildRecs[i])
					}
					return summarizeCaseSlice(cases)
				},
			},
		},
	}

	rep, runErr := orch.Run(rootCtx)
	if runErr != nil {
		fmt.Fprintf(os.Stderr, "qa_runner orchestration error: %v\n", runErr)
		os.Exit(2)
	}

	fmt.Printf("\n====================================================================\n")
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

func checkVersionSync(repoRoot string) error {
	aboutBytes, err := os.ReadFile(filepath.Join(repoRoot, "internal", "workbench", "about_view.go"))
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
