// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build ignore

/**
 * @file build_agents.go
 * @brief Parallel zero-CGO multi-architecture builder for myterm-agent (-tier core embeds Top-5 targets + SOURCE_HASH.txt
 *        into pkg/remoteagent/prebuilt/; -tier all builds all 17 OS/CPU targets + SHA256SUMS for GitHub Releases).
 */
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"myterm/pkg/remoteagent"
)

func main() {
	tier := flag.String("tier", "core", "target tier to build: 'core' (5 high-frequency Linux targets) or 'all' (all 17 OS/Arch targets)")
	outDir := flag.String("out", "pkg/remoteagent/prebuilt", "destination directory for compressed myterm-agent-<os>-<arch>.gz artifacts")
	jobs := flag.Int("jobs", max(2, runtime.NumCPU()), "parallel cross-compilation workers")
	flag.Parse()

	var targets []remoteagent.AgentTarget
	for _, t := range remoteagent.SupportedTargets() {
		if *tier == "all" || (*tier == "core" && t.TierCore) {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		fmt.Fprintf(os.Stderr, "no targets matched -tier=%s\n", *tier)
		os.Exit(1)
	}

	srcHash, err := remoteagent.ComputeSourceHashFromDir("pkg/remoteagent/agent_src")
	if err != nil || srcHash == "" {
		fmt.Fprintf(os.Stderr, "compute agent_src source hash: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDir, err)
		os.Exit(1)
	}

	goBin := "go"
	if p, err := exec.LookPath("go"); err == nil {
		goBin = p
	} else if _, err := os.Stat("/usr/local/gosdk/go/bin/go"); err == nil {
		goBin = "/usr/local/gosdk/go/bin/go"
	} else if _, err := os.Stat("/tmp/gosdk/go/bin/go"); err == nil {
		goBin = "/tmp/gosdk/go/bin/go"
	}

	type result struct {
		name   string
		sha256 string
		sizeKB float64
		err    error
	}

	workCh := make(chan remoteagent.AgentTarget, len(targets))
	for _, t := range targets {
		workCh <- t
	}
	close(workCh)

	resCh := make(chan result, len(targets))
	var wg sync.WaitGroup
	for w := 0; w < min(*jobs, len(targets)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range workCh {
				r := buildOneTarget(goBin, *outDir, t)
				resCh <- r
			}
		}()
	}
	wg.Wait()
	close(resCh)

	var results []result
	failed := false
	for r := range resCh {
		if r.err != nil {
			fmt.Fprintf(os.Stderr, "[FAIL] %s: %v\n", r.name, r.err)
			failed = true
			continue
		}
		fmt.Printf("[OK]   %-34s %6.1f KB  sha256:%s\n", r.name, r.sizeKB, r.sha256[:16])
		results = append(results, r)
	}
	if failed {
		os.Exit(1)
	}

	hashFile := filepath.Join(*outDir, remoteagent.PrebuiltSourceHashFilename)
	if err := os.WriteFile(hashFile, []byte(srcHash+"\n"), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", hashFile, err)
		os.Exit(1)
	}

	sort.Slice(results, func(i, j int) bool { return results[i].name < results[j].name })
	if *tier == "all" {
		var sb strings.Builder
		for _, r := range results {
			fmt.Fprintf(&sb, "%s  %s\n", r.sha256, r.name)
		}
		sumFile := filepath.Join(*outDir, "myterm-agent-SHA256SUMS.txt")
		if err := os.WriteFile(sumFile, []byte(sb.String()), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", sumFile, err)
			os.Exit(1)
		}
	}
	fmt.Printf("Built %d/%d zero-CGO remote agent targets (srcHash=%s) into %s\n", len(results), len(targets), srcHash, *outDir)
}

func buildOneTarget(goBin, outDir string, t remoteagent.AgentTarget) (res struct {
	name   string
	sha256 string
	sizeKB float64
	err    error
}) {
	res.name = t.ArtifactName()
	tmpFile, err := os.CreateTemp("", "myterm-agent-bin-*")
	if err != nil {
		res.err = err
		return
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	cmd := exec.Command(goBin,
		"build",
		"-tags", "myterm_agent_standalone",
		"-trimpath",
		"-ldflags=-s -w",
		"-o", tmpPath,
		"./pkg/remoteagent/agent_src",
	)
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"CGO_ENABLED=0",
		"GOOS="+t.GOOS,
		"GOARCH="+t.GOARCH,
	)
	if t.GOARM != "" {
		env = append(env, "GOARM="+t.GOARM)
	}
	if t.GOMIPS != "" {
		env = append(env, "GOMIPS="+t.GOMIPS)
	}
	if t.GOMIPS64 != "" {
		env = append(env, "GOMIPS64="+t.GOMIPS64)
	}
	cmd.Env = env

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		res.err = fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
		return
	}

	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		res.err = err
		return
	}
	var gzBuf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		res.err = err
		return
	}
	if _, err := zw.Write(raw); err != nil {
		res.err = err
		return
	}
	if err := zw.Close(); err != nil {
		res.err = err
		return
	}

	gzBytes := gzBuf.Bytes()
	sum := sha256.Sum256(gzBytes)
	res.sha256 = hex.EncodeToString(sum[:])
	res.sizeKB = float64(len(gzBytes)) / 1024.0

	dest := filepath.Join(outDir, res.name)
	if err := os.WriteFile(dest, gzBytes, 0o644); err != nil {
		res.err = err
		return
	}
	return
}
