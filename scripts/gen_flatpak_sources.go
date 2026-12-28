// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build ignore

/**
 * @file gen_flatpak_sources.go
 * @brief Generates a Flathub-compatible offline Go module cache source manifest
 *        (`packaging/flatpak/go-modules.json`) from `go.mod` / `go.sum` so `flatpak-builder`
 *        can compile myterm inside Flathub's network-isolated build sandbox.
 *
 * Usage:
 *   go run ./scripts/gen_flatpak_sources.go -out packaging/flatpak/go-modules.json
 */
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

type goModule struct {
	Path    string `json:"Path"`
	Version string `json:"Version"`
	Main    bool   `json:"Main"`
	Dir     string `json:"Dir"`
	GoMod   string `json:"GoMod"`
}

type flatpakFileSource struct {
	Type         string `json:"type"`
	URL          string `json:"url,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Contents     string `json:"contents,omitempty"`
	Dest         string `json:"dest"`
	DestFilename string `json:"dest-filename"`
}

func escapeModulePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	outPath := flag.String("out", "packaging/flatpak/go-modules.json", "output Flatpak Go module sources JSON path")
	proxyBase := flag.String("proxy", "https://proxy.golang.org", "upstream Go module proxy base URL")
	destPrefix := flag.String("dest-prefix", "go-mod-cache/cache/download", "destination directory prefix inside flatpak-builder build dir")
	flag.Parse()

	// Ensure all module .mod/.zip/.info files are present in the local GOMODCACHE.
	dlCmd := exec.Command("go", "mod", "download", "-json", "all")
	dlOut, err := dlCmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "go mod download failed: %v\n%s\n", err, string(dlOut))
		os.Exit(1)
	}

	type dlEntry struct {
		Path    string `json:"Path"`
		Version string `json:"Version"`
		Info    string `json:"Info"`
		GoMod   string `json:"GoMod"`
		Zip     string `json:"Zip"`
		Error   string `json:"Error"`
	}

	var sources []flatpakFileSource
	seen := make(map[string]struct{})
	dec := json.NewDecoder(bytes.NewReader(dlOut))
	proxy := strings.TrimRight(*proxyBase, "/")

	addFile := func(modPath, modVer, ext, localPath string) {
		if strings.TrimSpace(localPath) == "" {
			return
		}
		if _, err := os.Stat(localPath); err != nil {
			return
		}
		escPath := escapeModulePath(modPath)
		escVer := escapeModulePath(modVer)
		destDir := filepath.ToSlash(filepath.Join(*destPrefix, escPath, "@v"))
		destName := escVer + ext
		key := destDir + "/" + destName
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		// Emit tiny .info metadata files inline so flatpak-builder never fails on
		// proxy.golang.org vs local GOMODCACHE Origin-field JSON differences.
		if ext == ".info" {
			data, err := os.ReadFile(localPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "read %s: %v\n", localPath, err)
				os.Exit(1)
			}
			sources = append(sources, flatpakFileSource{
				Type:         "inline",
				Contents:     string(data),
				Dest:         destDir,
				DestFilename: destName,
			})
			return
		}
		sum, err := sha256File(localPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sha256 %s: %v\n", localPath, err)
			os.Exit(1)
		}
		sources = append(sources, flatpakFileSource{
			Type:         "file",
			URL:          fmt.Sprintf("%s/%s/@v/%s", proxy, escPath, destName),
			SHA256:       sum,
			Dest:         destDir,
			DestFilename: destName,
		})
	}

	for {
		var e dlEntry
		if err := dec.Decode(&e); err == io.EOF {
			break
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "decode go mod download output: %v\n", err)
			os.Exit(1)
		}
		if e.Error != "" {
			fmt.Fprintf(os.Stderr, "module download error for %s@%s: %s\n", e.Path, e.Version, e.Error)
			os.Exit(1)
		}
		addFile(e.Path, e.Version, ".info", e.Info)
		addFile(e.Path, e.Version, ".mod", e.GoMod)
		addFile(e.Path, e.Version, ".zip", e.Zip)
	}

	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Dest != sources[j].Dest {
			return sources[i].Dest < sources[j].Dest
		}
		return sources[i].DestFilename < sources[j].DestFilename
	})

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", filepath.Dir(*outPath), err)
		os.Exit(1)
	}
	raw, err := json.MarshalIndent(sources, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal json: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (%d offline Go module files)\n", *outPath, len(sources))
}
