/**
 * @file sync_archive.go
 * @brief Local-to-Remote VFS directory diff/incremental sync, streaming `.tar.gz` pack/extract,
 *        remote filename/content search, and symlink capability adapters.
 * @ingroup vfsops
 */
// Package vfsops provides higher-level filesystem workflows built atop `protocol.VFSSession`:
//   - Local <-> Remote directory tree diffing and incremental synchronization
//   - Pure-Go streaming `.tar.gz` archive packing (remote -> local `.tar.gz`) and extraction (local `.tar.gz` -> remote)
//     with strict path-traversal confinement
//   - Recursive filename glob and file-content keyword search across any `VFSSession` or local directory
//   - Optional symbolic link creation and target inspection via `SymlinkCapableVFS`
package vfsops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"myterm/pkg/protocol"
)

// SymlinkCapableVFS is optionally implemented by VFS drivers (such as SFTP and SSH) that support POSIX symlinks.
type SymlinkCapableVFS interface {
	CreateSymlink(ctx context.Context, targetPath, linkPath string) error
	ReadLink(ctx context.Context, linkPath string) (string, error)
}

// DiffStatus classifies how a relative path differs between a Local root and a Remote VFS root.
type DiffStatus string

const (
	DiffOnlyLocal   DiffStatus = "only_local"   // Exists only in local directory
	DiffOnlyRemote  DiffStatus = "only_remote"  // Exists only in remote VFS directory
	DiffLocalNewer  DiffStatus = "local_newer"  // Both exist; local mtime > remote mtime (+2s tolerance) or size differs
	DiffRemoteNewer DiffStatus = "remote_newer" // Both exist; remote mtime > local mtime (+2s tolerance)
	DiffSizeChanged DiffStatus = "size_diff"    // Same mtime window, different byte size
	DiffIdentical   DiffStatus = "identical"    // Same size and mtime within 2s tolerance
)

// SyncDirection selects how directory synchronization resolves differences.
type SyncDirection string

const (
	SyncPushLocalToRemote SyncDirection = "push_local_to_remote" // Upload missing & modified local files to remote
	SyncPullRemoteToLocal SyncDirection = "pull_remote_to_local" // Download missing & modified remote files to local
	SyncBidirectional     SyncDirection = "bidirectional_newer"  // Copy missing both ways & newer mtime wins
)

// DiffEntry describes one compared file or directory across Local and Remote trees.
type DiffEntry struct {
	RelPath     string // Slash-normalized relative path (e.g. "conf/nginx.conf")
	IsDir       bool
	Status      DiffStatus
	LocalSize   int64
	RemoteSize  int64
	LocalMTime  time.Time
	RemoteMTime time.Time
}

// SyncSummary reports counts after applying `SyncDirectories`.
type SyncSummary struct {
	Uploaded   int
	Downloaded int
	Skipped    int
	BytesMoved int64
}

// CompareDirectories walks `localRoot` and `remoteRoot` (up to `maxDepth`, default 6) and returns all compared entries.
func CompareDirectories(ctx context.Context, localRoot string, vfs protocol.VFSSession, remoteRoot string, includeIdentical bool, maxDepth int) ([]DiffEntry, error) {
	if vfs == nil {
		return nil, errors.New("vfsops: remote VFSSession is nil")
	}
	if maxDepth <= 0 {
		maxDepth = 6
	}
	localMap, err := walkLocalTree(localRoot, maxDepth)
	if err != nil {
		return nil, fmt.Errorf("vfsops: scan local directory: %w", err)
	}
	remoteMap, err := walkRemoteTree(ctx, vfs, remoteRoot, maxDepth)
	if err != nil {
		return nil, fmt.Errorf("vfsops: scan remote directory: %w", err)
	}

	keysMap := make(map[string]struct{}, len(localMap)+len(remoteMap))
	for k := range localMap {
		keysMap[k] = struct{}{}
	}
	for k := range remoteMap {
		keysMap[k] = struct{}{}
	}
	keys := make([]string, 0, len(keysMap))
	for k := range keysMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []DiffEntry
	for _, rel := range keys {
		lEnt, hasL := localMap[rel]
		rEnt, hasR := remoteMap[rel]
		switch {
		case hasL && !hasR:
			out = append(out, DiffEntry{
				RelPath:    rel,
				IsDir:      lEnt.IsDir,
				Status:     DiffOnlyLocal,
				LocalSize:  lEnt.Size,
				LocalMTime: lEnt.ModTime,
			})
		case !hasL && hasR:
			out = append(out, DiffEntry{
				RelPath:     rel,
				IsDir:       rEnt.IsDir,
				Status:      DiffOnlyRemote,
				RemoteSize:  rEnt.Size,
				RemoteMTime: rEnt.ModTime,
			})
		case hasL && hasR:
			if lEnt.IsDir && rEnt.IsDir {
				if includeIdentical {
					out = append(out, DiffEntry{RelPath: rel, IsDir: true, Status: DiffIdentical})
				}
				continue
			}
			st := classifyFilePair(lEnt, rEnt)
			if st == DiffIdentical && !includeIdentical {
				continue
			}
			out = append(out, DiffEntry{
				RelPath:     rel,
				IsDir:       lEnt.IsDir || rEnt.IsDir,
				Status:      st,
				LocalSize:   lEnt.Size,
				RemoteSize:  rEnt.Size,
				LocalMTime:  lEnt.ModTime,
				RemoteMTime: rEnt.ModTime,
			})
		}
	}
	return out, nil
}

func classifyFilePair(lEnt, rEnt protocol.FileEntry) DiffStatus {
	dt := lEnt.ModTime.Sub(rEnt.ModTime)
	if !lEnt.ModTime.IsZero() && !rEnt.ModTime.IsZero() {
		if dt > 2*time.Second {
			return DiffLocalNewer
		}
		if dt < -2*time.Second {
			return DiffRemoteNewer
		}
	}
	if lEnt.Size != rEnt.Size {
		return DiffSizeChanged
	}
	return DiffIdentical
}

// SyncDirectories synchronizes `diffs` between `localRoot` and `remoteRoot` according to `dirMode`.
func SyncDirectories(ctx context.Context, localRoot string, vfs protocol.VFSSession, remoteRoot string, diffs []DiffEntry, dirMode SyncDirection) (SyncSummary, error) {
	if vfs == nil {
		return SyncSummary{}, errors.New("vfsops: remote VFSSession is nil")
	}
	var sum SyncSummary
	for _, d := range diffs {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		relClean, err := cleanSafeRelPath(d.RelPath)
		if err != nil {
			continue
		}
		localFull := filepath.Join(localRoot, filepath.FromSlash(relClean))
		remoteFull := joinRemotePath(remoteRoot, relClean)

		action := "" // "upload" or "download"
		switch dirMode {
		case SyncPushLocalToRemote:
			if d.Status == DiffOnlyLocal || d.Status == DiffLocalNewer || d.Status == DiffSizeChanged || d.Status == DiffRemoteNewer {
				if d.Status != DiffOnlyRemote {
					action = "upload"
				}
			}
		case SyncPullRemoteToLocal:
			if d.Status == DiffOnlyRemote || d.Status == DiffRemoteNewer || d.Status == DiffSizeChanged || d.Status == DiffLocalNewer {
				if d.Status != DiffOnlyLocal {
					action = "download"
				}
			}
		case SyncBidirectional:
			switch d.Status {
			case DiffOnlyLocal, DiffLocalNewer, DiffSizeChanged:
				action = "upload"
			case DiffOnlyRemote, DiffRemoteNewer:
				action = "download"
			}
		}

		if action == "" {
			sum.Skipped++
			continue
		}
		if d.IsDir {
			if action == "upload" {
				if err := vfs.MkdirAll(ctx, remoteFull, 0o755); err != nil {
					return sum, err
				}
			} else {
				if err := os.MkdirAll(localFull, 0o755); err != nil {
					return sum, err
				}
			}
			continue
		}

		if action == "upload" {
			n, err := uploadSingleFile(ctx, localFull, vfs, remoteFull)
			if err != nil {
				return sum, err
			}
			sum.Uploaded++
			sum.BytesMoved += n
		} else {
			n, err := downloadSingleFile(ctx, vfs, remoteFull, localFull)
			if err != nil {
				return sum, err
			}
			sum.Downloaded++
			sum.BytesMoved += n
		}
	}
	return sum, nil
}

// PackRemoteToTarGz recursively streams `remoteTarget` (file or folder) from `vfs` into a local `.tar.gz` archive `localDestTarGz`.
func PackRemoteToTarGz(ctx context.Context, vfs protocol.VFSSession, remoteTarget, localDestTarGz string) (int, int64, error) {
	if vfs == nil {
		return 0, 0, errors.New("vfsops: remote VFSSession is nil")
	}
	st, err := vfs.Stat(ctx, remoteTarget)
	if err != nil {
		return 0, 0, err
	}
	if err := os.MkdirAll(filepath.Dir(localDestTarGz), 0o755); err != nil {
		return 0, 0, err
	}
	outFile, err := os.Create(localDestTarGz)
	if err != nil {
		return 0, 0, err
	}
	defer outFile.Close()

	gw := gzip.NewWriter(outFile)
	tw := tar.NewWriter(gw)

	basePrefix := path.Base(strings.TrimRight(strings.ReplaceAll(remoteTarget, `\`, "/"), "/"))
	if basePrefix == "" || basePrefix == "/" || basePrefix == "." {
		basePrefix = "archive"
	}

	filesPacked := 0
	var bytesPacked int64

	var packRec func(curRemote, curArc string, info protocol.FileEntry, depth int) error
	packRec = func(curRemote, curArc string, info protocol.FileEntry, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > 16 {
			return nil
		}
		if info.IsDir {
			hdr := &tar.Header{
				Name:     strings.TrimSuffix(curArc, "/") + "/",
				Mode:     0o755,
				ModTime:  safeTime(info.ModTime),
				Typeflag: tar.TypeDir,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			children, err := vfs.ReadDir(ctx, curRemote)
			if err != nil {
				return err
			}
			for _, ch := range children {
				if ch.Name == "." || ch.Name == ".." {
					continue
				}
				childRemote := joinRemotePath(curRemote, ch.Name)
				childArc := path.Join(curArc, ch.Name)
				if err := packRec(childRemote, childArc, ch, depth+1); err != nil {
					return err
				}
			}
			return nil
		}

		if info.Mode&fs.ModeSymlink != 0 || info.Symlink != "" {
			if info.Symlink != "" {
				hdr := &tar.Header{
					Name:     curArc,
					Mode:     0o777,
					ModTime:  safeTime(info.ModTime),
					Typeflag: tar.TypeSymlink,
					Linkname: info.Symlink,
				}
				return tw.WriteHeader(hdr)
			}
			return nil
		}

		mode := int64(info.Mode.Perm())
		if mode == 0 {
			mode = 0o644
		}
		rc, err := vfs.OpenReader(ctx, curRemote, 0)
		if err != nil {
			return err
		}
		if info.Size > 0 {
			hdr := &tar.Header{
				Name:     curArc,
				Size:     info.Size,
				Mode:     mode,
				ModTime:  safeTime(info.ModTime),
				Typeflag: tar.TypeReg,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = rc.Close()
				return err
			}
			nw, cErr := io.CopyN(tw, rc, info.Size)
			_ = rc.Close()
			if cErr != nil {
				return cErr
			}
			filesPacked++
			bytesPacked += nw
			return nil
		}
		const maxUnknownStreamArchiveBytes int64 = 512 * 1024 * 1024
		data, err := io.ReadAll(io.LimitReader(rc, maxUnknownStreamArchiveBytes+1))
		_ = rc.Close()
		if err != nil {
			return err
		}
		if int64(len(data)) > maxUnknownStreamArchiveBytes {
			return fmt.Errorf("vfsops: stream entry %q exceeds 512 MiB buffer guard", curArc)
		}
		hdr := &tar.Header{
			Name:     curArc,
			Size:     int64(len(data)),
			Mode:     mode,
			ModTime:  safeTime(info.ModTime),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
		filesPacked++
		bytesPacked += int64(len(data))
		return nil
	}

	if err := packRec(remoteTarget, basePrefix, st, 0); err != nil {
		_ = tw.Close()
		_ = gw.Close()
		return filesPacked, bytesPacked, err
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return filesPacked, bytesPacked, err
	}
	if err := gw.Close(); err != nil {
		return filesPacked, bytesPacked, err
	}
	return filesPacked, bytesPacked, nil
}

// ExtractLocalTarGzToRemote unpacks a local `.tar.gz` / `.tgz` archive directly into `remoteDestDir` over `vfs`
// while strictly blocking `..` tar-slip path traversal and unsafe link escapes.
func ExtractLocalTarGzToRemote(ctx context.Context, localTarGz string, vfs protocol.VFSSession, remoteDestDir string) (int, int64, error) {
	if vfs == nil {
		return 0, 0, errors.New("vfsops: remote VFSSession is nil")
	}
	f, err := os.Open(localTarGz)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("vfsops: open gzip archive: %w", err)
	}
	defer gr.Close()

	const (
		maxArchiveEntries    = 50_000
		maxArchiveTotalBytes = int64(2 << 30) // 2 GiB cumulative extraction cap
	)
	tr := tar.NewReader(gr)
	filesExtracted := 0
	entriesSeen := 0
	var bytesExtracted int64

	for {
		if err := ctx.Err(); err != nil {
			return filesExtracted, bytesExtracted, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return filesExtracted, bytesExtracted, err
		}
		entriesSeen++
		if entriesSeen > maxArchiveEntries {
			return filesExtracted, bytesExtracted, fmt.Errorf("vfsops: archive exceeds %d maximum entries limit", maxArchiveEntries)
		}
		relClean, err := cleanSafeRelPath(hdr.Name)
		if err != nil || relClean == "" || relClean == "." {
			if err != nil {
				return filesExtracted, bytesExtracted, err
			}
			continue
		}
		destPath := joinRemotePath(remoteDestDir, relClean)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := vfs.MkdirAll(ctx, destPath, 0o755); err != nil {
				return filesExtracted, bytesExtracted, err
			}
		case tar.TypeReg, tar.TypeRegA:
			parent := path.Dir(destPath)
			if parent != "" && parent != "." && parent != "/" {
				_ = vfs.MkdirAll(ctx, parent, 0o755)
			}
			perm := fs.FileMode(hdr.Mode) & 0o777
			if perm == 0 {
				perm = 0o644
			}
			if hdr.Size < 0 || hdr.Size > maxArchiveTotalBytes-bytesExtracted {
				return filesExtracted, bytesExtracted, fmt.Errorf("vfsops: archive cumulative extracted bytes exceed %d MiB limit", maxArchiveTotalBytes>>20)
			}
			remBudget := maxArchiveTotalBytes - bytesExtracted
			readCap := min(max(hdr.Size, 0), remBudget)
			wc, err := vfs.OpenWriter(ctx, destPath, protocol.WriteOptions{
				Perm:      perm,
				Overwrite: true,
				TotalSize: hdr.Size,
			})
			if err != nil {
				return filesExtracted, bytesExtracted, err
			}
			n, cErr := io.Copy(wc, io.LimitReader(tr, readCap+1))
			closeErr := wc.Close()
			if cErr != nil {
				return filesExtracted, bytesExtracted, cErr
			}
			if closeErr != nil {
				return filesExtracted, bytesExtracted, closeErr
			}
			if n > readCap {
				return filesExtracted, bytesExtracted, fmt.Errorf("vfsops: archive entry %q exceeded declared/remaining size budget", relClean)
			}
			filesExtracted++
			bytesExtracted += n
		}
	}
	return filesExtracted, bytesExtracted, nil
}

// SearchHit describes one file or line matched by `SearchVFS` or `SearchLocal`.
type SearchHit struct {
	FullPath string
	RelPath  string
	Line     int // 1-based line number when contentQuery matched; 0 for filename-only matches
	Snippet  string
	IsDir    bool
	Size     int64
}

// SearchLocal recursively searches `rootDir` by filename glob/substring (`nameQuery`) and optional text `contentQuery`.
func SearchLocal(ctx context.Context, rootDir, nameQuery, contentQuery string, maxResults int) ([]SearchHit, error) {
	if maxResults <= 0 {
		maxResults = 200
	}
	var hits []SearchHit
	nameQ := strings.ToLower(strings.TrimSpace(nameQuery))
	contentQ := strings.ToLower(strings.TrimSpace(contentQuery))

	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(hits) >= maxResults {
			return fs.SkipAll
		}
		if p == rootDir {
			return nil
		}
		rel, rErr := filepath.Rel(rootDir, p)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if !matchesNameFilter(d.Name(), nameQ) {
			return nil
		}
		info, _ := d.Info()
		var sz int64
		if info != nil {
			sz = info.Size()
		}
		if contentQ == "" {
			hits = append(hits, SearchHit{
				FullPath: p,
				RelPath:  relSlash,
				IsDir:    d.IsDir(),
				Size:     sz,
			})
			return nil
		}
		if d.IsDir() || sz > 2*1024*1024 {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(raw[:min(len(raw), 512)], 0) >= 0 {
			return nil
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(strings.ToLower(line), contentQ) {
				hits = append(hits, SearchHit{
					FullPath: p,
					RelPath:  relSlash,
					Line:     idx + 1,
					Snippet:  truncateSnippet(line),
					Size:     sz,
				})
				if len(hits) >= maxResults {
					return fs.SkipAll
				}
			}
		}
		return nil
	})
	return hits, err
}

// SearchVFS recursively searches `remoteRoot` across any `protocol.VFSSession` by filename and optional content substring.
func SearchVFS(ctx context.Context, vfs protocol.VFSSession, remoteRoot, nameQuery, contentQuery string, maxResults int) ([]SearchHit, error) {
	if vfs == nil {
		return nil, errors.New("vfsops: remote VFSSession is nil")
	}
	if maxResults <= 0 {
		maxResults = 200
	}
	var hits []SearchHit
	nameQ := strings.ToLower(strings.TrimSpace(nameQuery))
	contentQ := strings.ToLower(strings.TrimSpace(contentQuery))

	var walk func(curDir, relPrefix string, depth int) error
	walk = func(curDir, relPrefix string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > 8 || len(hits) >= maxResults {
			return nil
		}
		entries, err := vfs.ReadDir(ctx, curDir)
		if err != nil {
			if depth == 0 {
				return err
			}
			return nil
		}
		for _, ent := range entries {
			if len(hits) >= maxResults {
				return nil
			}
			if ent.Name == "." || ent.Name == ".." {
				continue
			}
			full := joinRemotePath(curDir, ent.Name)
			rel := ent.Name
			if relPrefix != "" {
				rel = relPrefix + "/" + ent.Name
			}
			if matchesNameFilter(ent.Name, nameQ) {
				if contentQ == "" {
					hits = append(hits, SearchHit{
						FullPath: full,
						RelPath:  rel,
						IsDir:    ent.IsDir,
						Size:     ent.Size,
					})
				} else if !ent.IsDir && ent.Size <= 2*1024*1024 {
					rc, oErr := vfs.OpenReader(ctx, full, 0)
					if oErr == nil {
						raw, rErr := io.ReadAll(io.LimitReader(rc, 2*1024*1024))
						_ = rc.Close()
						if rErr == nil && bytes.IndexByte(raw[:min(len(raw), 512)], 0) < 0 {
							for idx, line := range strings.Split(string(raw), "\n") {
								if strings.Contains(strings.ToLower(line), contentQ) {
									hits = append(hits, SearchHit{
										FullPath: full,
										RelPath:  rel,
										Line:     idx + 1,
										Snippet:  truncateSnippet(line),
										Size:     ent.Size,
									})
									if len(hits) >= maxResults {
										return nil
									}
								}
							}
						}
					}
				}
			}
			if ent.IsDir {
				if err := walk(full, rel, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	err := walk(remoteRoot, "", 0)
	return hits, err
}

func matchesNameFilter(name, queryLower string) bool {
	if queryLower == "" || queryLower == "*" {
		return true
	}
	lowerName := strings.ToLower(name)
	if strings.ContainsAny(queryLower, "*?[") {
		if ok, err := path.Match(queryLower, lowerName); err == nil && ok {
			return true
		}
	}
	return strings.Contains(lowerName, queryLower)
}

func truncateSnippet(s string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(s, "\r", ""))
	if len(clean) > 140 {
		return clean[:140] + "..."
	}
	return clean
}

func walkLocalTree(root string, maxDepth int) (map[string]protocol.FileEntry, error) {
	out := make(map[string]protocol.FileEntry)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == absRoot {
			return nil
		}
		rel, rErr := filepath.Rel(absRoot, p)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		depth := strings.Count(relSlash, "/") + 1
		if depth > maxDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		out[relSlash] = protocol.FileEntry{
			Name:    d.Name(),
			Path:    p,
			Size:    info.Size(),
			Mode:    info.Mode(),
			ModTime: info.ModTime(),
			IsDir:   d.IsDir(),
		}
		return nil
	})
	return out, err
}

func walkRemoteTree(ctx context.Context, vfs protocol.VFSSession, root string, maxDepth int) (map[string]protocol.FileEntry, error) {
	out := make(map[string]protocol.FileEntry)
	var rec func(curDir, relPrefix string, depth int) error
	rec = func(curDir, relPrefix string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxDepth {
			return nil
		}
		list, err := vfs.ReadDir(ctx, curDir)
		if err != nil {
			if depth == 1 {
				return err
			}
			return nil
		}
		for _, ent := range list {
			if ent.Name == "." || ent.Name == ".." {
				continue
			}
			rel := ent.Name
			if relPrefix != "" {
				rel = relPrefix + "/" + ent.Name
			}
			entCopy := ent
			entCopy.Path = joinRemotePath(curDir, ent.Name)
			out[rel] = entCopy
			if ent.IsDir && depth < maxDepth {
				if err := rec(entCopy.Path, rel, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := rec(root, "", 1); err != nil {
		return nil, err
	}
	return out, nil
}

func uploadSingleFile(ctx context.Context, localFull string, vfs protocol.VFSSession, remoteFull string) (int64, error) {
	st, err := os.Stat(localFull)
	if err != nil {
		return 0, err
	}
	f, err := os.Open(localFull)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	parent := path.Dir(remoteFull)
	if parent != "" && parent != "." && parent != "/" {
		_ = vfs.MkdirAll(ctx, parent, 0o755)
	}
	perm := st.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	wc, err := vfs.OpenWriter(ctx, remoteFull, protocol.WriteOptions{
		Perm:      perm,
		Overwrite: true,
		TotalSize: st.Size(),
	})
	if err != nil {
		return 0, err
	}
	n, cErr := io.Copy(wc, f)
	closeErr := wc.Close()
	if cErr != nil {
		return n, cErr
	}
	return n, closeErr
}

func downloadSingleFile(ctx context.Context, vfs protocol.VFSSession, remoteFull, localFull string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(localFull), 0o755); err != nil {
		return 0, err
	}
	rc, err := vfs.OpenReader(ctx, remoteFull, 0)
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	tmp := localFull + ".mytermsync"
	out, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	n, cErr := io.Copy(out, rc)
	closeErr := out.Close()
	if cErr != nil {
		_ = os.Remove(tmp)
		return n, cErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return n, closeErr
	}
	if err := os.Rename(tmp, localFull); err != nil {
		_ = os.Remove(tmp)
		return n, err
	}
	return n, nil
}

func cleanSafeRelPath(raw string) (string, error) {
	norm := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return "", nil
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", fmt.Errorf("vfsops: path traversal segment rejected in %q", raw)
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("vfsops: unsafe archive path %q", raw)
	}
	return cleaned, nil
}

func joinRemotePath(base, rel string) string {
	b := strings.TrimSpace(strings.ReplaceAll(base, `\`, "/"))
	if b == "" || b == "/" {
		return "/" + strings.TrimLeft(rel, "/")
	}
	return strings.TrimRight(b, "/") + "/" + strings.TrimLeft(rel, "/")
}

func safeTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now()
	}
	return t
}
