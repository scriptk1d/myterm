// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file file_clipboard.go
 * @brief Seamless RDP-like bidirectional E2EE File Copy & Paste (`remotedesk.DesktopFileClipboardSession`)
 *        between MyDesk Viewer and MyDesk Host (`CF_HDROP` on Windows, `x-special/gnome-copied-files` / `text/uri-list`
 *        on Linux, `NSPasteboard` file URLs on macOS) with zero-Base64 compact binary chunk framing (`ProtoCapBinaryVFS`),
 *        `4 x 256 KiB` (`1 MiB`) concurrent chunk prefetching, and strict path-traversal and symlink confinement.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

const (
	maxClipOfferFiles       = 512
	maxClipBatchTotalBytes  = 4 * 1024 * 1024 * 1024 // 4 GiB per clipboard copy batch
	clipPullChunkBytes      = 128 * 1024
	clipPullBinaryChunkSize = 256 * 1024
	clipPullMaxChunkBytes   = 512 * 1024
	clipPullPrefetchWindow  = 4
)

// FileClipboardProgress reports live E2EE file-clipboard transfer progress for UI HUD display.
type FileClipboardProgress struct {
	Active      bool
	Direction   string // "pull" (remote -> local) or "push" (local -> remote)
	CurrentFile string
	FilesDone   int
	FilesTotal  int
	BytesDone   int64
	BytesTotal  int64
}

// ClipFileOfferItem describes a single file or directory inside a `MsgClipFilesOffer` batch.
type ClipFileOfferItem struct {
	RelPath string `json:"rel_path"`           // Forward-slash relative path inside batch (e.g. "report.pdf" or "logs/app.log")
	Size    int64  `json:"size,omitempty"`     // File byte size
	Mode    uint32 `json:"mode,omitempty"`     // POSIX permission bits
	ModUnix int64  `json:"mod_unix,omitempty"` // Last modification timestamp
	IsDir   bool   `json:"is_dir,omitempty"`
}

// ClipFilesOfferPayload announces a newly copied batch of files/folders over the E2EE channel.
type ClipFilesOfferPayload struct {
	BatchSeq uint64              `json:"batch_seq"`
	Items    []ClipFileOfferItem `json:"items"`
}

// ClipFilePullReq requests a chunk of one offered file from the peer's active clipboard batch.
type ClipFilePullReq struct {
	ReqID    uint64 `json:"req_id"`
	BatchSeq uint64 `json:"batch_seq"`
	RelPath  string `json:"rel_path"`
	Offset   int64  `json:"offset"`
	Length   int    `json:"length"`
}

// ClipFilePullResp returns a file chunk (either raw binary via `0x00` envelope or legacy Base64 JSON) for `ClipFilePullReq`.
type ClipFilePullResp struct {
	ReqID   uint64 `json:"req_id"`
	Err     string `json:"err,omitempty"`
	DataB64 string `json:"data,omitempty"`
	RawData []byte `json:"-"`
	EOF     bool   `json:"eof,omitempty"`
}

// ClipFilesReadyPayload confirms that an offered clipboard file batch has finished transferring
// and is now live on the remote Host OS native file clipboard (ready for immediate Ctrl+V / Cmd+V).
type ClipFilesReadyPayload struct {
	BatchSeq uint64 `json:"batch_seq"`
	Count    int    `json:"count,omitempty"`
}

type stagedClipSourceBatch struct {
	seq        uint64
	byRel      map[string]string // clean forward-slash relPath -> absolute local source file path
	items      []ClipFileOfferItem
	lastRegRel string // last regular file RelPath in items order (for legacy hosts without MsgClipFilesReady)
}

// DefaultSandboxedShareDir returns a dedicated `0700` isolated directory (`<TempDir>/myterm-mydesk-share`)
// used whenever no explicit `SharedRootDir` was configured, ensuring `~/` (`~/.ssh`, `AppData`) is never exposed by default.
func DefaultSandboxedShareDir() string {
	dir := filepath.Join(os.TempDir(), "myterm-mydesk-share")
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

func sanitizeClipRelPath(rawRel string) (string, error) {
	if strings.TrimSpace(rawRel) == "" || strings.ContainsRune(rawRel, 0) {
		return "", sysfallback.ErrUnsafeFileName
	}
	slash := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(rawRel), "\\", "/"), "/")
	parts := strings.Split(slash, "/")
	if len(parts) == 0 || len(parts) > 16 {
		return "", sysfallback.ErrUnsafeFileName
	}
	cleanParts := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		safeSeg, err := sysfallback.SanitizeSingleFileName(seg)
		if err != nil {
			return "", err
		}
		cleanParts = append(cleanParts, safeSeg)
	}
	if len(cleanParts) == 0 {
		return "", sysfallback.ErrUnsafeFileName
	}
	return strings.Join(cleanParts, "/"), nil
}

func buildClipSourceBatch(seq uint64, localPaths []string) (*stagedClipSourceBatch, error) {
	batch := &stagedClipSourceBatch{
		seq:   seq,
		byRel: make(map[string]string),
	}
	usedTop := make(map[string]int)
	var totalBytes int64

	for _, rawP := range localPaths {
		cleanP := filepath.Clean(strings.TrimSpace(rawP))
		if cleanP == "" {
			continue
		}
		lfi, err := os.Lstat(cleanP)
		if err != nil || (lfi.Mode()&os.ModeSymlink != 0) {
			continue
		}
		fi := lfi
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			continue
		}
		topName := sysfallback.CoerceSafeSingleFileName(filepath.Base(cleanP), "")
		if topName == "" {
			continue
		}
		key := topName
		if runtime.GOOS == "windows" {
			key = strings.ToLower(topName)
		}
		if cnt := usedTop[key]; cnt > 0 {
			ext := filepath.Ext(topName)
			stem := strings.TrimSuffix(topName, ext)
			topName = fmt.Sprintf("%s_%d%s", stem, cnt, ext)
		}
		usedTop[key]++

		if !fi.IsDir() {
			if len(batch.items) >= maxClipOfferFiles {
				break
			}
			if totalBytes+fi.Size() > maxClipBatchTotalBytes {
				return nil, fmt.Errorf("mydesk clipboard: batch exceeds %d MB safety limit", maxClipBatchTotalBytes/(1024*1024))
			}
			totalBytes += fi.Size()
			batch.byRel[topName] = cleanP
			batch.items = append(batch.items, ClipFileOfferItem{
				RelPath: topName,
				Size:    fi.Size(),
				Mode:    uint32(fi.Mode().Perm()),
				ModUnix: fi.ModTime().Unix(),
				IsDir:   false,
			})
			continue
		}

		batch.items = append(batch.items, ClipFileOfferItem{
			RelPath: topName,
			Mode:    0o755,
			ModUnix: fi.ModTime().Unix(),
			IsDir:   true,
		})

		_ = filepath.WalkDir(cleanP, func(cur string, d fs.DirEntry, wErr error) error {
			if wErr != nil || cur == cleanP {
				return nil
			}
			if len(batch.items) >= maxClipOfferFiles {
				return fs.SkipAll
			}
			if d.Type()&os.ModeSymlink != 0 {
				// Never follow symlinks when exporting local clipboard folders.
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			relOS, rErr := filepath.Rel(cleanP, cur)
			if rErr != nil {
				return nil
			}
			relSlash, sErr := sanitizeClipRelPath(topName + "/" + filepath.ToSlash(relOS))
			if sErr != nil {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			if d.IsDir() {
				batch.items = append(batch.items, ClipFileOfferItem{
					RelPath: relSlash,
					Mode:    0o755,
					ModUnix: info.ModTime().Unix(),
					IsDir:   true,
				})
				return nil
			}
			if totalBytes+info.Size() > maxClipBatchTotalBytes {
				return fs.SkipAll
			}
			totalBytes += info.Size()
			batch.byRel[relSlash] = cur
			batch.items = append(batch.items, ClipFileOfferItem{
				RelPath: relSlash,
				Size:    info.Size(),
				Mode:    uint32(info.Mode().Perm()),
				ModUnix: info.ModTime().Unix(),
				IsDir:   false,
			})
			return nil
		})
	}

	if len(batch.items) == 0 {
		return nil, errors.New("mydesk clipboard: no readable local files to stage")
	}
	for i := len(batch.items) - 1; i >= 0; i-- {
		if !batch.items[i].IsDir {
			batch.lastRegRel = batch.items[i].RelPath
			break
		}
	}
	return batch, nil
}

func serveClipPullRequestFromBatch(mu *sync.RWMutex, active **stagedClipSourceBatch, rawPayload []byte) []byte {
	wire, _, _ := serveClipPullRequestFromBatchEx(mu, active, rawPayload, false)
	return wire
}

func serveClipPullRequestFromBatchEx(
	mu *sync.RWMutex,
	active **stagedClipSourceBatch,
	rawPayload []byte,
	useBinary bool,
) ([]byte, ClipFilePullReq, ClipFilePullResp) {
	var req ClipFilePullReq
	if err := json.Unmarshal(rawPayload, &req); err != nil || req.ReqID == 0 {
		return nil, req, ClipFilePullResp{}
	}
	sendErr := func(msg string) ([]byte, ClipFilePullReq, ClipFilePullResp) {
		out := ClipFilePullResp{ReqID: req.ReqID, Err: msg}
		b, _ := json.Marshal(out)
		return b, req, out
	}
	cleanRel, sErr := sanitizeClipRelPath(req.RelPath)
	if sErr != nil {
		return sendErr(sErr.Error())
	}

	mu.RLock()
	cur := *active
	var srcPath string
	if cur != nil && cur.seq == req.BatchSeq {
		srcPath = cur.byRel[cleanRel]
	}
	mu.RUnlock()

	if srcPath == "" {
		return sendErr("mydesk clipboard: requested item is not in active clipboard batch")
	}
	if req.Offset < 0 {
		return sendErr("mydesk clipboard: negative read offset")
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return sendErr(err.Error())
	}
	defer f.Close()

	fi, sErr2 := f.Stat()
	if sErr2 != nil || fi.IsDir() {
		return sendErr("mydesk clipboard: invalid source file")
	}
	defaultChunk := clipPullChunkBytes
	maxAllowed := clipPullChunkBytes
	if useBinary {
		defaultChunk = clipPullBinaryChunkSize
		maxAllowed = clipPullMaxChunkBytes
	}
	chunkLen := req.Length
	if chunkLen <= 0 || chunkLen > maxAllowed {
		chunkLen = defaultChunk
	}
	buf := make([]byte, chunkLen)
	n, rErr := f.ReadAt(buf, req.Offset)
	if rErr != nil && !errors.Is(rErr, io.EOF) && n == 0 {
		return sendErr(rErr.Error())
	}
	resp := ClipFilePullResp{
		ReqID: req.ReqID,
		EOF:   errors.Is(rErr, io.EOF) || n < chunkLen,
	}
	if useBinary && n > 0 {
		wire, mErr := encodeBinaryEnvelope(resp, buf[:n])
		if mErr == nil {
			return wire, req, resp
		}
	}
	if n > 0 {
		resp.DataB64 = base64.StdEncoding.EncodeToString(buf[:n])
	}
	raw, _ := json.Marshal(resp)
	return raw, req, resp
}

// ClipTransferProgress returns a thread-safe snapshot of any active incoming E2EE file-clipboard transfer.
func (c *ClientSession) ClipTransferProgress() FileClipboardProgress {
	if c == nil {
		return FileClipboardProgress{}
	}
	c.clipProgMu.RLock()
	p := c.clipProg
	c.clipProgMu.RUnlock()
	return p
}

func (c *ClientSession) setClipTransferProgress(p FileClipboardProgress) {
	if c == nil {
		return
	}
	c.clipProgMu.Lock()
	c.clipProg = p
	c.clipProgMu.Unlock()
}

type clipPullFuture struct {
	offset int64
	reqLen int
	done   chan struct{}
	chunk  []byte
	eof    bool
	err    error
}

func pullOfferedClipboardBatchToDir(
	ctx context.Context,
	destBatchDir string,
	offer ClipFilesOfferPayload,
	pullChunkFn func(ctx context.Context, batchSeq uint64, relPath string, offset int64, length int) ([]byte, bool, error),
	onProgress ...func(FileClipboardProgress),
) (topPaths []string, allFiles []string, err error) {
	return pullOfferedClipboardBatchToDirEx(ctx, destBatchDir, offer, clipPullChunkBytes, false, pullChunkFn, onProgress...)
}

func pullOfferedClipboardBatchToDirEx(
	ctx context.Context,
	destBatchDir string,
	offer ClipFilesOfferPayload,
	chunkBytes int,
	allowPipeline bool,
	pullChunkFn func(ctx context.Context, batchSeq uint64, relPath string, offset int64, length int) ([]byte, bool, error),
	onProgress ...func(FileClipboardProgress),
) (topPaths []string, allFiles []string, err error) {
	if len(offer.Items) == 0 || len(offer.Items) > maxClipOfferFiles {
		return nil, nil, errors.New("mydesk clipboard: empty or oversized file offer")
	}
	if chunkBytes <= 0 {
		chunkBytes = clipPullChunkBytes
	}
	if err := os.MkdirAll(destBatchDir, 0o700); err != nil {
		return nil, nil, err
	}

	var expectedBytes int64
	var totalRegFiles int
	for _, it := range offer.Items {
		if !it.IsDir && it.Size > 0 {
			expectedBytes += it.Size
			totalRegFiles++
		}
	}
	reportProg := func(active bool, curName string, filesDone int, written int64) {
		if len(onProgress) > 0 && onProgress[0] != nil {
			onProgress[0](FileClipboardProgress{
				Active:      active,
				Direction:   "pull",
				CurrentFile: curName,
				FilesDone:   filesDone,
				FilesTotal:  totalRegFiles,
				BytesDone:   written,
				BytesTotal:  max(expectedBytes, written),
			})
		}
	}
	defer func() { reportProg(false, "", len(allFiles), 0) }()

	topSeen := make(map[string]bool)
	var totalWritten int64

	for _, item := range offer.Items {
		cleanRel, sErr := sanitizeClipRelPath(item.RelPath)
		if sErr != nil {
			return nil, nil, sErr
		}
		localTarget, cErr := sysfallback.ConfineLocalPathWithSymlinkCheck(destBatchDir, cleanRel, false)
		if cErr != nil {
			return nil, nil, cErr
		}

		topSeg := cleanRel
		if slashIdx := strings.IndexByte(cleanRel, '/'); slashIdx >= 0 {
			topSeg = cleanRel[:slashIdx]
		}
		if topPath, tErr := sysfallback.ConfineLocalPathWithSymlinkCheck(destBatchDir, topSeg, false); tErr == nil {
			if !topSeen[topPath] {
				topSeen[topPath] = true
				topPaths = append(topPaths, topPath)
			}
		}

		if item.IsDir {
			if err := os.MkdirAll(localTarget, 0o700); err != nil {
				return nil, nil, err
			}
			continue
		}
		if item.Size < 0 || totalWritten+item.Size > maxClipBatchTotalBytes {
			return nil, nil, errors.New("mydesk clipboard: remote file batch exceeds maximum size limit")
		}
		if err := os.MkdirAll(filepath.Dir(localTarget), 0o700); err != nil {
			return nil, nil, err
		}

		outF, oErr := os.OpenFile(localTarget, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if oErr != nil {
			return nil, nil, oErr
		}

		if allowPipeline && item.Size > int64(chunkBytes) {
			pCtx, pCancel := context.WithCancel(ctx)
			var inflight []*clipPullFuture
			var nextOff int64
			stopDispatch := false
			fillWindow := func() {
				for !stopDispatch && len(inflight) < clipPullPrefetchWindow {
					if item.Size > 0 && len(inflight) > 0 && nextOff >= item.Size {
						break
					}
					fut := &clipPullFuture{
						offset: nextOff,
						reqLen: chunkBytes,
						done:   make(chan struct{}),
					}
					nextOff += int64(chunkBytes)
					inflight = append(inflight, fut)
					go func(f *clipPullFuture, rel string) {
						defer close(f.done)
						f.chunk, f.eof, f.err = pullChunkFn(pCtx, offer.BatchSeq, rel, f.offset, f.reqLen)
					}(fut, cleanRel)
				}
			}

			var fileErr error
			fillWindow()
			for len(inflight) > 0 {
				head := inflight[0]
				select {
				case <-head.done:
				case <-pCtx.Done():
					fileErr = pCtx.Err()
				}
				inflight = inflight[1:]
				if fileErr == nil && head.err != nil {
					fileErr = head.err
				}
				if fileErr != nil {
					break
				}
				if len(head.chunk) > 0 {
					if totalWritten+int64(len(head.chunk)) > maxClipBatchTotalBytes {
						fileErr = errors.New("mydesk clipboard: remote file stream exceeded batch limit")
						break
					}
					nw, wErr := outF.Write(head.chunk)
					totalWritten += int64(nw)
					reportProg(true, filepath.Base(localTarget), len(allFiles), totalWritten)
					if wErr != nil {
						fileErr = wErr
						break
					}
				}
				if head.eof || len(head.chunk) == 0 {
					stopDispatch = true
					break
				}
				if len(head.chunk) < head.reqLen {
					// Defensive resync if peer returned a partial non-EOF read.
					inflight = nil
					nextOff = head.offset + int64(len(head.chunk))
				}
				fillWindow()
			}
			pCancel()
			if fileErr != nil {
				_ = outF.Close()
				_ = os.Remove(localTarget)
				return nil, nil, fileErr
			}
		} else {
			var offset int64
			for {
				chunk, eof, pErr := pullChunkFn(ctx, offer.BatchSeq, cleanRel, offset, chunkBytes)
				if pErr != nil {
					_ = outF.Close()
					_ = os.Remove(localTarget)
					return nil, nil, pErr
				}
				if len(chunk) > 0 {
					if totalWritten+int64(len(chunk)) > maxClipBatchTotalBytes {
						_ = outF.Close()
						_ = os.Remove(localTarget)
						return nil, nil, errors.New("mydesk clipboard: remote file stream exceeded batch limit")
					}
					nw, wErr := outF.Write(chunk)
					totalWritten += int64(nw)
					offset += int64(nw)
					reportProg(true, filepath.Base(localTarget), len(allFiles), totalWritten)
					if wErr != nil {
						_ = outF.Close()
						_ = os.Remove(localTarget)
						return nil, nil, wErr
					}
				}
				if eof || len(chunk) == 0 {
					break
				}
			}
		}
		_ = outF.Close()
		if item.ModUnix > 0 {
			mt := time.Unix(item.ModUnix, 0)
			_ = os.Chtimes(localTarget, mt, mt)
		}
		allFiles = append(allFiles, localTarget)
	}
	return topPaths, allFiles, nil
}

func canonicalHostClipPathsSig(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	clean := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if runtime.GOOS == "windows" {
			p = strings.ToLower(p)
		}
		clean = append(clean, p)
	}
	if len(clean) == 0 {
		return ""
	}
	sort.Strings(clean)
	var b strings.Builder
	for i, p := range clean {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(p)
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, ":%d:%d", fi.Size(), fi.ModTime().Unix())
		}
	}
	return b.String()
}

// ============================================================================
// ClientSession implementation of `remotedesk.DesktopFileClipboardSession`
// ============================================================================

var _ remotedesk.DesktopFileClipboardSession = (*ClientSession)(nil)

// SendClipboardFiles stages one or more local files or folders onto the remote MyDesk Host's OS file clipboard
// over E2EE so pressing `Ctrl+V` or Right-Click -> Paste in remote Windows Explorer / Finder / Files pastes them natively.
func (c *ClientSession) SendClipboardFiles(localPaths []string) (int, error) {
	if !c.AllowFiles() {
		return 0, ErrVFSDisabled
	}
	seq := c.nextClipBatchSeq.Add(1)
	batch, err := buildClipSourceBatch(seq, localPaths)
	if err != nil {
		return 0, err
	}
	c.clipFilesMu.Lock()
	c.localClipSource = batch
	c.clipFilesMu.Unlock()
	c.lastLocalOfferSeq.Store(seq)

	raw, err := json.Marshal(ClipFilesOfferPayload{
		BatchSeq: seq,
		Items:    batch.items,
	})
	if err != nil {
		return 0, err
	}
	if err := c.sendEncrypted(MsgClipFilesOffer, raw); err != nil {
		return 0, err
	}
	if batch.lastRegRel == "" {
		// Directory-only batch on legacy hosts that don't send MsgClipFilesReady
		time.AfterFunc(80*time.Millisecond, func() {
			c.markHostClipBatchReady(seq)
		})
	}
	return len(batch.items), nil
}

// HasPendingLocalClipFilesSync reports whether a local file batch has been offered to the remote Host
// and is still awaiting `MsgClipFilesReady` confirmation that the Host OS clipboard is populated.
func (c *ClientSession) HasPendingLocalClipFilesSync() bool {
	if c == nil {
		return false
	}
	return c.lastLocalOfferSeq.Load() > c.lastHostReadySeq.Load()
}

// WaitLatestClipFilesReady blocks until the remote Host confirms that the latest offered local file batch
// has been staged onto the Host OS native file clipboard (or `ctx` expires / session closes or errors).
func (c *ClientSession) WaitLatestClipFilesReady(ctx context.Context) bool {
	if c == nil {
		return false
	}
	target := c.lastLocalOfferSeq.Load()
	if target == 0 || c.lastHostReadySeq.Load() >= target {
		return true
	}
	for {
		if c.State() != protocol.StateConnected {
			return c.lastHostReadySeq.Load() >= target
		}
		c.clipReadyMu.Lock()
		if c.lastHostReadySeq.Load() >= target {
			c.clipReadyMu.Unlock()
			return true
		}
		ch := make(chan struct{})
		c.clipReadyWaiters = append(c.clipReadyWaiters, ch)
		c.clipReadyMu.Unlock()

		select {
		case <-ch:
			if c.lastHostReadySeq.Load() >= target {
				return true
			}
			if c.State() != protocol.StateConnected {
				return false
			}
		case <-c.closeCh:
			return false
		case <-ctx.Done():
			return c.lastHostReadySeq.Load() >= target
		}
	}
}

func (c *ClientSession) handleIncomingClipFilesReady(payload []byte) {
	var ack ClipFilesReadyPayload
	if json.Unmarshal(payload, &ack) != nil || ack.BatchSeq == 0 {
		return
	}
	c.markHostClipBatchReady(ack.BatchSeq)
}

func (c *ClientSession) markHostClipBatchReady(batchSeq uint64) {
	if c == nil || batchSeq == 0 {
		return
	}
	updated := false
	for {
		cur := c.lastHostReadySeq.Load()
		if batchSeq <= cur {
			break
		}
		if c.lastHostReadySeq.CompareAndSwap(cur, batchSeq) {
			updated = true
			break
		}
	}
	if !updated {
		return
	}
	c.clipReadyMu.Lock()
	waiters := c.clipReadyWaiters
	c.clipReadyWaiters = nil
	c.clipReadyMu.Unlock()
	for _, ch := range waiters {
		close(ch)
	}
}

// RemoteClipboardText returns the latest sanitized UTF-8 clipboard text pushed by the remote Host.
func (c *ClientSession) RemoteClipboardText() string {
	return c.LastRemoteClipboard()
}

// RemoteClipboardFiles returns all local staged file paths pulled from the most recent remote Host `Ctrl+C` file copy.
func (c *ClientSession) RemoteClipboardFiles() []string {
	c.clipFilesMu.RLock()
	out := append([]string(nil), c.remoteClipFiles...)
	c.clipFilesMu.RUnlock()
	return out
}

// RemoteClipboardTopFiles returns the top-level local staged file/folder paths ready to write to the Viewer's Host OS clipboard.
func (c *ClientSession) RemoteClipboardTopFiles() []string {
	c.clipFilesMu.RLock()
	out := append([]string(nil), c.remoteClipTopFiles...)
	c.clipFilesMu.RUnlock()
	return out
}

// RemoteClipboardBatchSeq returns the monotonic counter incremented whenever a remote file-copy batch completes local staging.
func (c *ClientSession) RemoteClipboardBatchSeq() uint64 {
	return c.remoteClipBatchSeq.Load()
}

// SetRemoteClipboardCallbacks registers immediate callbacks for remote-to-local text and file clipboard updates.
func (c *ClientSession) SetRemoteClipboardCallbacks(onText func(string), onFiles func([]string)) {
	c.clipMu.Lock()
	c.onClipText = onText
	c.clipMu.Unlock()

	c.clipFilesMu.Lock()
	c.onClipFiles = onFiles
	c.clipFilesMu.Unlock()
}

// SharedDriveDir returns the local staging root directory used by this `ClientSession` for `RemoteClipboard` pulls.
func (c *ClientSession) SharedDriveDir() string {
	c.clipFilesMu.RLock()
	dir := c.localSharedDir
	c.clipFilesMu.RUnlock()
	if dir != "" {
		return dir
	}
	def := filepath.Join(os.TempDir(), "myterm-mydesk-client-clip")
	_ = os.MkdirAll(def, 0o700)
	c.clipFilesMu.Lock()
	if c.localSharedDir == "" {
		c.localSharedDir = def
	}
	dir = c.localSharedDir
	c.clipFilesMu.Unlock()
	return dir
}

// SetSharedDriveDir updates the Viewer's local staging directory for incoming remote clipboard files.
func (c *ClientSession) SetSharedDriveDir(localDir string) error {
	clean := strings.TrimSpace(localDir)
	if clean == "" {
		return errors.New("mydesk: shared staging directory cannot be empty")
	}
	abs, err := filepath.Abs(clean)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return err
	}
	c.clipFilesMu.Lock()
	c.localSharedDir = abs
	c.clipFilesMu.Unlock()
	return nil
}

func (c *ClientSession) handleIncomingClipPullReq(payload []byte) {
	if !c.AllowFiles() {
		return
	}
	resp, req, out := serveClipPullRequestFromBatchEx(&c.clipFilesMu, &c.localClipSource, payload, c.supportsBinaryVFS())
	if len(resp) > 0 {
		_ = c.sendEncrypted(MsgClipFilePullResp, resp)
		// Legacy Host compatibility (hosts < v2.3.2 that do not emit MsgClipFilesReady):
		// once the final chunk (EOF) of the last regular file in the batch is served, mark ready after 80ms!
		if req.ReqID != 0 && out.EOF && out.Err == "" {
			cleanRel, sErr := sanitizeClipRelPath(req.RelPath)
			c.clipFilesMu.RLock()
			isFinalFile := sErr == nil && c.localClipSource != nil && c.localClipSource.seq == req.BatchSeq && c.localClipSource.lastRegRel == cleanRel
			c.clipFilesMu.RUnlock()
			if isFinalFile {
				seq := req.BatchSeq
				time.AfterFunc(80*time.Millisecond, func() {
					c.markHostClipBatchReady(seq)
				})
			}
		}
	}
}

func (c *ClientSession) deliverClipPullResp(payload []byte) {
	var resp ClipFilePullResp
	rawBin, isBin, err := decodeBinaryOrJSONEnvelope(payload, &resp)
	if err != nil || resp.ReqID == 0 {
		return
	}
	if isBin && len(rawBin) > 0 {
		cp := make([]byte, len(rawBin))
		copy(cp, rawBin)
		resp.RawData = cp
	}
	c.clipPullMu.Lock()
	ch, ok := c.clipPullPending[resp.ReqID]
	if ok {
		delete(c.clipPullPending, resp.ReqID)
	}
	c.clipPullMu.Unlock()
	if ok && ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (c *ClientSession) pullRemoteClipChunk(ctx context.Context, batchSeq uint64, relPath string, offset int64, length int) ([]byte, bool, error) {
	reqID := c.nextRPCID.Add(1)
	ch := make(chan ClipFilePullResp, 1)

	c.clipPullMu.Lock()
	if c.clipPullPending == nil {
		c.clipPullPending = make(map[uint64]chan ClipFilePullResp)
	}
	c.clipPullPending[reqID] = ch
	c.clipPullMu.Unlock()

	defer func() {
		c.clipPullMu.Lock()
		delete(c.clipPullPending, reqID)
		c.clipPullMu.Unlock()
	}()

	raw, err := json.Marshal(ClipFilePullReq{
		ReqID:    reqID,
		BatchSeq: batchSeq,
		RelPath:  relPath,
		Offset:   offset,
		Length:   length,
	})
	if err != nil {
		return nil, false, err
	}
	if err := c.sendEncrypted(MsgClipFilePullReq, raw); err != nil {
		return nil, false, err
	}

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-c.closeCh:
		return nil, false, errors.New("mydesk: session closed during clipboard transfer")
	case resp := <-ch:
		if resp.Err != "" {
			return nil, false, errors.New(resp.Err)
		}
		var data []byte
		if len(resp.RawData) > 0 {
			data = resp.RawData
		} else if resp.DataB64 != "" {
			data, err = base64.StdEncoding.DecodeString(resp.DataB64)
			if err != nil {
				return nil, false, err
			}
		}
		return data, resp.EOF, nil
	}
}

func (c *ClientSession) handleIncomingClipFilesOffer(payload []byte) {
	var offer ClipFilesOfferPayload
	if json.Unmarshal(payload, &offer) != nil || len(offer.Items) == 0 {
		return
	}
	clipParent := filepath.Join(c.SharedDriveDir(), "RemoteClipboard")
	batchName := fmt.Sprintf("batch_%d", offer.BatchSeq)
	batchDir := filepath.Join(clipParent, batchName)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	useBin := c.supportsBinaryVFS()
	chunkLen := clipPullChunkBytes
	if useBin {
		chunkLen = clipPullBinaryChunkSize
	}
	topPaths, allFiles, err := pullOfferedClipboardBatchToDirEx(ctx, batchDir, offer, chunkLen, useBin, c.pullRemoteClipChunk, c.setClipTransferProgress)
	if err != nil || len(topPaths) == 0 {
		if err != nil && c.plog != nil {
			c.plog.Logf("Remote file clipboard pull failed: %v", err)
		}
		return
	}

	pruneSupersededClipBatchDirs(clipParent, "batch_", batchName, 2)
	c.clipFilesMu.Lock()
	c.remoteClipTopFiles = topPaths
	c.remoteClipFiles = allFiles
	cb := c.onClipFiles
	c.clipFilesMu.Unlock()
	c.remoteClipBatchSeq.Add(1)

	if cb != nil {
		cb(append([]string(nil), topPaths...))
	}
}

// ============================================================================
// HostServer File Clipboard Offer, Pull & OS Watcher Integration
// ============================================================================

// OfferHostFilesToViewers stages local Host files/folders and broadcasts a `MsgClipFilesOffer`
// to all connected Viewers that have `ServerInfoFlagFiles` granted.
func (s *HostServer) OfferHostFilesToViewers(localPaths []string) (int, error) {
	seq := s.nextHostClipSeq.Add(1)
	batch, err := buildClipSourceBatch(seq, localPaths)
	if err != nil {
		return 0, err
	}

	sig := canonicalHostClipPathsSig(localPaths)
	s.hostClipMu.Lock()
	s.activeHostClipBatch = batch
	if sig != "" {
		s.lastObservedClipSig = sig
	}
	s.hostClipMu.Unlock()

	raw, err := json.Marshal(ClipFilesOfferPayload{
		BatchSeq: seq,
		Items:    batch.items,
	})
	if err != nil {
		return 0, err
	}

	s.viewersMu.RLock()
	list := make([]*hostViewer, 0, len(s.viewers))
	for _, v := range s.viewers {
		if !v.closed.Load() && s.viewerCanFiles(v) {
			list = append(list, v)
		}
	}
	s.viewersMu.RUnlock()

	for _, v := range list {
		_ = v.encConn.WriteMessage(MsgClipFilesOffer, raw)
	}
	return len(batch.items), nil
}

// StagedIncomingClipboardFiles returns the latest file/folder paths pasted from a remote Viewer onto this Host.
func (s *HostServer) StagedIncomingClipboardFiles() []string {
	s.hostClipMu.RLock()
	out := append([]string(nil), s.lastIncomingClipFiles...)
	s.hostClipMu.RUnlock()
	return out
}

func (s *HostServer) handleViewerClipPullReq(v *hostViewer, payload []byte) {
	if !s.viewerCanFiles(v) {
		return
	}
	useBin := v != nil && (v.protoCaps&ProtoCapBinaryVFS) != 0
	var resp []byte
	if err := RunAsInteractiveDesktopUser(func() {
		resp, _, _ = serveClipPullRequestFromBatchEx(&s.hostClipMu, &s.activeHostClipBatch, payload, useBin)
	}); err != nil {
		return
	}
	if len(resp) > 0 {
		_ = v.encConn.WriteMessage(MsgClipFilePullResp, resp)
	}
}

func (s *HostServer) deliverViewerClipPullResp(v *hostViewer, payload []byte) {
	var resp ClipFilePullResp
	rawBin, isBin, err := decodeBinaryOrJSONEnvelope(payload, &resp)
	if err != nil || resp.ReqID == 0 {
		return
	}
	if isBin && len(rawBin) > 0 {
		cp := make([]byte, len(rawBin))
		copy(cp, rawBin)
		resp.RawData = cp
	}
	v.clipPullMu.Lock()
	ch, ok := v.clipPullPending[resp.ReqID]
	if ok {
		delete(v.clipPullPending, resp.ReqID)
	}
	v.clipPullMu.Unlock()
	if ok && ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (s *HostServer) pullViewerClipChunk(ctx context.Context, v *hostViewer, batchSeq uint64, relPath string, offset int64, length int) ([]byte, bool, error) {
	reqID := v.nextClipReqID.Add(1)
	ch := make(chan ClipFilePullResp, 1)

	v.clipPullMu.Lock()
	if v.clipPullPending == nil {
		v.clipPullPending = make(map[uint64]chan ClipFilePullResp)
	}
	v.clipPullPending[reqID] = ch
	v.clipPullMu.Unlock()

	defer func() {
		v.clipPullMu.Lock()
		delete(v.clipPullPending, reqID)
		v.clipPullMu.Unlock()
	}()

	raw, err := json.Marshal(ClipFilePullReq{
		ReqID:    reqID,
		BatchSeq: batchSeq,
		RelPath:  relPath,
		Offset:   offset,
		Length:   length,
	})
	if err != nil {
		return nil, false, err
	}
	if err := v.encConn.WriteMessage(MsgClipFilePullReq, raw); err != nil {
		return nil, false, err
	}

	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case resp := <-ch:
		if resp.Err != "" {
			return nil, false, errors.New(resp.Err)
		}
		var data []byte
		if len(resp.RawData) > 0 {
			data = resp.RawData
		} else if resp.DataB64 != "" {
			data, err = base64.StdEncoding.DecodeString(resp.DataB64)
			if err != nil {
				return nil, false, err
			}
		}
		return data, resp.EOF, nil
	}
}

func (s *HostServer) handleViewerClipFilesOffer(ctx context.Context, v *hostViewer, payload []byte) {
	if !s.viewerCanFiles(v) {
		return
	}
	var offer ClipFilesOfferPayload
	if json.Unmarshal(payload, &offer) != nil || len(offer.Items) == 0 {
		return
	}
	clipBaseParent := filepath.Join(s.ClipboardStageBaseDir(), ".mydesk_clipboard")
	viewerPrefix := fmt.Sprintf("viewer_%d_batch_", v.id)
	batchName := fmt.Sprintf("%s%d", viewerPrefix, offer.BatchSeq)
	stageRoot := filepath.Join(clipBaseParent, batchName)
	pullCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	useBin := v != nil && (v.protoCaps&ProtoCapBinaryVFS) != 0
	chunkLen := clipPullChunkBytes
	if useBin {
		chunkLen = clipPullBinaryChunkSize
	}

	var topPaths []string
	var err error
	if impErr := RunAsInteractiveDesktopUser(func() {
		topPaths, _, err = pullOfferedClipboardBatchToDirEx(pullCtx, stageRoot, offer, chunkLen, useBin, func(c context.Context, bSeq uint64, rel string, off int64, l int) ([]byte, bool, error) {
			return s.pullViewerClipChunk(c, v, bSeq, rel, off, l)
		})
		if err == nil && len(topPaths) > 0 {
			pruneSupersededClipBatchDirs(clipBaseParent, viewerPrefix, batchName, 2)
			pruneSupersededClipBatchDirs(clipBaseParent, "viewer_", batchName, 6)
		}
	}); impErr != nil {
		return
	}
	if err != nil || len(topPaths) == 0 {
		return
	}

	sig := canonicalHostClipPathsSig(topPaths)
	s.hostClipMu.Lock()
	s.lastWrittenClipSig = sig
	s.lastObservedClipSig = sig
	s.lastIncomingClipFiles = topPaths
	customSetter := s.cfg.CustomFileClipboardSetter
	s.hostClipMu.Unlock()

	if customSetter != nil {
		_ = customSetter(topPaths)
	} else {
		_ = SetHostOSClipboardFiles(topPaths)
	}
	if ackRaw, aErr := json.Marshal(ClipFilesReadyPayload{
		BatchSeq: offer.BatchSeq,
		Count:    len(topPaths),
	}); aErr == nil {
		_ = v.encConn.WriteMessage(MsgClipFilesReady, ackRaw)
	}
}

func (s *HostServer) hostClipboardWatchLoop(ctx context.Context) {
	ticker := time.NewTicker(450 * time.Millisecond)
	defer ticker.Stop()

	var lastSeqNum uint32
	var lastFallbackPoll time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if s.activeViewers.Load() <= 0 {
			continue
		}
		s.pollHostClipboardOnce(&lastSeqNum, &lastFallbackPoll)
	}
}

func (s *HostServer) pollHostClipboardOnce(lastSeqNum *uint32, lastFallbackPoll *time.Time) {
	defer func() { _ = recover() }()

	s.mu.RLock()
	customGetter := s.cfg.CustomFileClipboardGetter
	hasCustomInput := s.cfg.CustomInput != nil
	s.mu.RUnlock()

	// In headless unit tests using CustomInput without CustomFileClipboardGetter, do not touch the real desktop OS clipboard.
	if hasCustomInput && customGetter == nil {
		return
	}

	var files []string
	if customGetter != nil {
		files, _ = customGetter()
	} else {
		if seq, supported := hostOSClipboardSequenceNumber(); supported {
			if seq == *lastSeqNum {
				return
			}
			*lastSeqNum = seq
		} else if runtime.GOOS == "windows" {
			if !lastFallbackPoll.IsZero() && time.Since(*lastFallbackPoll) < 5*time.Second {
				return
			}
			*lastFallbackPoll = time.Now()
		}
		files, _ = ReadHostOSClipboardFiles()
	}

	if len(files) > 0 {
		sig := canonicalHostClipPathsSig(files)
		if sig == "" {
			return
		}
		s.hostClipMu.Lock()
		already := (sig == s.lastObservedClipSig || sig == s.lastWrittenClipSig)
		if !already {
			s.lastObservedClipSig = sig
		}
		s.hostClipMu.Unlock()
		if !already {
			_, _ = s.OfferHostFilesToViewers(files)
		}
		return
	}

	// Also auto-sync Host -> Viewer plain text clipboard when changed on the Host!
	s.mu.RLock()
	inp := s.input
	s.mu.RUnlock()
	if inp != nil && !hasCustomInput {
		if txt, err := inp.GetClipboard(); err == nil && txt != "" && len(txt) <= 2*1024*1024 {
			cleanTxt := sysfallback.StripTerminalControlAndANSI(txt)
			s.hostClipMu.Lock()
			sameTxt := (cleanTxt == s.lastObservedClipText || cleanTxt == s.lastWrittenClipText)
			if !sameTxt {
				s.lastObservedClipText = cleanTxt
			}
			s.hostClipMu.Unlock()
			if !sameTxt && cleanTxt != "" {
				s.BroadcastClipboard(cleanTxt)
			}
		}
	}
}

// Keep `path` referenced for cross-OS forward-slash helpers.
var _ = path.Clean

func pruneSupersededClipBatchDirs(parentDir, prefix, keepActiveName string, maxKeep int) {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return
	}
	type dirItem struct {
		name    string
		modTime time.Time
	}
	var matched []dirItem
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || e.Name() == keepActiveName {
			continue
		}
		var mt time.Time
		if info, iErr := e.Info(); iErr == nil {
			mt = info.ModTime()
		}
		matched = append(matched, dirItem{name: e.Name(), modTime: mt})
	}
	keepOther := max(0, maxKeep-1)
	if len(matched) <= keepOther {
		return
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].modTime.Before(matched[j].modTime)
	})
	for i := 0; i < len(matched)-keepOther; i++ {
		_ = os.RemoveAll(filepath.Join(parentDir, matched[i].name))
	}
}
