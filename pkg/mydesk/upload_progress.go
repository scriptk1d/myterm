/**
 * @file upload_progress.go
 * @brief Byte-level streaming upload helper (`UploadLocalFilesWithProgress`) for MyDesk E2EE VFS.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"myterm/pkg/protocol"
)

// VFSUploadProgressFunc reports live byte-level progress during `UploadLocalFilesWithProgress`.
type VFSUploadProgressFunc func(fileName string, doneBytes, totalBytes int64, doneFiles, totalFiles int)

// UploadLocalFilesWithProgress recursively uploads one or more local files or directories into `remoteTargetDir`
// over the active E2EE MyDesk VFS stream while reporting real-time byte-level progress via `onProgress`.
func (c *ClientSession) UploadLocalFilesWithProgress(
	ctx context.Context,
	localPaths []string,
	remoteTargetDir string,
	onProgress VFSUploadProgressFunc,
) (int, error) {
	if !c.waitForInitialFilesPermission(ctx) {
		return 0, ErrVFSDisabled
	}
	dstTrim := strings.TrimSpace(remoteTargetDir)
	if dstTrim == "" {
		if pwd, err := c.Pwd(ctx); err == nil && pwd != "" {
			dstTrim = pwd
		}
	}
	dstBase := normalizeVirtualPath(dstTrim)

	type planEntry struct {
		localSrc string
		virtDst  string
		isDir    bool
		size     int64
		perm     os.FileMode
	}
	var plan []planEntry
	var totalBytes int64
	var totalFiles int

	var scanOne func(localSrc, virtDst string) error
	scanOne = func(localSrc, virtDst string) error {
		fi, err := os.Stat(localSrc)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			plan = append(plan, planEntry{localSrc: localSrc, virtDst: virtDst, isDir: true})
			entries, err := os.ReadDir(localSrc)
			if err != nil {
				return err
			}
			for _, de := range entries {
				if err := scanOne(filepath.Join(localSrc, de.Name()), path.Join(virtDst, de.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		perm := fi.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		sz := max(int64(0), fi.Size())
		totalBytes += sz
		totalFiles++
		plan = append(plan, planEntry{
			localSrc: localSrc,
			virtDst:  virtDst,
			isDir:    false,
			size:     sz,
			perm:     perm,
		})
		return nil
	}

	for _, lp := range localPaths {
		cleanLocal := strings.TrimSpace(lp)
		if cleanLocal == "" {
			continue
		}
		baseName := filepath.Base(cleanLocal)
		if baseName == "" || baseName == "." || baseName == string(filepath.Separator) {
			continue
		}
		if err := scanOne(cleanLocal, path.Join(dstBase, baseName)); err != nil {
			return 0, err
		}
	}

	uploaded := 0
	doneFiles := 0
	var doneBytes int64
	lastReport := time.Time{}

	report := func(fileName string, force bool) {
		if onProgress == nil {
			return
		}
		now := time.Now()
		if !force && !lastReport.IsZero() && now.Sub(lastReport) < 40*time.Millisecond {
			return
		}
		lastReport = now
		onProgress(fileName, doneBytes, totalBytes, doneFiles, max(1, totalFiles))
	}

	buf := make([]byte, mydeskVFSChunkSize)
	for _, item := range plan {
		if item.isDir {
			if err := c.MkdirAll(ctx, item.virtDst, 0o755); err != nil {
				return uploaded, err
			}
			uploaded++
			continue
		}
		fileName := filepath.Base(item.localSrc)
		report(fileName, true)

		inF, err := os.Open(item.localSrc)
		if err != nil {
			return uploaded, err
		}
		wr, err := c.OpenWriter(ctx, item.virtDst, protocol.WriteOptions{
			Perm:      item.perm,
			Overwrite: true,
			TotalSize: item.size,
		})
		if err != nil {
			_ = inF.Close()
			return uploaded, err
		}

		for {
			select {
			case <-ctx.Done():
				_ = inF.Close()
				_ = wr.Close()
				return uploaded, ctx.Err()
			default:
			}
			n, rErr := inF.Read(buf)
			if n > 0 {
				nw, wErr := wr.Write(buf[:n])
				doneBytes += int64(nw)
				report(fileName, false)
				if wErr != nil {
					_ = inF.Close()
					_ = wr.Close()
					return uploaded, wErr
				}
				if nw != n {
					_ = inF.Close()
					_ = wr.Close()
					return uploaded, io.ErrShortWrite
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				_ = inF.Close()
				_ = wr.Close()
				return uploaded, rErr
			}
		}
		_ = inF.Close()
		if err := wr.Close(); err != nil {
			return uploaded, err
		}
		uploaded++
		doneFiles++
		report(fileName, true)
	}
	return uploaded, nil
}
