// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file queue.go
 * @brief Multi-task concurrent SFTP/VFS transfer queue with breakpoint resume, recursive directory sync,
 *        and external local editor file-change auto-upload watcher.
 * @ingroup xferqueue
 */
package xferqueue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
)

// Direction identifies upload (Local -> Remote VFS) vs download (Remote VFS -> Local).
type Direction string

const (
	DirUpload   Direction = "upload"
	DirDownload Direction = "download"
)

// TaskState enumerates the lifecycle states of a queued transfer job.
type TaskState string

const (
	StateQueued    TaskState = "queued"
	StateRunning   TaskState = "running"
	StatePaused    TaskState = "paused"
	StateCompleted TaskState = "completed"
	StateFailed    TaskState = "failed"
	StateCancelled TaskState = "cancelled"
)

// TaskSnapshot is an immutable UI-friendly snapshot of one transfer task.
type TaskSnapshot struct {
	ID          string
	Direction   Direction
	FileName    string
	LocalPath   string
	RemotePath  string
	TargetLabel string
	State       TaskState
	DoneBytes   int64
	TotalBytes  int64
	BytesPerSec int64
	ResumedFrom int64
	ErrorText   string
	UpdatedAt   time.Time
}

type transferJob struct {
	mu          sync.Mutex
	snap        TaskSnapshot
	vfs         protocol.VFSSession
	allowResume bool
	cancelRun   context.CancelFunc
}

// Manager coordinates concurrent VFS upload/download workers (with pause/resume/retry)
// and background external-editor file-save auto-sync watchers.
type Manager struct {
	mu        sync.Mutex
	jobs      []*transferJob
	jobByID   map[string]*transferJob
	wakeCh    chan struct{}
	workers   int
	seq       atomic.Uint64
	onChange  func([]TaskSnapshot)
	workerOnce sync.Once
	closeOnce  sync.Once
	closedCh  chan struct{}

	watchMu   sync.Mutex
	watches   map[string]*externalWatch
	watchRoot string
}

// ExternalWatchSnapshot describes an active remote file opened in a local external editor with auto-upload on save.
type ExternalWatchSnapshot struct {
	ID          string
	RemotePath  string
	LocalTemp   string
	TargetLabel string
	SyncCount   int
	LastSyncAt  string
	LastError   string
}

type externalWatch struct {
	id          string
	vfs         protocol.VFSSession
	remotePath  string
	localTemp   string
	targetLabel string
	lastHash    string
	lastModNano int64
	syncCount   int
	lastSyncAt  string
	lastErr     string
	stopCh      chan struct{}
}

// NewManager creates and starts a concurrent VFS transfer queue manager (`workers` defaults to 3).
func NewManager(workers int, onChange func([]TaskSnapshot)) *Manager {
	if workers < 1 {
		workers = 3
	}
	m := &Manager{
		jobByID:  make(map[string]*transferJob),
		wakeCh:   make(chan struct{}, 16),
		workers:  workers,
		onChange: onChange,
		closedCh: make(chan struct{}),
		watches:  make(map[string]*externalWatch),
	}
	return m
}

// Close cancels all running transfer tasks, stops external-editor watchers, and removes temporary edit files.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.closedCh)
		m.mu.Lock()
		for _, j := range m.jobs {
			j.mu.Lock()
			if j.cancelRun != nil {
				j.cancelRun()
			}
			j.mu.Unlock()
		}
		m.mu.Unlock()

		m.watchMu.Lock()
		for _, w := range m.watches {
			close(w.stopCh)
		}
		m.watches = make(map[string]*externalWatch)
		root := m.watchRoot
		m.watchMu.Unlock()
		if root != "" {
			_ = os.RemoveAll(root)
		}
	})
}

// Snapshots returns immutable snapshots of all transfer tasks in queue order.
func (m *Manager) Snapshots() []TaskSnapshot {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotsLocked()
}

func (m *Manager) snapshotsLocked() []TaskSnapshot {
	out := make([]TaskSnapshot, len(m.jobs))
	for i, j := range m.jobs {
		j.mu.Lock()
		out[i] = j.snap
		j.mu.Unlock()
	}
	return out
}

func (m *Manager) notify() {
	if m == nil || m.onChange == nil {
		return
	}
	snaps := m.Snapshots()
	m.onChange(snaps)
}

func (m *Manager) signalWorker() {
	m.workerOnce.Do(func() {
		for i := 0; i < m.workers; i++ {
			go m.workerLoop()
		}
	})
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// EnqueueSingleFileUpload schedules a single local file for upload to an explicit destination file path `remoteDestFilePath`
// (allowing renamed target filenames when resolving destination collisions).
func (m *Manager) EnqueueSingleFileUpload(vfs protocol.VFSSession, targetLabel, localFilePath, remoteDestFilePath string, allowResume bool) (string, error) {
	st, err := os.Stat(localFilePath)
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return "", errors.New("xferqueue: EnqueueSingleFileUpload requires a regular file")
	}
	id := m.addSingleJob(vfs, DirUpload, targetLabel, localFilePath, remoteDestFilePath, st.Size(), allowResume)
	return id, nil
}

// EnqueueSingleFileDownload schedules a single remote VFS file for download to an explicit local file path `localDestFilePath`.
func (m *Manager) EnqueueSingleFileDownload(vfs protocol.VFSSession, targetLabel, remoteFilePath, localDestFilePath string, totalSize int64, allowResume bool) (string, error) {
	if vfs == nil {
		return "", errors.New("xferqueue: remote VFS session is nil")
	}
	if strings.ContainsRune(localDestFilePath, 0) {
		return "", sysfallback.ErrUnsafeFileName
	}
	base := filepath.Base(localDestFilePath)
	if _, sErr := sysfallback.SanitizeSingleFileName(base); sErr != nil {
		return "", sErr
	}
	if lst, lErr := os.Lstat(localDestFilePath); lErr == nil && lst.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("xferqueue: refusing to overwrite symlink destination %q", localDestFilePath)
	}
	if pst, pErr := os.Lstat(localDestFilePath + ".mytermpart"); pErr == nil && pst.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("xferqueue: refusing symlink staging file %q.mytermpart", localDestFilePath)
	}
	if !allowResume {
		_ = os.Remove(localDestFilePath + ".mytermpart")
	}
	id := m.addSingleJob(vfs, DirDownload, targetLabel, localDestFilePath, remoteFilePath, totalSize, allowResume)
	return id, nil
}

// EnqueueUpload schedules a local file or recursive local directory for upload to `remoteDestDir` on `vfs`.
// If `vfs` is nil, performs a local filesystem queued copy into `remoteDestDir`.
func (m *Manager) EnqueueUpload(vfs protocol.VFSSession, targetLabel, localPath, remoteDestDir string, allowResume bool) ([]string, error) {
	st, err := os.Stat(localPath)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		dst := joinTargetPath(vfs != nil, remoteDestDir, filepath.Base(localPath))
		id := m.addSingleJob(vfs, DirUpload, targetLabel, localPath, dst, st.Size(), allowResume)
		return []string{id}, nil
	}

	// Recursive directory upload (S3/OSS-optimized: only empty folders emit 0-byte dir/ markers on S3/OSS)
	baseDirName := filepath.Base(filepath.Clean(localPath))
	targetRoot := joinTargetPath(vfs != nil, remoteDestDir, baseDirName)
	isObjectStore := vfs != nil && strings.EqualFold(vfs.Protocol(), "s3")
	var ids []string
	err = filepath.WalkDir(localPath, func(curPath string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		rel, rErr := filepath.Rel(localPath, curPath)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			dirDst := targetRoot
			if relSlash != "." && relSlash != "" {
				dirDst = joinTargetPath(vfs != nil, targetRoot, relSlash)
			}
			if vfs != nil {
				needMkdir := !isObjectStore
				if isObjectStore {
					children, rdErr := os.ReadDir(curPath)
					needMkdir = rdErr == nil && len(children) == 0
				}
				if needMkdir {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					if mkErr := vfs.MkdirAll(ctx, dirDst, 0755); mkErr != nil && isObjectStore {
						cancel()
						return mkErr
					}
					cancel()
				}
			} else {
				_ = os.MkdirAll(dirDst, 0755)
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			stTarget, sErr := os.Stat(curPath)
			if sErr != nil || stTarget.IsDir() {
				return nil
			}
			fileDst := joinTargetPath(vfs != nil, targetRoot, relSlash)
			ids = append(ids, m.addSingleJob(vfs, DirUpload, targetLabel, curPath, fileDst, stTarget.Size(), allowResume))
			return nil
		}
		fi, iErr := d.Info()
		var sz int64
		if iErr == nil && fi != nil {
			sz = fi.Size()
		}
		fileDst := joinTargetPath(vfs != nil, targetRoot, relSlash)
		ids = append(ids, m.addSingleJob(vfs, DirUpload, targetLabel, curPath, fileDst, sz, allowResume))
		return nil
	})
	return ids, err
}

// EnqueueDownload schedules a remote VFS file or recursive remote VFS directory for download to `localDestPath`
// (when downloading a single file, `localDestPath` is the full destination file path; for a remote directory, it is the local parent/target directory).
func (m *Manager) EnqueueDownload(vfs protocol.VFSSession, targetLabel, remotePath, localDestPath string, allowResume bool) ([]string, error) {
	if vfs == nil {
		return nil, errors.New("xferqueue: remote VFS session is nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	st, err := vfs.Stat(ctx, remotePath)
	cancel()
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(localDestPath, 0) {
		return nil, sysfallback.ErrUnsafeFileName
	}
	if !st.IsDir {
		base := filepath.Base(localDestPath)
		if _, sErr := sysfallback.SanitizeSingleFileName(base); sErr != nil {
			return nil, sErr
		}
		if lst, lErr := os.Lstat(localDestPath); lErr == nil && lst.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("xferqueue: refusing to overwrite symlink destination %q", localDestPath)
		}
		if pst, pErr := os.Lstat(localDestPath + ".mytermpart"); pErr == nil && pst.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("xferqueue: refusing symlink staging file %q.mytermpart", localDestPath)
		}
		id := m.addSingleJob(vfs, DirDownload, targetLabel, localDestPath, remotePath, st.Size, allowResume)
		return []string{id}, nil
	}

	absRoot, err := filepath.Abs(localDestPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absRoot, 0755); err != nil {
		return nil, err
	}
	var ids []string
	if err := m.walkRemoteDirEnqueue(vfs, targetLabel, remotePath, absRoot, "", allowResume, &ids, 0); err != nil {
		return ids, err
	}
	return ids, nil
}

func (m *Manager) walkRemoteDirEnqueue(
	vfs protocol.VFSSession,
	targetLabel, remoteDir, rootLocalDir, relSubPath string,
	allowResume bool,
	ids *[]string,
	depth int,
) error {
	if depth > 16 {
		return nil
	}
	curLocalDir, err := sysfallback.ConfineLocalPathWithSymlinkCheck(rootLocalDir, relSubPath, false)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(curLocalDir, 0755); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	entries, err := vfs.ReadDir(ctx, remoteDir)
	cancel()
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if ent.Name == "" || ent.Name == "." || ent.Name == ".." {
			continue
		}
		safeName, sErr := sysfallback.SanitizeSingleFileName(ent.Name)
		if sErr != nil {
			return fmt.Errorf("xferqueue: rejected untrusted remote entry %q: %w", ent.Name, sErr)
		}
		nextRel := safeName
		if relSubPath != "" {
			nextRel = relSubPath + "/" + safeName
		}
		lChild, cErr := sysfallback.ConfineLocalPathWithSymlinkCheck(rootLocalDir, nextRel, false)
		if cErr != nil {
			return fmt.Errorf("xferqueue: rejected escaping destination for %q: %w", ent.Name, cErr)
		}
		rChild := path.Join(remoteDir, safeName)
		if ent.IsDir {
			if err := m.walkRemoteDirEnqueue(vfs, targetLabel, rChild, rootLocalDir, nextRel, allowResume, ids, depth+1); err != nil {
				return err
			}
			continue
		}
		*ids = append(*ids, m.addSingleJob(vfs, DirDownload, targetLabel, lChild, rChild, ent.Size, allowResume))
	}
	return nil
}

func (m *Manager) addSingleJob(
	vfs protocol.VFSSession,
	dir Direction,
	targetLabel, localPath, remotePath string,
	totalBytes int64,
	allowResume bool,
) string {
	id := fmt.Sprintf("xfer-%d", m.seq.Add(1))
	fname := filepath.Base(localPath)
	if dir == DirDownload {
		fname = path.Base(remotePath)
	}
	job := &transferJob{
		vfs:         vfs,
		allowResume: allowResume,
		snap: TaskSnapshot{
			ID:          id,
			Direction:   dir,
			FileName:    fname,
			LocalPath:   localPath,
			RemotePath:  remotePath,
			TargetLabel: targetLabel,
			State:       StateQueued,
			TotalBytes:  totalBytes,
			UpdatedAt:   time.Now(),
		},
	}
	m.mu.Lock()
	m.jobs = append(m.jobs, job)
	m.jobByID[id] = job
	m.mu.Unlock()
	m.notify()
	m.signalWorker()
	return id
}

// PauseTask pauses a queued or actively running task, preserving transferred bytes on disk/remote for breakpoint resume.
func (m *Manager) PauseTask(id string) {
	job := m.lookup(id)
	if job == nil {
		return
	}
	job.mu.Lock()
	switch job.snap.State {
	case StateQueued:
		job.snap.State = StatePaused
		job.snap.UpdatedAt = time.Now()
	case StateRunning:
		job.snap.State = StatePaused
		job.snap.UpdatedAt = time.Now()
		if job.cancelRun != nil {
			job.cancelRun()
		}
	}
	job.mu.Unlock()
	m.notify()
}

// ResumeTask resumes a paused or failed transfer task from its last written byte offset (`allowResume = true`).
func (m *Manager) ResumeTask(id string) {
	job := m.lookup(id)
	if job == nil {
		return
	}
	job.mu.Lock()
	if job.snap.State == StatePaused || job.snap.State == StateFailed || job.snap.State == StateCancelled {
		job.allowResume = true
		job.snap.State = StateQueued
		job.snap.ErrorText = ""
		job.snap.UpdatedAt = time.Now()
	}
	job.mu.Unlock()
	m.notify()
	m.signalWorker()
}

// CancelTask cancels a queued, paused, or running task.
func (m *Manager) CancelTask(id string) {
	job := m.lookup(id)
	if job == nil {
		return
	}
	job.mu.Lock()
	if job.snap.State == StateQueued || job.snap.State == StateRunning || job.snap.State == StatePaused {
		job.snap.State = StateCancelled
		job.snap.UpdatedAt = time.Now()
		if job.cancelRun != nil {
			job.cancelRun()
		}
	}
	job.mu.Unlock()
	m.notify()
}

// ClearFinished removes all completed and cancelled tasks from the queue list.
func (m *Manager) ClearFinished() {
	if m == nil {
		return
	}
	m.mu.Lock()
	kept := make([]*transferJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		j.mu.Lock()
		st := j.snap.State
		id := j.snap.ID
		j.mu.Unlock()
		if st == StateCompleted || st == StateCancelled {
			delete(m.jobByID, id)
			continue
		}
		kept = append(kept, j)
	}
	m.jobs = kept
	m.mu.Unlock()
	m.notify()
}

func (m *Manager) lookup(id string) *transferJob {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.jobByID[id]
}

func (m *Manager) nextQueuedJob() (*transferJob, context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.jobs {
		j.mu.Lock()
		if j.snap.State == StateQueued {
			ctx, cancel := context.WithCancel(context.Background())
			j.snap.State = StateRunning
			j.snap.ErrorText = ""
			j.snap.UpdatedAt = time.Now()
			j.cancelRun = cancel
			j.mu.Unlock()
			return j, ctx
		}
		j.mu.Unlock()
	}
	return nil, nil
}

func (m *Manager) workerLoop() {
	for {
		select {
		case <-m.closedCh:
			return
		default:
		}
		job, ctx := m.nextQueuedJob()
		if job == nil {
			select {
			case <-m.closedCh:
				return
			case <-m.wakeCh:
				continue
			}
		}
		m.notify()
		m.executeJob(ctx, job)
		// Check immediately for more queued items
		m.signalWorker()
	}
}

func (m *Manager) executeJob(ctx context.Context, job *transferJob) {
	job.mu.Lock()
	dir := job.snap.Direction
	localPath := job.snap.LocalPath
	remotePath := job.snap.RemotePath
	vfs := job.vfs
	resume := job.allowResume
	cancel := job.cancelRun
	job.mu.Unlock()
	defer func() {
		if cancel != nil {
			cancel()
		}
	}()

	var err error
	if dir == DirDownload {
		err = m.runDownload(ctx, job, vfs, remotePath, localPath, resume)
	} else {
		err = m.runUpload(ctx, job, vfs, localPath, remotePath, resume)
	}

	job.mu.Lock()
	job.cancelRun = nil
	if job.snap.State == StatePaused || job.snap.State == StateCancelled {
		// Keep user-requested Paused or Cancelled state intact!
		job.snap.BytesPerSec = 0
		job.snap.UpdatedAt = time.Now()
		job.mu.Unlock()
		m.notify()
		return
	}
	if err != nil {
		job.snap.State = StateFailed
		job.snap.ErrorText = err.Error()
		job.snap.BytesPerSec = 0
	} else {
		job.snap.State = StateCompleted
		if job.snap.TotalBytes > 0 {
			job.snap.DoneBytes = job.snap.TotalBytes
		}
		job.snap.ErrorText = ""
	}
	job.snap.UpdatedAt = time.Now()
	job.mu.Unlock()
	m.notify()
}

func (m *Manager) runDownload(
	ctx context.Context,
	job *transferJob,
	vfs protocol.VFSSession,
	remotePath, localPath string,
	allowResume bool,
) error {
	if vfs == nil {
		return errors.New("remote VFS session disconnected")
	}
	if err := os.MkdirAll(filepath.Dir(localPath), 0755); err != nil {
		return err
	}

	stCtx, stCancel := context.WithTimeout(ctx, 20*time.Second)
	rInfo, stErr := vfs.Stat(stCtx, remotePath)
	stCancel()
	var totalSize int64
	if stErr == nil {
		totalSize = rInfo.Size
	}

	partPath := localPath + ".mytermpart"
	var offset int64
	if allowResume {
		if fi, pErr := os.Stat(partPath); pErr == nil && !fi.IsDir() {
			if totalSize == 0 || fi.Size() < totalSize {
				offset = fi.Size()
			} else if totalSize > 0 && fi.Size() == totalSize {
				return os.Rename(partPath, localPath)
			}
		}
	}

	rc, err := vfs.OpenReader(ctx, remotePath, offset)
	if err != nil && offset > 0 {
		// Backend may not support offset seek (e.g. TFTP) -> restart cleanly from 0
		offset = 0
		rc, err = vfs.OpenReader(ctx, remotePath, 0)
	}
	if err != nil {
		return err
	}
	defer rc.Close()

	if lst, lErr := os.Lstat(localPath); lErr == nil && lst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("xferqueue: refusing to overwrite symlink destination %q", localPath)
	}
	if pst, pErr := os.Lstat(partPath); pErr == nil && pst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("xferqueue: refusing symlink staging file %q", partPath)
	}
	flags := os.O_CREATE | os.O_WRONLY
	if offset > 0 {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	outF, err := os.OpenFile(partPath, flags, 0600)
	if err != nil {
		return err
	}

	job.mu.Lock()
	if totalSize > 0 {
		job.snap.TotalBytes = totalSize
	}
	job.snap.ResumedFrom = offset
	job.snap.DoneBytes = offset
	job.mu.Unlock()
	m.notify()

	copyErr := m.streamWithProgress(ctx, job, rc, outF, offset)
	closeErr := outF.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(partPath, localPath)
}

func (m *Manager) runUpload(
	ctx context.Context,
	job *transferJob,
	vfs protocol.VFSSession,
	localPath, remotePath string,
	allowResume bool,
) error {
	srcF, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer srcF.Close()

	st, err := srcF.Stat()
	if err != nil {
		return err
	}
	totalSize := st.Size()

	if vfs == nil {
		if err := os.MkdirAll(filepath.Dir(remotePath), 0755); err != nil {
			return err
		}
		dstF, cErr := os.Create(remotePath)
		if cErr != nil {
			return cErr
		}
		copyErr := m.streamWithProgress(ctx, job, srcF, dstF, 0)
		closeErr := dstF.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}

	var offset int64
	if allowResume && totalSize > 0 {
		stCtx, stCancel := context.WithTimeout(ctx, 15*time.Second)
		rInfo, rErr := vfs.Stat(stCtx, remotePath)
		stCancel()
		if rErr == nil && !rInfo.IsDir && rInfo.Size > 0 && rInfo.Size < totalSize {
			if _, sErr := srcF.Seek(rInfo.Size, io.SeekStart); sErr == nil {
				offset = rInfo.Size
			}
		}
	}

	if !strings.EqualFold(vfs.Protocol(), "s3") {
		_ = vfs.MkdirAll(ctx, path.Dir(remotePath), 0755)
	}
	wc, err := vfs.OpenWriter(ctx, remotePath, protocol.WriteOptions{
		Perm:      0644,
		Overwrite: offset == 0,
		Append:    offset > 0,
		TotalSize: totalSize,
	})
	if err != nil && offset > 0 {
		// Retry from offset 0 if VFS backend doesn't support Append
		_, _ = srcF.Seek(0, io.SeekStart)
		offset = 0
		wc, err = vfs.OpenWriter(ctx, remotePath, protocol.WriteOptions{
			Perm:      0644,
			Overwrite: true,
			TotalSize: totalSize,
		})
	}
	if err != nil {
		return err
	}

	job.mu.Lock()
	job.snap.TotalBytes = totalSize
	job.snap.ResumedFrom = offset
	job.snap.DoneBytes = offset
	job.mu.Unlock()
	m.notify()

	copyErr := m.streamWithProgress(ctx, job, srcF, wc, offset)
	closeErr := wc.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func (m *Manager) streamWithProgress(ctx context.Context, job *transferJob, r io.Reader, w io.Writer, startOffset int64) error {
	buf := make([]byte, 32*1024)
	done := startOffset
	started := time.Now()
	lastNotify := started

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		n, rErr := r.Read(buf)
		if n > 0 {
			nw, wErr := w.Write(buf[:n])
			done += int64(nw)
			if wErr != nil {
				return wErr
			}
			if nw != n {
				return io.ErrShortWrite
			}
			now := time.Now()
			if now.Sub(lastNotify) >= 60*time.Millisecond {
				elapsed := now.Sub(started).Seconds()
				var bps int64
				if elapsed > 0.005 {
					bps = int64(float64(done-startOffset) / elapsed)
				}
				job.mu.Lock()
				job.snap.DoneBytes = done
				job.snap.BytesPerSec = bps
				job.snap.UpdatedAt = now
				job.mu.Unlock()
				lastNotify = now
				m.notify()
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				elapsed := time.Since(started).Seconds()
				var bps int64
				if elapsed > 0.001 {
					bps = int64(float64(done-startOffset) / elapsed)
				}
				job.mu.Lock()
				job.snap.DoneBytes = done
				job.snap.BytesPerSec = bps
				job.snap.UpdatedAt = time.Now()
				job.mu.Unlock()
				return nil
			}
			return rErr
		}
	}
}

func joinTargetPath(isRemoteVFS bool, baseDir, name string) string {
	if isRemoteVFS {
		if baseDir == "" {
			return name
		}
		return path.Join(baseDir, name)
	}
	return filepath.Join(baseDir, name)
}

// ============================================================================
// 2. External Local Editor Auto-Upload File Watcher
// ============================================================================

// WatchSnapshots returns active external-editor auto-sync file sessions.
func (m *Manager) WatchSnapshots() []ExternalWatchSnapshot {
	if m == nil {
		return nil
	}
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	out := make([]ExternalWatchSnapshot, 0, len(m.watches))
	for _, w := range m.watches {
		out = append(out, ExternalWatchSnapshot{
			ID:          w.id,
			RemotePath:  w.remotePath,
			LocalTemp:   w.localTemp,
			TargetLabel: w.targetLabel,
			SyncCount:   w.syncCount,
			LastSyncAt:  w.lastSyncAt,
			LastError:   w.lastErr,
		})
	}
	return out
}

// StartExternalEdit downloads `remotePath` from `vfs` into an isolated `0700` local staging directory
// and polls for local disk saves, automatically uploading changed content back to `remotePath`!
// Returns `(localTempFilePath, error)` so the caller can open `localTempFilePath` in the user's editor.
func (m *Manager) StartExternalEdit(
	ctx context.Context,
	vfs protocol.VFSSession,
	targetLabel, remotePath string,
	onSynced func(remotePath string, bytesWritten int, syncErr error),
) (string, error) {
	if m == nil || vfs == nil {
		return "", errors.New("xferqueue: active remote VFS session required")
	}

	m.watchMu.Lock()
	if m.watchRoot == "" {
		dir, err := os.MkdirTemp("", "myterm-extedit-*")
		if err != nil {
			m.watchMu.Unlock()
			return "", err
		}
		_ = os.Chmod(dir, 0700)
		m.watchRoot = dir
	}
	root := m.watchRoot
	watchKey := targetLabel + "::" + remotePath
	if existing, ok := m.watches[watchKey]; ok {
		localP := existing.localTemp
		m.watchMu.Unlock()
		return localP, nil
	}
	m.watchMu.Unlock()

	const maxExternalWatchBytes int64 = 64 * 1024 * 1024
	rc, err := vfs.OpenReader(ctx, remotePath, 0)
	if err != nil {
		return "", err
	}
	content, err := io.ReadAll(io.LimitReader(rc, maxExternalWatchBytes+1))
	_ = rc.Close()
	if err != nil {
		return "", err
	}
	if int64(len(content)) > maxExternalWatchBytes {
		return "", fmt.Errorf("xferqueue: remote file exceeds %d MiB external-editor watch limit", maxExternalWatchBytes/(1024*1024))
	}

	sum := sha256Hex(content)
	subHash := sha256Hex([]byte(watchKey))[:10]
	subDir := filepath.Join(root, subHash)
	if err := os.MkdirAll(subDir, 0700); err != nil {
		return "", err
	}
	baseName := sysfallback.CoerceSafeSingleFileName(remotePath, "remote_file.txt")
	if strings.HasPrefix(baseName, "-") {
		baseName = "file_" + baseName
	}
	localTemp, cErr := sysfallback.ConfineLocalPathWithSymlinkCheck(subDir, baseName, false)
	if cErr != nil {
		return "", cErr
	}
	if err := os.WriteFile(localTemp, content, 0600); err != nil {
		return "", err
	}
	fi, _ := os.Stat(localTemp)
	var modNano int64
	if fi != nil {
		modNano = fi.ModTime().UnixNano()
	}

	w := &externalWatch{
		id:          subHash,
		vfs:         vfs,
		remotePath:  remotePath,
		localTemp:   localTemp,
		targetLabel: targetLabel,
		lastHash:    sum,
		lastModNano: modNano,
		stopCh:      make(chan struct{}),
	}

	m.watchMu.Lock()
	if existing, ok := m.watches[watchKey]; ok {
		localP := existing.localTemp
		m.watchMu.Unlock()
		return localP, nil
	}
	m.watches[watchKey] = w
	m.watchMu.Unlock()

	go m.pollExternalEditLoop(watchKey, w, onSynced)
	return localTemp, nil
}

// StopExternalEdit stops watching a staged file.
func (m *Manager) StopExternalEdit(watchID string) {
	if m == nil {
		return
	}
	m.watchMu.Lock()
	for k, w := range m.watches {
		if w.id == watchID || k == watchID {
			close(w.stopCh)
			delete(m.watches, k)
			break
		}
	}
	m.watchMu.Unlock()
}

func (m *Manager) pollExternalEditLoop(
	_ string,
	w *externalWatch,
	onSynced func(remotePath string, bytesWritten int, syncErr error),
) {
	ticker := time.NewTicker(450 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.closedCh:
			return
		case <-w.stopCh:
			return
		case <-ticker.C:
			fi, err := os.Stat(w.localTemp)
			if err != nil || fi.IsDir() {
				continue
			}
			// Check either mtime change or content change (some editors rewrite atomically within same ms)
			data, rErr := os.ReadFile(w.localTemp)
			if rErr != nil {
				continue
			}
			curHash := sha256Hex(data)
			m.watchMu.Lock()
			unchanged := curHash == w.lastHash
			m.watchMu.Unlock()
			if unchanged {
				continue
			}

			upCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			wc, wErr := w.vfs.OpenWriter(upCtx, w.remotePath, protocol.WriteOptions{
				Perm:      0644,
				Overwrite: true,
				TotalSize: int64(len(data)),
			})
			if wErr == nil {
				_, wErr = wc.Write(data)
				if cErr := wc.Close(); wErr == nil {
					wErr = cErr
				}
			}
			cancel()

			m.watchMu.Lock()
			if wErr == nil {
				w.lastHash = curHash
				w.lastModNano = fi.ModTime().UnixNano()
				w.syncCount++
				w.lastSyncAt = time.Now().Format("15:04:05")
				w.lastErr = ""
			} else {
				w.lastErr = wErr.Error()
			}
			m.watchMu.Unlock()

			if onSynced != nil {
				onSynced(w.remotePath, len(data), wErr)
			}
		}
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// FormatTransferSummary formats a concise progress line for UI display.
func FormatTransferSummary(s TaskSnapshot) string {
	pct := 0
	if s.TotalBytes > 0 {
		pct = int((s.DoneBytes * 100) / s.TotalBytes)
		if pct > 100 {
			pct = 100
		}
	} else if s.State == StateCompleted {
		pct = 100
	}
	arrow := "↑"
	if s.Direction == DirDownload {
		arrow = "↓"
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s [%s] %d%% (%d/%d B)",
		arrow, s.FileName, s.State, pct, s.DoneBytes, s.TotalBytes))
}
