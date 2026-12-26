/**
 * @file shell.go
 * @brief End-to-end encrypted multiplexed Interactive Remote PTY Shell (`protocol.StreamSession` &
 *        `remotedesk.DesktopPowerShellSession`) and quick command runner over `MRDP v1` (`ChaCha20-Poly1305`),
 *        powered by pure-Go `pkg/vtterm/pty` across Linux, macOS, and Windows ConPTY.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/vtterm/pty"
	"myterm/pkg/sysfallback"
)

// ErrRemoteShellDisabled indicates that interactive shell / command execution is disabled on the remote MyDesk Host.
var ErrRemoteShellDisabled = errors.New("mydesk shell: remote terminal is disabled by host")

type shellOpenRequest struct {
	ChanID uint32 `json:"chan_id"`
	Cols   uint16 `json:"cols"`
	Rows   uint16 `json:"rows"`
}

type shellExecRequest struct {
	ReqID   uint64 `json:"req_id"`
	Command string `json:"command"`
}

type shellExecResponse struct {
	ReqID  uint64 `json:"req_id"`
	Output string `json:"output,omitempty"`
	Err    string `json:"err,omitempty"`
}

var _ remotedesk.DesktopPowerShellSession = (*ClientSession)(nil)

func resolveDefaultHostShell() (string, []string) {
	return sysfallback.ResolveHostInteractiveShell()
}

func (s *HostServer) handleShellOpen(v *hostViewer, payload []byte) {
	var req shellOpenRequest
	if err := json.Unmarshal(payload, &req); err != nil || req.ChanID == 0 {
		return
	}
	sendClose := func(reason string) {
		msg := make([]byte, 4+len(reason))
		binary.BigEndian.PutUint32(msg[0:4], req.ChanID)
		copy(msg[4:], reason)
		_ = v.encConn.WriteMessage(MsgShellClose, msg)
	}

	if !s.viewerCanShell(v) {
		sendClose(ErrRemoteShellDisabled.Error())
		return
	}

	shPath, shArgs := resolveDefaultHostShell()
	userTok, env, workDir, closeTok := PrepareInteractiveUserShellOptions(s.SharedRootDir())
	cols := int(req.Cols)
	rows := int(req.Rows)
	if cols <= 0 {
		cols = 110
	}
	if rows <= 0 {
		rows = 32
	}

	env = append(env, "TERM=xterm-256color", "COLORTERM=truecolor")

	proc, err := pty.Start(pty.Options{
		Path:      shPath,
		Args:      shArgs,
		Dir:       workDir,
		Env:       env,
		Cols:      cols,
		Rows:      rows,
		UserToken: userTok,
	})
	closeTok()
	if err != nil {
		sendClose(err.Error())
		return
	}

	v.shellsMu.Lock()
	if v.closed.Load() {
		v.shellsMu.Unlock()
		_ = proc.Close()
		return
	}
	if v.shells == nil {
		v.shells = make(map[uint32]*pty.PTY)
	}
	if old := v.shells[req.ChanID]; old != nil {
		_ = old.Close()
	}
	v.shells[req.ChanID] = proc
	v.shellsMu.Unlock()

	// Confirm channel open with an empty MsgShellOpen echo `[chanID(4B)]`
	var ack [4]byte
	binary.BigEndian.PutUint32(ack[0:4], req.ChanID)
	_ = v.encConn.WriteMessage(MsgShellOpen, ack[:])

	go func(cid uint32, p *pty.PTY) {
		defer func() {
			_ = p.Close()
			v.shellsMu.Lock()
			if v.shells[cid] == p {
				delete(v.shells, cid)
			}
			v.shellsMu.Unlock()
			if !v.closed.Load() {
				var fin [4]byte
				binary.BigEndian.PutUint32(fin[0:4], cid)
				_ = v.encConn.WriteMessage(MsgShellClose, fin[:])
			}
		}()

		buf := make([]byte, 16*1024)
		for {
			n, rErr := p.Read(buf)
			if n > 0 {
				pkt := make([]byte, 4+n)
				binary.BigEndian.PutUint32(pkt[0:4], cid)
				copy(pkt[4:], buf[:n])
				if wErr := v.encConn.WriteMessage(MsgShellData, pkt); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}(req.ChanID, proc)
}

func (s *HostServer) handleShellData(v *hostViewer, payload []byte) {
	if !s.viewerCanShell(v) || len(payload) <= 4 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	v.shellsMu.Lock()
	proc := v.shells[cid]
	v.shellsMu.Unlock()
	if proc != nil {
		_, _ = proc.Write(payload[4:])
	}
}

func (s *HostServer) handleShellResize(v *hostViewer, payload []byte) {
	if !s.viewerCanShell(v) || len(payload) < 8 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	cols := int(binary.BigEndian.Uint16(payload[4:6]))
	rows := int(binary.BigEndian.Uint16(payload[6:8]))
	v.shellsMu.Lock()
	proc := v.shells[cid]
	v.shellsMu.Unlock()
	if proc != nil && cols > 0 && rows > 0 {
		_ = proc.Resize(cols, rows, cols*9, rows*18)
	}
}

func (s *HostServer) handleShellClose(v *hostViewer, payload []byte) {
	if len(payload) < 4 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	v.shellsMu.Lock()
	proc := v.shells[cid]
	delete(v.shells, cid)
	v.shellsMu.Unlock()
	if proc != nil {
		_ = proc.Close()
	}
}

func (s *HostServer) handleShellExec(v *hostViewer, payload []byte) {
	var req shellExecRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return
	}
	sendResp := func(outStr, errStr string) {
		raw, mErr := json.Marshal(shellExecResponse{
			ReqID:  req.ReqID,
			Output: outStr,
			Err:    errStr,
		})
		if mErr == nil {
			_ = v.encConn.WriteMessage(MsgShellExecResp, raw)
		}
	}

	if !s.viewerCanShell(v) {
		sendResp("", ErrRemoteShellDisabled.Error())
		return
	}
	cmdText := strings.TrimSpace(req.Command)
	if cmdText == "" {
		sendResp("", "")
		return
	}

	func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		var cmd *exec.Cmd
		if runtime.GOOS == "windows" {
			if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
				enc := sysfallback.EncodePowerShellUTF16LEBase64(cmdText)
				cmd = exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", enc)
			} else {
				cmd = exec.CommandContext(ctx, sysfallback.ResolveHostWindowsCmdExe(), "/d", "/s", "/c", sysfallback.PrependCmdUTF8(cmdText))
			}
		} else {
			cmd = exec.CommandContext(ctx, sysfallback.ResolveHostShCommand(), "-c", sysfallback.PrependStandardPOSIXPath(cmdText))
		}
		userTok, userEnv, workDir, closeTok := PrepareInteractiveUserShellOptions(s.SharedRootDir())
		defer closeTok()
		sysfallback.HideSubprocessWindow(cmd)
		applyCmdUserToken(cmd, userTok)
		cmd.Dir = workDir
		if len(userEnv) > 0 {
			cmd.Env = userEnv
		}
		outBuf := &cappedShellOutputBuffer{limit: 4 << 20}
		cmd.Stdout = outBuf
		cmd.Stderr = outBuf
		err := cmd.Run()
		errStr := ""
		if err != nil {
			errStr = err.Error()
		}
		out := outBuf.Bytes()
		outStr := string(out)
		if runtime.GOOS == "windows" {
			outStr = sysfallback.NormalizeWindowsCommandOutput(out)
		}
		sendResp(outStr, errStr)
	}()
}

// RemoteShellStream implements `protocol.StreamSession` over a multiplexed E2EE MyDesk channel.
type RemoteShellStream struct {
	id      string
	uri     string
	chanID  uint32
	parent  *ClientSession
	pr      *io.PipeReader
	pw      *io.PipeWriter
	started time.Time

	rxBytes  atomic.Uint64
	txBytes  atomic.Uint64
	rxFrames atomic.Uint64
	txFrames atomic.Uint64
	seq      atomic.Uint64

	mu        sync.RWMutex
	state     protocol.SessionState
	taps      []func(protocol.Frame)
	listeners []func(protocol.SessionState, error)
	readyCh   chan error
	readyOnce sync.Once
	closeOnce sync.Once
}

var _ protocol.StreamSession = (*RemoteShellStream)(nil)

func (rs *RemoteShellStream) ID() string                    { return rs.id }
func (rs *RemoteShellStream) Protocol() string              { return "mydesk-sh" }
func (rs *RemoteShellStream) URI() string                   { return rs.uri }
func (rs *RemoteShellStream) SetControlLine(_ protocol.ControlLine, _ bool) error {
	return protocol.ErrUnsupportedFeature
}
func (rs *RemoteShellStream) ControlLines() (map[protocol.ControlLine]bool, error) {
	return nil, protocol.ErrUnsupportedFeature
}
func (rs *RemoteShellStream) SendBreak(_ time.Duration) error {
	return protocol.ErrUnsupportedFeature
}

func (rs *RemoteShellStream) State() protocol.SessionState {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.state
}

func (rs *RemoteShellStream) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:     rs.rxBytes.Load(),
		TXBytes:     rs.txBytes.Load(),
		RXFrames:    rs.rxFrames.Load(),
		TXFrames:    rs.txFrames.Load(),
		ActivePeers: 1,
		StartedAt:   rs.started,
	}
}

func (rs *RemoteShellStream) OnStateChange(fn func(protocol.SessionState, error)) func() {
	if fn == nil {
		return func() {}
	}
	rs.mu.Lock()
	idx := len(rs.listeners)
	rs.listeners = append(rs.listeners, fn)
	rs.mu.Unlock()
	return func() {
		rs.mu.Lock()
		if idx >= 0 && idx < len(rs.listeners) {
			rs.listeners[idx] = nil
		}
		rs.mu.Unlock()
	}
}

func (rs *RemoteShellStream) Tap(fn func(protocol.Frame)) func() {
	if fn == nil {
		return func() {}
	}
	rs.mu.Lock()
	idx := len(rs.taps)
	rs.taps = append(rs.taps, fn)
	rs.mu.Unlock()
	return func() {
		rs.mu.Lock()
		if idx >= 0 && idx < len(rs.taps) {
			rs.taps[idx] = nil
		}
		rs.mu.Unlock()
	}
}

func (rs *RemoteShellStream) emitFrame(dir protocol.Direction, data []byte) {
	rs.mu.RLock()
	if len(rs.taps) == 0 {
		rs.mu.RUnlock()
		return
	}
	subs := make([]func(protocol.Frame), len(rs.taps))
	copy(subs, rs.taps)
	rs.mu.RUnlock()

	cp := append([]byte(nil), data...)
	f := protocol.Frame{
		Seq:       rs.seq.Add(1),
		Timestamp: time.Now(),
		Direction: dir,
		Payload:   cp,
	}
	for _, fn := range subs {
		if fn != nil {
			fn(f)
		}
	}
}

func (rs *RemoteShellStream) Read(p []byte) (int, error) {
	return rs.pr.Read(p)
}

func (rs *RemoteShellStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if rs.State() != protocol.StateConnected {
		return 0, io.ErrClosedPipe
	}
	pkt := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(pkt[0:4], rs.chanID)
	copy(pkt[4:], p)
	if err := rs.parent.sendEncrypted(MsgShellData, pkt); err != nil {
		return 0, err
	}
	rs.txBytes.Add(uint64(len(p)))
	rs.txFrames.Add(1)
	rs.emitFrame(protocol.DirTX, p)
	return len(p), nil
}

func (rs *RemoteShellStream) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || rs.State() != protocol.StateConnected {
		return nil
	}
	var pkt [8]byte
	binary.BigEndian.PutUint32(pkt[0:4], rs.chanID)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(min(65535, cols)))
	binary.BigEndian.PutUint16(pkt[6:8], uint16(min(65535, rows)))
	return rs.parent.sendEncrypted(MsgShellResize, pkt[:])
}

func (rs *RemoteShellStream) finishRemote(err error) {
	rs.readyOnce.Do(func() {
		if err == nil {
			rs.readyCh <- errors.New("mydesk shell: closed during open")
		} else {
			rs.readyCh <- err
		}
	})
	rs.closeInternal(false, err)
}

func (rs *RemoteShellStream) closeInternal(notifyRemote bool, cause error) {
	rs.closeOnce.Do(func() {
		rs.parent.shellMu.Lock()
		delete(rs.parent.shells, rs.chanID)
		rs.parent.shellMu.Unlock()

		if notifyRemote {
			var pkt [4]byte
			binary.BigEndian.PutUint32(pkt[0:4], rs.chanID)
			_ = rs.parent.sendEncrypted(MsgShellClose, pkt[:])
		}
		if cause != nil {
			_ = rs.pw.CloseWithError(cause)
		} else {
			_ = rs.pw.Close()
		}
		_ = rs.pr.Close()

		nextSt := protocol.StateClosed
		if cause != nil {
			nextSt = protocol.StateError
		}
		rs.mu.Lock()
		rs.state = nextSt
		subs := make([]func(protocol.SessionState, error), len(rs.listeners))
		copy(subs, rs.listeners)
		rs.mu.Unlock()
		for _, fn := range subs {
			if fn != nil {
				fn(nextSt, cause)
			}
		}
	})
}

func (rs *RemoteShellStream) Close() error {
	rs.closeInternal(true, nil)
	return nil
}

// OpenRemoteShellVT spawns an interactive E2EE multiplexed PTY terminal session on the remote MyDesk Host.
func (c *ClientSession) OpenRemoteShellVT(ctx context.Context, cols, rows uint16) (protocol.StreamSession, error) {
	if !c.AllowShell() {
		return nil, ErrRemoteShellDisabled
	}
	if cols == 0 {
		cols = 110
	}
	if rows == 0 {
		rows = 32
	}
	cid := c.nextShellID.Add(1)
	pr, pw := io.Pipe()
	shURI := "mydesk-sh://" + strings.TrimPrefix(c.uri, "mydesk://")
	stream := &RemoteShellStream{
		id:      fmt.Sprintf("%s-sh-%d", c.id, cid),
		uri:     shURI,
		chanID:  cid,
		parent:  c,
		pr:      pr,
		pw:      pw,
		started: time.Now(),
		state:   protocol.StateConnected,
		readyCh: make(chan error, 1),
	}

	c.shellMu.Lock()
	if c.shells == nil {
		c.shells = make(map[uint32]*RemoteShellStream)
	}
	c.shells[cid] = stream
	c.shellMu.Unlock()

	raw, _ := json.Marshal(shellOpenRequest{
		ChanID: cid,
		Cols:   cols,
		Rows:   rows,
	})
	if err := c.sendEncrypted(MsgShellOpen, raw); err != nil {
		stream.finishRemote(err)
		return nil, err
	}

	select {
	case <-ctx.Done():
		_ = stream.Close()
		return nil, ctx.Err()
	case <-c.closeCh:
		_ = stream.Close()
		return nil, errors.New("mydesk shell: parent session closed")
	case openErr := <-stream.readyCh:
		if openErr != nil {
			_ = stream.Close()
			return nil, openErr
		}
		return stream, nil
	}
}

// OpenPowerShellVT satisfies `remotedesk.DesktopPowerShellSession` by opening an E2EE multiplexed remote PTY shell.
func (c *ClientSession) OpenPowerShellVT(ctx context.Context, cols, rows uint16) (protocol.StreamSession, error) {
	return c.OpenRemoteShellVT(ctx, cols, rows)
}

// ExecRemoteCommand executes a one-shot command on the remote MyDesk Host over the E2EE channel.
func (c *ClientSession) ExecRemoteCommand(ctx context.Context, command string) (string, error) {
	if !c.AllowShell() {
		return "", ErrRemoteShellDisabled
	}
	reqID := c.nextRPCID.Add(1)
	ch := make(chan shellExecResponse, 1)

	c.shellMu.Lock()
	if c.execPending == nil {
		c.execPending = make(map[uint64]chan shellExecResponse)
	}
	c.execPending[reqID] = ch
	c.shellMu.Unlock()

	defer func() {
		c.shellMu.Lock()
		delete(c.execPending, reqID)
		c.shellMu.Unlock()
	}()

	raw, err := json.Marshal(shellExecRequest{ReqID: reqID, Command: command})
	if err != nil {
		return "", err
	}
	if err := c.sendEncrypted(MsgShellExecReq, raw); err != nil {
		return "", err
	}

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-c.closeCh:
		return "", errors.New("mydesk shell: session closed")
	case resp := <-ch:
		if resp.Err != "" {
			return resp.Output, errors.New(resp.Err)
		}
		return resp.Output, nil
	}
}

// ExecPowerShellCommand satisfies `remotedesk.DesktopPowerShellSession` by executing a command over E2EE MyDesk.
func (c *ClientSession) ExecPowerShellCommand(ctx context.Context, command string) (string, error) {
	return c.ExecRemoteCommand(ctx, command)
}

func (c *ClientSession) deliverShellOpenAck(payload []byte) {
	if len(payload) < 4 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	c.shellMu.Lock()
	st := c.shells[cid]
	c.shellMu.Unlock()
	if st != nil {
		st.readyOnce.Do(func() {
			st.readyCh <- nil
		})
	}
}

func (c *ClientSession) deliverShellData(payload []byte) {
	if len(payload) <= 4 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	c.shellMu.Lock()
	st := c.shells[cid]
	c.shellMu.Unlock()
	if st != nil {
		chunk := payload[4:]
		st.rxBytes.Add(uint64(len(chunk)))
		st.rxFrames.Add(1)
		st.emitFrame(protocol.DirRX, chunk)
		_, _ = st.pw.Write(chunk)
	}
}

func (c *ClientSession) deliverShellClose(payload []byte) {
	if len(payload) < 4 {
		return
	}
	cid := binary.BigEndian.Uint32(payload[0:4])
	var cause error
	if len(payload) > 4 {
		cause = errors.New(string(payload[4:]))
	}
	c.shellMu.Lock()
	st := c.shells[cid]
	c.shellMu.Unlock()
	if st != nil {
		st.finishRemote(cause)
	}
}

func (c *ClientSession) deliverShellExecResp(payload []byte) {
	var resp shellExecResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return
	}
	c.shellMu.Lock()
	ch, ok := c.execPending[resp.ReqID]
	c.shellMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

type cappedShellOutputBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedShellOutputBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		c.truncated = true
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

func (c *cappedShellOutputBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		out := make([]byte, 0, c.buf.Len()+48)
		out = append(out, c.buf.Bytes()...)
		out = append(out, "\n[output truncated at 4 MiB limit]\n"...)
		return out
	}
	return append([]byte(nil), c.buf.Bytes()...)
}
