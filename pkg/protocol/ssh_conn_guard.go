/**
 * @file ssh_conn_guard.go
 * @brief Non-blocking socket aborters, context-bounded SSH channel/operation executors, and deadline-capable SSH channel net.Conn wrappers.
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHChannelOpenTimeout = 8 * time.Second
	defaultSSHKeepaliveTimeout   = 5 * time.Second
	defaultSSHMetadataOpTimeout  = 15 * time.Second
	defaultSSHWriteFrameTimeout  = 5 * time.Second
	defaultSSHControlReqTimeout  = 3 * time.Second
)

// abortNetConnImmediate expires all active read/write deadlines on c and closes the underlying descriptor
// immediately so any goroutines blocked in Read or Write wake without waiting on protocol-level ACKs.
func abortNetConnImmediate(c net.Conn) {
	if c == nil {
		return
	}
	_ = c.SetDeadline(time.Now().Add(-time.Second))
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

// runBoundedWithClose executes fn in a worker goroutine while respecting ctx, closeCh, and an optional fallbackTimeout
// when ctx carries no deadline. It returns immediately when ctx or closeCh fires without waiting for fn.
func runBoundedWithClose[T any](
	ctx context.Context,
	closeCh <-chan struct{},
	fallbackTimeout time.Duration,
	onLateSuccess func(T),
	fn func() (T, error),
) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-closeCh:
		return zero, ErrSessionClosed
	case <-ctx.Done():
		return zero, ctx.Err()
	default:
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && fallbackTimeout > 0 {
		timer = time.NewTimer(fallbackTimeout)
		timerCh = timer.C
		defer timer.Stop()
	}

	type opRes struct {
		val T
		err error
	}
	resCh := make(chan opRes, 1)
	go func() {
		v, err := fn()
		resCh <- opRes{val: v, err: err}
	}()

	select {
	case r := <-resCh:
		return r.val, r.err
	case <-closeCh:
		if onLateSuccess != nil {
			go func() {
				if r := <-resCh; r.err == nil {
					onLateSuccess(r.val)
				}
			}()
		}
		return zero, ErrSessionClosed
	case <-ctx.Done():
		if onLateSuccess != nil {
			go func() {
				if r := <-resCh; r.err == nil {
					onLateSuccess(r.val)
				}
			}()
		}
		return zero, ctx.Err()
	case <-timerCh:
		if onLateSuccess != nil {
			go func() {
				if r := <-resCh; r.err == nil {
					onLateSuccess(r.val)
				}
			}()
		}
		return zero, fmt.Errorf("ssh operation timed out after %s: %w", fallbackTimeout, os.ErrDeadlineExceeded)
	}
}

// openSSHClientSessionBounded opens an *ssh.Session channel bounded by ctx, closeCh, and defaultSSHChannelOpenTimeout.
// SSH channel open only performs an in-memory mux round-trip (SSH_MSG_CHANNEL_OPEN -> CONFIRMATION), so if it stalls
// beyond defaultSSHChannelOpenTimeout, the peer or TCP link is unreachable.
func openSSHClientSessionBounded(ctx context.Context, cli *ssh.Client, closeCh <-chan struct{}) (*ssh.Session, error) {
	if cli == nil {
		return nil, ErrSessionClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	openTimeout := defaultSSHChannelOpenTimeout
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return nil, ctx.Err()
		}
		if rem < openTimeout {
			openTimeout = rem
		}
	}
	openCtx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()

	return runBoundedWithClose(
		openCtx,
		closeCh,
		openTimeout,
		func(s *ssh.Session) {
			if s != nil {
				_ = s.Close()
			}
		},
		func() (*ssh.Session, error) {
			return cli.NewSession()
		},
	)
}

// sshDeadlineConn wraps an x/crypto/ssh tunnel/streamlocal net.Conn (whose native SetDeadline returns
// "ssh: tcpChan: deadline not supported") with real SetDeadline / SetReadDeadline / SetWriteDeadline support,
// parent session close cancellation, and non-blocking Close().
type sshDeadlineConn struct {
	inner       net.Conn
	parentClose <-chan struct{}

	mu          sync.Mutex
	cond        *sync.Cond
	rxBuf       bytes.Buffer
	rxErr       error
	readDL      time.Time
	writeDL     time.Time
	closed      bool
	closedCh    chan struct{}
	closeOnce   sync.Once
}

func newSSHDeadlineConn(inner net.Conn, parentClose <-chan struct{}) net.Conn {
	if inner == nil {
		return nil
	}
	c := &sshDeadlineConn{
		inner:       inner,
		parentClose: parentClose,
		closedCh:    make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	go c.pumpRead()
	if parentClose != nil {
		go func() {
			select {
			case <-parentClose:
				_ = c.Close()
			case <-c.closedCh:
			}
		}()
	}
	return c
}

func (c *sshDeadlineConn) pumpRead() {
	const maxBuffered = 512 * 1024
	tmp := make([]byte, 32768)
	for {
		n, err := c.inner.Read(tmp)
		c.mu.Lock()
		if n > 0 && !c.closed {
			for c.rxBuf.Len() >= maxBuffered && !c.closed {
				c.cond.Wait()
			}
			if !c.closed {
				_, _ = c.rxBuf.Write(tmp[:n])
				c.cond.Broadcast()
			}
		}
		if err != nil {
			if c.rxErr == nil {
				c.rxErr = err
			}
			c.cond.Broadcast()
			c.mu.Unlock()
			return
		}
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()
	}
}

func (c *sshDeadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var dlTimer *time.Timer
	var scheduledDL time.Time
	defer func() {
		if dlTimer != nil {
			dlTimer.Stop()
		}
	}()

	for {
		if c.rxBuf.Len() > 0 {
			n, err := c.rxBuf.Read(p)
			c.cond.Broadcast()
			return n, err
		}
		if c.closed {
			return 0, net.ErrClosed
		}
		if c.rxErr != nil {
			return 0, c.rxErr
		}
		if !c.readDL.IsZero() {
			rem := time.Until(c.readDL)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			if !c.readDL.Equal(scheduledDL) {
				if dlTimer != nil {
					dlTimer.Stop()
				}
				scheduledDL = c.readDL
				dlTimer = time.AfterFunc(rem, func() {
					c.mu.Lock()
					c.cond.Broadcast()
					c.mu.Unlock()
				})
			}
		}
		c.cond.Wait()
	}
}

func (c *sshDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	dl := c.writeDL
	c.mu.Unlock()

	var timer *time.Timer
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(rem)
		timerCh = timer.C
		defer timer.Stop()
	}

	type writeRes struct {
		n   int
		err error
	}
	resCh := make(chan writeRes, 1)
	payload := append([]byte(nil), p...)
	go func() {
		n, err := c.inner.Write(payload)
		resCh <- writeRes{n: n, err: err}
	}()

	select {
	case r := <-resCh:
		return r.n, r.err
	case <-c.closedCh:
		return 0, net.ErrClosed
	case <-c.parentClose:
		_ = c.Close()
		return 0, ErrSessionClosed
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *sshDeadlineConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.cond.Broadcast()
		c.mu.Unlock()
		close(c.closedCh)
		go func() {
			_ = c.inner.Close()
		}()
	})
	return nil
}

func (c *sshDeadlineConn) LocalAddr() net.Addr  { return c.inner.LocalAddr() }
func (c *sshDeadlineConn) RemoteAddr() net.Addr { return c.inner.RemoteAddr() }

func (c *sshDeadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.writeDL = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *sshDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDL = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *sshDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDL = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func isTimeoutOrClosedError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, ErrSessionClosed)
}
