// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file session.go
 * @brief Interactive IPMI v2.0 RMCP+ Serial-Over-LAN (SOL) StreamSession supporting
 *        hardware serial Break assertion and live RX/TX telemetry.
 * @ingroup ipmi
 */
package ipmi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

// Session implements protocol.StreamSession over an encrypted IPMI v2.0 RMCP+ SOL channel.
type Session struct {
	id        string
	uri       string
	cfg       EndpointConfig
	rmcp      *RMCPPlusClient
	startedAt time.Time

	stateMu   sync.RWMutex
	state     protocol.SessionState
	stateSubs map[uint64]func(protocol.SessionState, error)
	nextSub   uint64

	tapMu   sync.Mutex
	taps    map[uint64]func(protocol.Frame)
	nextTap uint64

	seq     atomic.Uint64
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rxFr    atomic.Uint64
	txFr    atomic.Uint64

	closeOnce sync.Once
}

// NewSOLSession establishes an IPMI v2.0 RMCP+ session and activates Serial-Over-LAN (SOL).
func NewSOLSession(ctx context.Context, id, rawURI string, cfg EndpointConfig) (*Session, error) {
	rmcp, err := DialRMCPPlus(ctx, cfg.Host, cfg.IPMIPort, cfg.Username, cfg.Password)
	if err != nil {
		return nil, err
	}
	if err := rmcp.ActivateSOL(ctx); err != nil {
		_ = rmcp.Close()
		return nil, err
	}
	if id == "" {
		id = fmt.Sprintf("ipmi-sol-%d", time.Now().UnixNano())
	}
	return &Session{
		id:        id,
		uri:       rawURI,
		cfg:       cfg,
		rmcp:      rmcp,
		startedAt: time.Now(),
		state:     protocol.StateConnected,
		stateSubs: make(map[uint64]func(protocol.SessionState, error)),
		taps:      make(map[uint64]func(protocol.Frame)),
	}, nil
}

func (s *Session) RMCP() *RMCPPlusClient { return s.rmcp }

// --- protocol.Session ---

func (s *Session) ID() string       { return s.id }
func (s *Session) Protocol() string { return "ipmi" }
func (s *Session) URI() string      { return s.uri }

func (s *Session) State() protocol.SessionState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.state
}

func (s *Session) setState(st protocol.SessionState, err error) {
	s.stateMu.Lock()
	s.state = st
	subs := make([]func(protocol.SessionState, error), 0, len(s.stateSubs))
	for _, fn := range s.stateSubs {
		subs = append(subs, fn)
	}
	s.stateMu.Unlock()
	for _, fn := range subs {
		fn(st, err)
	}
}

func (s *Session) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:     s.rxBytes.Load(),
		TXBytes:     s.txBytes.Load(),
		RXFrames:    s.rxFr.Load(),
		TXFrames:    s.txFr.Load(),
		ActivePeers: 1,
		StartedAt:   s.startedAt,
	}
}

func (s *Session) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.stateMu.Lock()
	s.nextSub++
	id := s.nextSub
	s.stateSubs[id] = fn
	s.stateMu.Unlock()
	return func() {
		s.stateMu.Lock()
		delete(s.stateSubs, id)
		s.stateMu.Unlock()
	}
}

func (s *Session) Tap(fn func(protocol.Frame)) func() {
	s.tapMu.Lock()
	s.nextTap++
	id := s.nextTap
	s.taps[id] = fn
	s.tapMu.Unlock()
	return func() {
		s.tapMu.Lock()
		delete(s.taps, id)
		s.tapMu.Unlock()
	}
}

func (s *Session) emitTap(dir protocol.Direction, payload []byte) {
	if len(payload) == 0 {
		return
	}
	if dir == protocol.DirRX {
		s.rxBytes.Add(uint64(len(payload)))
		s.rxFr.Add(1)
	} else {
		s.txBytes.Add(uint64(len(payload)))
		s.txFr.Add(1)
	}
	s.tapMu.Lock()
	if len(s.taps) == 0 {
		s.tapMu.Unlock()
		return
	}
	subs := make([]func(protocol.Frame), 0, len(s.taps))
	for _, fn := range s.taps {
		subs = append(subs, fn)
	}
	s.tapMu.Unlock()

	cp := make([]byte, len(payload))
	copy(cp, payload)
	fr := protocol.Frame{
		Seq:        s.seq.Add(1),
		Timestamp:  time.Now(),
		Direction:  dir,
		RemoteAddr: s.cfg.Host,
		Payload:    cp,
	}
	for _, fn := range subs {
		fn(fr)
	}
}

func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.setState(protocol.StateClosing, nil)
		if s.rmcp != nil {
			err = s.rmcp.Close()
		}
		s.setState(protocol.StateClosed, nil)
	})
	return err
}

// --- protocol.StreamSession ---

func (s *Session) Read(p []byte) (int, error) {
	n, err := s.rmcp.ReadSOL(p)
	if n > 0 {
		s.emitTap(protocol.DirRX, p[:n])
	}
	if err != nil && s.State() == protocol.StateConnected {
		if errors.Is(err, io.EOF) {
			s.setState(protocol.StateClosed, nil)
		} else {
			s.setState(protocol.StateError, err)
		}
	}
	return n, err
}

func (s *Session) Write(p []byte) (int, error) {
	n, err := s.rmcp.WriteSOL(p)
	if n > 0 {
		s.emitTap(protocol.DirTX, p[:n])
	}
	return n, err
}

func (s *Session) Resize(_, _ int) error {
	return nil
}

func (s *Session) SetControlLine(_ protocol.ControlLine, _ bool) error {
	return protocol.ErrUnsupportedFeature
}

func (s *Session) ControlLines() (map[protocol.ControlLine]bool, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (s *Session) SendBreak(_ time.Duration) error {
	return s.rmcp.SendSOLBreak()
}
