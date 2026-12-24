/**
 * @file ssh_agent.go
 * @brief Per-SSHSession lazy fileless `memfd` in-memory multi-arch agent lifecycle manager (strictly gated on Experimental Features).
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"sync/atomic"

	"myterm/pkg/remoteagent"
)

var experimentalRemoteAgentEnabled atomic.Bool

// SetExperimentalRemoteAgentEnabled enables or disables fileless `memfd` binary agent injection on remote SSH hosts.
// Disabled (`false`) by default so standard terminal sessions never probe or inject in-memory agent binaries unless explicitly opted in.
func SetExperimentalRemoteAgentEnabled(enabled bool) {
	experimentalRemoteAgentEnabled.Store(enabled)
}

// ExperimentalRemoteAgentEnabled reports whether fileless `memfd` remote agent injection is currently enabled.
func ExperimentalRemoteAgentEnabled() bool {
	return experimentalRemoteAgentEnabled.Load()
}

// RemoteAgentProvider is optionally implemented by RemoteSerialExecBridge instances (such as *SSHSession)
// that multiplex a persistent fileless `memfd` agent across multiple serial streams and host probes.
type RemoteAgentProvider interface {
	EnsureRemoteAgent(ctx context.Context, useSudo bool) (*remoteagent.Client, error)
}

// EnsureRemoteAgent lazily bootstraps and caches a persistent fileless `memfd` agent over an independent
// non-PTY SSHv2 channel on s when ExperimentalRemoteAgentEnabled() is true.
// Never holds s.agentMu across network I/O so session teardown and UI queries never block on dead TCP links.
func (s *SSHSession) EnsureRemoteAgent(ctx context.Context, useSudo bool) (*remoteagent.Client, error) {
	if !ExperimentalRemoteAgentEnabled() {
		return nil, ErrUnsupportedFeature
	}
	if s == nil {
		return nil, ErrSessionClosed
	}
	select {
	case <-s.closeCh:
		return nil, ErrSessionClosed
	default:
	}

	// Skip POSIX ELF bootstrap immediately on Windows SSH servers (OpenSSH_for_Windows, Bitvise, etc.)
	if s.DetectedServerOS() == "windows" {
		return nil, ErrUnsupportedFeature
	}

	for {
		s.agentMu.Lock()
		if useSudo {
			if s.agentSudo != nil && s.agentSudo.Alive() {
				cli := s.agentSudo
				s.agentMu.Unlock()
				return cli, nil
			}
			if s.agentSudoDisabled {
				s.agentMu.Unlock()
				return nil, ErrUnsupportedFeature
			}
			if waitCh := s.agentBootSudo; waitCh != nil {
				s.agentMu.Unlock()
				select {
				case <-s.closeCh:
					return nil, ErrSessionClosed
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-waitCh:
					continue
				}
			}
			waitCh := make(chan struct{})
			s.agentBootSudo = waitCh
			s.agentMu.Unlock()

			cli, err := remoteagent.Bootstrap(ctx, s, remoteagent.BootstrapOptions{UseSudo: true})

			s.agentMu.Lock()
			s.agentBootSudo = nil
			close(waitCh)
			select {
			case <-s.closeCh:
				s.agentMu.Unlock()
				if cli != nil {
					go func() { _ = cli.Close() }()
				}
				return nil, ErrSessionClosed
			default:
			}
			if err != nil {
				s.agentSudoDisabled = true
				s.agentMu.Unlock()
				return nil, err
			}
			s.agentSudo = cli
			s.agentMu.Unlock()
			return cli, nil
		}

		if s.agentUser != nil && s.agentUser.Alive() {
			cli := s.agentUser
			s.agentMu.Unlock()
			return cli, nil
		}
		if s.agentUserDisabled {
			s.agentMu.Unlock()
			return nil, ErrUnsupportedFeature
		}
		if waitCh := s.agentBootUser; waitCh != nil {
			s.agentMu.Unlock()
			select {
			case <-s.closeCh:
				return nil, ErrSessionClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-waitCh:
				continue
			}
		}
		waitCh := make(chan struct{})
		s.agentBootUser = waitCh
		s.agentMu.Unlock()

		cli, err := remoteagent.Bootstrap(ctx, s, remoteagent.BootstrapOptions{UseSudo: false})

		s.agentMu.Lock()
		s.agentBootUser = nil
		close(waitCh)
		select {
		case <-s.closeCh:
			s.agentMu.Unlock()
			if cli != nil {
				go func() { _ = cli.Close() }()
			}
			return nil, ErrSessionClosed
		default:
		}
		if err != nil {
			s.agentUserDisabled = true
			s.agentMu.Unlock()
			return nil, err
		}
		s.agentUser = cli
		s.agentMu.Unlock()
		return cli, nil
	}
}

// DisableRemoteAgent marks POSIX ELF remote agent probing unsupported on `s` (for example after Windows TargetOS is confirmed).
func (s *SSHSession) DisableRemoteAgent() {
	if s == nil {
		return
	}
	s.agentMu.Lock()
	s.agentUserDisabled = true
	s.agentSudoDisabled = true
	s.agentMu.Unlock()
}

// ActiveRemoteAgentBadge returns a compact status descriptor when a fileless `memfd` agent is active on s
// (e.g. `memfd-perl · linux/arm64`), or `""` when not initialized.
func (s *SSHSession) ActiveRemoteAgentBadge() string {
	if s == nil {
		return ""
	}
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if s.agentUser != nil && s.agentUser.Alive() {
		return s.agentUser.SummaryBadge()
	}
	if s.agentSudo != nil && s.agentSudo.Alive() {
		return "sudo " + s.agentSudo.SummaryBadge()
	}
	return ""
}

// CloseRemoteAgents terminates any active in-memory `memfd` agents attached to s (called on session close or when Experimental Features is turned off).
func (s *SSHSession) CloseRemoteAgents() {
	s.closeRemoteAgents()
}

func (s *SSHSession) detachRemoteAgents() (*remoteagent.Client, *remoteagent.Client) {
	if s == nil {
		return nil, nil
	}
	s.agentMu.Lock()
	u := s.agentUser
	su := s.agentSudo
	s.agentUser = nil
	s.agentSudo = nil
	s.agentUserDisabled = false
	s.agentSudoDisabled = false
	s.agentMu.Unlock()
	return u, su
}

func (s *SSHSession) closeRemoteAgents() {
	u, su := s.detachRemoteAgents()
	if u == nil && su == nil {
		return
	}
	go func() {
		if u != nil {
			_ = u.Close()
		}
		if su != nil {
			_ = su.Close()
		}
	}()
}
