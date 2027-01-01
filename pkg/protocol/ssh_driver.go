/**
 * @file ssh_driver.go
 * @brief SSHv2 terminal, SFTP VFS, TCP port forwarding (-L/-R/-D), streamlocal Unix socket dialer, and streaming exec.
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"

	"myterm/pkg/knownhosts"
	"myterm/pkg/remoteagent"
	"myterm/pkg/sshagent"
	"myterm/pkg/totp"
	"myterm/pkg/sshconfig"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SSHDriver implements SSH v2 interactive PTY shells, multiplexed SFTP VFS (for Filer),
// chainable Jump-Host TransportDialer (TunnelSession), and Local/Remote/Dynamic SOCKS5 port forwarding.
var (
	defaultSSHHostKeyMu sync.RWMutex
	defaultSSHHostKeyCB ssh.HostKeyCallback
)

// SetDefaultHostKeyCallback binds the process-wide SSH host-key verifier (e.g. AppState.KnownHosts).
func SetDefaultHostKeyCallback(cb ssh.HostKeyCallback) {
	defaultSSHHostKeyMu.Lock()
	defaultSSHHostKeyCB = cb
	defaultSSHHostKeyMu.Unlock()
}

// DefaultHostKeyCallback returns the active SSH host-key verifier, defaulting to knownhosts.DefaultStore().HostKeyCallback().
func DefaultHostKeyCallback() ssh.HostKeyCallback {
	defaultSSHHostKeyMu.RLock()
	cb := defaultSSHHostKeyCB
	defaultSSHHostKeyMu.RUnlock()
	if cb != nil {
		return cb
	}
	return knownhosts.DefaultStore().HostKeyCallback()
}

type SSHDriver struct{}

func NewSSHDriver() *SSHDriver { return &SSHDriver{} }

func (d *SSHDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "ssh",
		DisplayName:  "SSH v2 (Shell + Multiplexed SFTP + Tunnels)",
		Category:     "Shell & DevOps",
		Description:  "SSH v2 terminal with password/key/agent auth, auto OSC 7/133 shell integration, SFTP VFS, and SOCKS5/port tunnels.",
		Schemes:      []string{"ssh"},
		Capabilities: CapStream | CapPacket | CapVFS | CapTunnel,
	}
}

func (d *SSHDriver) Schema() ConfigSchema {
	fields := append([]FieldSpec(nil), []FieldSpec{
			{
				Key:         "host",
				Label:       "SSH Host",
				Group:       "Basic",
				Placeholder: "192.168.1.100 or dev.example.com",
				Type:        FieldString,
				Required:    true,
			},
			{
				Key:      "port",
				Label:    "Port",
				Group:    "Basic",
				Type:     FieldInt,
				Default:  22,
				Required: true,
				Min:      Float64Ptr(1),
				Max:      Float64Ptr(65535),
			},
			{
				Key:         "user",
				Label:       "Username",
				Group:       "Authentication",
				Placeholder: "root",
				Type:        FieldString,
				Default:     "root",
				Required:    true,
			},
			{
				Key:      "auth_method",
				Label:    "Authentication Mode",
				Group:    "Authentication",
				Type:     FieldSelect,
				Default:  "auto",
				Required: true,
				Options: []SelectOption{
					{Value: "auto", Label: "Auto (Agent + Key + Password)"},
					{Value: "password", Label: "Password / Keyboard-Interactive"},
					{Value: "key", Label: "Private Key File"},
					{Value: "agent", Label: "SSH Agent (SSH_AUTH_SOCK)"},
				},
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  FieldSecret,
				VisibleWhen: &Condition{
					Field: "auth_method",
					In:    []any{"auto", "password"},
				},
			},
			{
				Key:         "key_path",
				Label:       "Private Key Path",
				Group:       "Authentication",
				Placeholder: "~/.ssh/id_ed25519",
				Type:        FieldFilePath,
				VisibleWhen: &Condition{
					Field: "auth_method",
					In:    []any{"auto", "key"},
				},
			},
			{
				Key:   "passphrase",
				Label: "Key Passphrase (Optional)",
				Group: "Authentication",
				Type:  FieldSecret,
				VisibleWhen: &Condition{
					Field: "auth_method",
					In:    []any{"auto", "key"},
				},
			},
			{
				Key:         "cert_path",
				Label:       "OpenSSH User Certificate (*-cert.pub, Optional)",
				Group:       "Authentication",
				Placeholder: "Auto-discovers <key_path>-cert.pub or specify path",
				Type:        FieldFilePath,
				VisibleWhen: &Condition{
					Field: "auth_method",
					In:    []any{"auto", "key"},
				},
			},
			{
				Key:         "totp_secret",
				Label:       "MFA / TOTP Secret or otpauth:// URI (Optional)",
				Group:       "Authentication",
				Placeholder: "Base32 secret or otpauth://totp/... for auto 2FA fill",
				Type:        FieldSecret,
				VisibleWhen: &Condition{
					Field: "auth_method",
					In:    []any{"auto", "password"},
				},
			},
			{
				Key:         "identity_agent",
				Label:       "Custom IdentityAgent Socket / Pipe (Optional)",
				Group:       "Authentication",
				Placeholder: "Auto (Built-in Vault Agent + SSH_AUTH_SOCK / Windows OpenSSH Pipe)",
				Type:        FieldString,
			},
			{
				Key:     "forward_agent",
				Label:   "Forward Local / Built-in SSH Agent",
				Group:   "Authentication",
				Type:    FieldBool,
				Default: false,
			},
			{
				Key:     "term_type",
				Label:   "PTY TERM Environment",
				Group:   "Terminal",
				Type:    FieldString,
				Default: "xterm-256color",
			},
			{
				Key:         "tmux_session",
				Label:       "Auto-Attach Remote Tmux Session (Optional)",
				Group:       "Terminal",
				Placeholder: "e.g. main or deploy (runs tmux new-session -A -s <name>)",
				Type:        FieldString,
			},
			{
				Key:         "init_command",
				Label:       "Auto-Execute Command After Login",
				Group:       "Terminal",
				Placeholder: "tmux attach || tmux new",
				Type:        FieldString,
			},
			{
				Key:         "inject_osc",
				Label:       "Auto-Inject OSC 7 & OSC 133 Shell Integration",
				Group:       "Terminal",
				Description: "Automatically reports remote working directory to Filer and command markers to Outline.",
				Type:        FieldBool,
				Default:     false,
			},
			{
				Key:     "gui_forward",
				Label:   "X11 / Wayland GUI Display Forwarding",
				Group:   "GUI Display (X11 / Wayland)",
				Type:    FieldSelect,
				Default: "none",
				Options: []SelectOption{
					{Value: "none", Label: "Disabled (CLI Terminal Only)"},
					{Value: "auto", Label: "Auto (Forward Local X11 + Wayland Display)"},
					{Value: "x11", Label: "X11 Display Forwarding (RFC 4254 x11-req)"},
					{Value: "wayland", Label: "Wayland Compositor Socket Forwarding (streamlocal)"},
				},
			},
			{
				Key:         "x11_display",
				Label:       "Local X11 Display Override (Optional)",
				Group:       "GUI Display (X11 / Wayland)",
				Placeholder: "Auto ($DISPLAY, e.g. :0 or 127.0.0.1:0.0)",
				Type:        FieldString,
				VisibleWhen: &Condition{
					Field: "gui_forward",
					In:    []any{"auto", "x11"},
				},
			},
			{
				Key:         "wayland_socket",
				Label:       "Local Wayland Socket Override (Optional)",
				Group:       "GUI Display (X11 / Wayland)",
				Placeholder: "Auto ($XDG_RUNTIME_DIR/$WAYLAND_DISPLAY)",
				Type:        FieldString,
				VisibleWhen: &Condition{
					Field: "gui_forward",
					In:    []any{"auto", "wayland"},
				},
			},
			{
				Key:         "jump_host",
				Label:       "Bastion / Jump Host (ProxyJump)",
				Group:       "Network",
				Placeholder: "user@bastion:22 or ssh://user@bastion:22",
				Type:        FieldString,
			},
			{
				Key:         "multiplex",
				Label:       "Connection Multiplexing (ControlMaster Channel Sharing)",
				Group:       "Network",
				Description: "Shares an authenticated SSH master connection across concurrent tabs, SFTP mounts, and batch commands.",
				Type:        FieldBool,
				Default:     true,
			},
			{
				Key:     "keepalive",
				Label:   "SSH Keepalive Interval",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 20 * time.Second,
			},
			{
				Key:     "connect_timeout",
				Label:   "Connect Timeout",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 12 * time.Second,
			},
		}...)
	return ConfigSchema{
		Title:  "SSH v2 Connection",
		Fields: append(fields, CommonNetworkPreConnectFields()...),
	}
}

func buildSSHClientConfig(cfg ConfigMap) (*ssh.ClientConfig, error) {
	return buildSSHClientConfigWithPrompt(context.Background(), "", cfg, nil)
}

func wrapSignerWithOpenSSHCertIfPresent(signer ssh.Signer, keyPath, explicitCertPath string) (ssh.Signer, error) {
	candCert := expandHomePath(explicitCertPath)
	explicit := candCert != ""
	if !explicit && keyPath != "" {
		autoPath := keyPath + "-cert.pub"
		if _, err := os.Stat(autoPath); err == nil {
			candCert = autoPath
		}
	}
	if candCert == "" {
		return signer, nil
	}
	rawCert, err := os.ReadFile(candCert)
	if err != nil {
		if explicit {
			return nil, fmt.Errorf("ssh read user certificate %q: %w", candCert, err)
		}
		return signer, nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimSpace(rawCert))
	if err != nil {
		pub, err = ssh.ParsePublicKey(bytes.TrimSpace(rawCert))
	}
	if err != nil {
		if explicit {
			return nil, fmt.Errorf("ssh parse user certificate %q: %w", candCert, err)
		}
		return signer, nil
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		if explicit {
			return nil, fmt.Errorf("ssh %q is not an OpenSSH certificate", candCert)
		}
		return signer, nil
	}
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		if explicit {
			return nil, fmt.Errorf("ssh bind certificate %q to private key: %w", candCert, err)
		}
		return signer, nil
	}
	return certSigner, nil
}

func looksLikePlainPasswordChallenge(q string) bool {
	if totp.LooksLikeOTPChallenge(q) {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(q))
	return low == "" || strings.Contains(low, "password") || strings.Contains(low, "passphrase")
}

func buildSSHClientConfigWithPrompt(ctx context.Context, targetLabel string, cfg ConfigMap, promptCB AuthPromptCallback) (*ssh.ClientConfig, error) {
	sshCfg, closer, err := buildSSHClientConfigWithAgentCloser(ctx, targetLabel, cfg, promptCB)
	if err != nil && closer != nil {
		_ = closer.Close()
	}
	return sshCfg, err
}

func buildSSHClientConfigWithAgentCloser(ctx context.Context, targetLabel string, cfg ConfigMap, promptCB AuthPromptCallback) (*ssh.ClientConfig, io.Closer, error) {
	authMode := cfg.String("auth_method")
	if authMode == "" {
		authMode = "auto"
	}
	user := cfg.String("user")
	password := cfg.String("password")
	keyPath := expandHomePath(cfg.String("key_path"))
	passphrase := cfg.String("passphrase")
	certPath := cfg.String("cert_path")
	identityAgent := cfg.String("identity_agent")
	totpSecret := strings.TrimSpace(cfg.String("totp_secret"))
	if targetLabel == "" {
		targetLabel = net.JoinHostPort(cfg.String("host"), strconv.Itoa(max(cfg.Int("port"), 22)))
	}

	var methods []ssh.AuthMethod
	var agentCloser io.Closer

	// 1. Built-in Vault SSH Agent + External IdentityAgent / SSH_AUTH_SOCK / Windows OpenSSH Pipe
	if authMode == "auto" || authMode == "agent" {
		signers, closer := sshagent.CollectSigners(sshagent.DefaultVaultAgent(), identityAgent)
		agentCloser = closer
		if len(signers) > 0 {
			methods = append(methods, ssh.PublicKeys(signers...))
		}
	}

	// 2. Private Key (In-Memory Keyring/KeePass PEM + Disk Key) + Optional Certificate + Interactive Passphrase Prompt
	if authMode == "auto" || authMode == "key" {
		if rawPEM := strings.TrimSpace(cfg.String("private_key_pem")); rawPEM != "" {
			pemBytes := []byte(rawPEM)
			var signer ssh.Signer
			var err error
			if passphrase != "" {
				signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
			} else {
				signer, err = ssh.ParsePrivateKey(pemBytes)
				var pmErr *ssh.PassphraseMissingError
				if errors.As(err, &pmErr) && promptCB != nil {
					ans, pErr := promptCB(ctx, AuthPromptRequest{
						Kind:        "passphrase",
						Target:      targetLabel,
						User:        user,
						Instruction: "Enter passphrase for encrypted Keyring SSH private key",
						Questions:   []AuthPromptQuestion{{Prompt: "Key Passphrase:", Echo: false}},
					})
					if pErr == nil && len(ans) > 0 && ans[0] != "" {
						signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(ans[0]))
					}
				}
			}
			if err != nil {
				if authMode == "key" && keyPath == "" {
					if agentCloser != nil {
						_ = agentCloser.Close()
					}
					return nil, nil, fmt.Errorf("ssh parse in-memory keyring private key: %w", err)
				}
			} else {
				signer, err = wrapSignerWithOpenSSHCertIfPresent(signer, "", certPath)
				if err != nil {
					if agentCloser != nil {
						_ = agentCloser.Close()
					}
					return nil, nil, err
				}
				methods = append(methods, ssh.PublicKeys(signer))
			}
		}

		candidates := []string{}
		if keyPath != "" {
			candidates = append(candidates, keyPath)
		} else if authMode == "auto" && strings.TrimSpace(cfg.String("private_key_pem")) == "" {
			if home, err := os.UserHomeDir(); err == nil {
				candidates = append(candidates,
					filepath.Join(home, ".ssh", "id_ed25519"),
					filepath.Join(home, ".ssh", "id_ecdsa"),
					filepath.Join(home, ".ssh", "id_rsa"),
				)
			}
		}
		for _, kp := range candidates {
			pemBytes, err := os.ReadFile(kp)
			if err != nil {
				if authMode == "key" {
					if agentCloser != nil {
						_ = agentCloser.Close()
					}
					return nil, nil, fmt.Errorf("ssh read key %q: %w", kp, err)
				}
				continue
			}
			var signer ssh.Signer
			if passphrase != "" {
				signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
			} else {
				signer, err = ssh.ParsePrivateKey(pemBytes)
				var pmErr *ssh.PassphraseMissingError
				if errors.As(err, &pmErr) && promptCB != nil && (authMode == "key" || keyPath != "") {
					ans, pErr := promptCB(ctx, AuthPromptRequest{
						Kind:        "passphrase",
						Target:      targetLabel,
						User:        user,
						Instruction: "Enter passphrase for encrypted SSH private key " + filepath.Base(kp),
						Questions:   []AuthPromptQuestion{{Prompt: "Key Passphrase:", Echo: false}},
					})
					if pErr == nil && len(ans) > 0 && ans[0] != "" {
						signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(ans[0]))
					}
				}
			}
			if err != nil {
				if authMode == "key" {
					if agentCloser != nil {
						_ = agentCloser.Close()
					}
					return nil, nil, fmt.Errorf("ssh parse key %q: %w", kp, err)
				}
				continue
			}
			signer, err = wrapSignerWithOpenSSHCertIfPresent(signer, kp, certPath)
			if err != nil {
				if agentCloser != nil {
					_ = agentCloser.Close()
				}
				return nil, nil, err
			}
			methods = append(methods, ssh.PublicKeys(signer))
		}
	}

	// 3. Password, RFC 6238 TOTP & Interactive 2FA / Bastion Keyboard-Interactive
	if authMode == "auto" || authMode == "password" {
		if password != "" {
			methods = append(methods, ssh.Password(password))
		} else if promptCB != nil {
			methods = append(methods, ssh.PasswordCallback(func() (string, error) {
				ans, pErr := promptCB(ctx, AuthPromptRequest{
					Kind:        "password",
					Target:      targetLabel,
					User:        user,
					Instruction: "SSH Password Authentication",
					TOTPSecret:  totpSecret,
					Questions:   []AuthPromptQuestion{{Prompt: "Password:", Echo: false}},
				})
				if pErr != nil || len(ans) == 0 {
					return "", fmt.Errorf("ssh password prompt cancelled: %w", pErr)
				}
				return ans[0], nil
			}))
		}

		if password != "" || totpSecret != "" || promptCB != nil {
			var kbCalls atomic.Int32
			methods = append(methods, ssh.KeyboardInteractive(func(kbUser, instruction string, questions []string, echos []bool) ([]string, error) {
				if len(questions) == 0 {
					return nil, nil
				}
				callNo := kbCalls.Add(1)
				answers := make([]string, len(questions))
				needsInteractive := false

				for i, q := range questions {
					if totpSecret != "" && totp.LooksLikeOTPChallenge(q) {
						if code, _, tErr := totp.GenerateNow(totpSecret); tErr == nil && code != "" {
							answers[i] = code
							continue
						}
					}
					if password != "" && callNo == 1 && looksLikePlainPasswordChallenge(q) {
						answers[i] = password
						continue
					}
					needsInteractive = true
				}

				if !needsInteractive {
					return answers, nil
				}
				if promptCB == nil {
					if password != "" {
						for i := range answers {
							if answers[i] == "" {
								answers[i] = password
							}
						}
						return answers, nil
					}
					return nil, errors.New("ssh: keyboard-interactive challenge requires user input (no interactive prompt handler bound)")
				}

				qSpecs := make([]AuthPromptQuestion, len(questions))
				for i, q := range questions {
					echo := false
					if i < len(echos) {
						echo = echos[i]
					}
					qSpecs[i] = AuthPromptQuestion{
						Prompt:       q,
						Echo:         echo,
						DefaultValue: answers[i],
					}
				}
				uName := kbUser
				if uName == "" {
					uName = user
				}
				return promptCB(ctx, AuthPromptRequest{
					Kind:        "keyboard-interactive",
					Target:      targetLabel,
					User:        uName,
					Instruction: instruction,
					TOTPSecret:  totpSecret,
					Questions:   qSpecs,
				})
			}))
		}
	}

	if len(methods) == 0 {
		if agentCloser != nil {
			_ = agentCloser.Close()
		}
		return nil, nil, errors.New("ssh: no usable authentication credentials configured (provide password, private key, TOTP, or active SSH agent)")
	}

	hkCB := DefaultHostKeyCallback()
	hkPolicy := strings.ToLower(strings.TrimSpace(cfg.String("host_key_policy")))
	if cfg.Bool("insecure_ignore_host_key") || hkPolicy == "insecure" || hkPolicy == "accept-any" {
		hkCB = ssh.InsecureIgnoreHostKey()
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: hkCB,
		Timeout:         cfg.Duration("connect_timeout"),
	}, agentCloser, nil
}

func dialSSHClientOverTransport(ctx context.Context, transport TransportDialer, addr string, sshCfg *ssh.ClientConfig) (*ssh.Client, net.Conn, error) {
	rawConn, err := transport.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	hsDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			abortNetConnImmediate(rawConn)
		case <-hsDone:
		}
	}()
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	close(hsDone)
	if err != nil {
		abortNetConnImmediate(rawConn)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), rawConn, nil
}

func (d *SSHDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	lease, err := acquireSSHMaster(ctx, req)
	if err != nil {
		return nil, err
	}
	client := lease.Client()
	rawConn := lease.RawConn()

	fwdAgentReady := false
	if req.Config.Bool("forward_agent") {
		fwdAgentReady = sshagent.SetupRemoteAgentForwarding(
			client,
			sshagent.DefaultVaultAgent(),
			req.Config.String("identity_agent"),
			req.Config.String("user")+"@"+addr,
		)
	}

	sshSess, err := openSSHClientSessionBounded(ctx, client, lease.Done())
	if err != nil {
		if isTimeoutOrClosedError(err) && ctx.Err() == nil {
			lease.ForceEvictAndAbort()
		} else {
			lease.Release()
		}
		return nil, fmt.Errorf("ssh open session: %w", err)
	}
	if fwdAgentReady {
		_ = agent.RequestAgentForwarding(sshSess)
	}

	termType := req.Config.String("term_type")
	if termType == "" {
		termType = "xterm-256color"
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 115200,
		ssh.TTY_OP_OSPEED: 115200,
	}
	if err := sshSess.RequestPty(termType, 32, 120, modes); err != nil {
		_ = sshSess.Close()
		lease.Release()
		return nil, fmt.Errorf("ssh request pty: %w", err)
	}

	stdinPipe, err := sshSess.StdinPipe()
	if err != nil {
		_ = sshSess.Close()
		lease.Release()
		return nil, err
	}
	stdoutPipe, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		lease.Release()
		return nil, err
	}
	stderrPipe, err := sshSess.StderrPipe()
	if err != nil {
		_ = sshSess.Close()
		lease.Release()
		return nil, err
	}

	closeCh := make(chan struct{})
	guiFwd := setupSSHGUIForwarding(client, sshSess, req.SessionID, req.Config, lease.Done())

	remoteCmd := strings.TrimSpace(req.Config.String("remote_command"))
	if remoteCmd == "" {
		tmuxName := strings.TrimSpace(req.Config.String("tmux_session"))
		if tmuxName == "" && req.URI != "" {
			if u, uErr := url.Parse(req.URI); uErr == nil {
				tmuxName = strings.TrimSpace(u.Query().Get("tmux"))
			}
		}
		if tmuxName != "" && !strings.ContainsAny(tmuxName, "\r\n\x00") {
			safeTmux := "'" + strings.ReplaceAll(tmuxName, "'", "'\"'\"'") + "'"
			remoteCmd = "tmux new-session -A -s " + safeTmux
		}
	}
	if remoteCmd != "" {
		if err := sshSess.Start(remoteCmd); err != nil {
			close(closeCh)
			_ = sshSess.Close()
			lease.Release()
			return nil, fmt.Errorf("ssh start remote command (%s): %w", remoteCmd, err)
		}
	} else if err := sshSess.Shell(); err != nil {
		close(closeCh)
		_ = sshSess.Close()
		lease.Release()
		return nil, fmt.Errorf("ssh start shell: %w", err)
	}

	sess := &SSHSession{
		core:        newSessionCore(req.SessionID, "ssh", req.URI, 4096),
		client:      client,
		rawConn:     rawConn,
		muxLease:    lease,
		shellSess:  sshSess,
		stdin:      stdinPipe,
		localAddr:  rawConn.LocalAddr().String(),
		remoteAddr: rawConn.RemoteAddr().String(),
		splitter:   req.Splitter,
		streamCond: sync.NewCond(&sync.Mutex{}),
		forwards:   make(map[string]*PortForwardRule),
		guiFwd:     guiFwd,
		closeCh:    closeCh,
	}
	if sess.splitter == nil {
		sess.splitter = PassthroughSplitter{}
	}
	if asyncSp, ok := sess.splitter.(AsyncFrameSplitter); ok {
		asyncSp.SetAsyncEmit(func(f []byte) {
			sess.core.emitFrame(DirRX, "ssh", sess.localAddr, sess.remoteAddr, f, nil)
		})
	}

	sess.core.setState(StateConnected, nil)

	// Pump stdout & stderr, watch multiplexed master health, and enforce bounded keepalive watchdog
	go sess.pumpReader(stdoutPipe)
	go sess.pumpReader(stderrPipe)
	go sess.watchMasterLeaseDone()
	ka := req.Config.Duration("keepalive")
	if ka <= 0 {
		ka = 12 * time.Second
	}
	go sess.keepaliveLoop(ka)

	// Optional OSC 7 / OSC 133 + Wayland environment export + init_command
	// NEVER inject POSIX `export PROMPT_COMMAND=...` into Windows OpenSSH (`OpenSSH_for_Windows`) or PowerShell/cmd sessions!
	serverBanner := strings.ToLower(string(client.ServerVersion()))
	cmdLower := strings.ToLower(remoteCmd)
	isWindowsTarget := strings.Contains(serverBanner, "windows") ||
		strings.Contains(cmdLower, "powershell") ||
		strings.Contains(cmdLower, "pwsh") ||
		strings.Contains(cmdLower, "cmd.exe")
	injectOSC := req.Config.Bool("inject_osc") && !isWindowsTarget && remoteCmd == ""
	initCmd := strings.TrimSpace(req.Config.String("init_command"))
	wlSock := ""
	if !isWindowsTarget && guiFwd != nil && guiFwd.waylandEnabled.Load() {
		wlSock = guiFwd.waylandRemoteSock
	}
	if injectOSC || initCmd != "" || wlSock != "" {
		go func() {
			time.Sleep(180 * time.Millisecond)
			if wlSock != "" {
				wlExport := fmt.Sprintf(" export WAYLAND_DISPLAY='%s' XDG_SESSION_TYPE=wayland GDK_BACKEND=wayland,x11\n", wlSock)
				_, _ = sess.Write([]byte(wlExport))
			}
			if injectOSC {
				hook := BuildShellIntegrationBootstrapCommand()
				_, _ = sess.Write([]byte(hook))
			}
			if initCmd != "" {
				_, _ = sess.Write([]byte(initCmd + "\n"))
			}
		}()
	}

	return sess, nil
}

// ForwardType enumerates SSH port-forwarding tunnel modes.
type ForwardType string

const (
	ForwardLocal   ForwardType = "local"   // -L bindAddr -> targetAddr via remote SSH
	ForwardRemote  ForwardType = "remote"  // -R remoteBindAddr -> localTargetAddr
	ForwardDynamic ForwardType = "dynamic" // -D local SOCKS5 proxy via remote SSH
)

// PortForwardRule represents an active SSH port forwarding tunnel.
type PortForwardRule struct {
	ID         string
	Type       ForwardType
	BindAddr   string
	TargetAddr string
	ActiveConns atomic.Int64
	BytesMoved  atomic.Uint64
	listener   net.Listener
	stopOnce   sync.Once
}

func (r *PortForwardRule) Stop() {
	r.stopOnce.Do(func() {
		if r.listener != nil {
			_ = r.listener.Close()
		}
	})
}

// SSHSession implements StreamSession, PacketSession, VFSSession (via multiplexed SFTP), and TunnelSession.
// BuildShellIntegrationBootstrapCommand constructs a compact Bash & Zsh compatible POSIX bootstrap line
// emitting OSC 7 remote working directory updates and full OSC 133 (A/B/C/D;exit_code) command block boundaries.
func BuildShellIntegrationBootstrapCommand() string {
	// Pure POSIX-sh syntax (zero bash/zsh-only `+=(...)` tokens outside eval) so BusyBox ash / Debian dash never raise syntax errors.
	return ` if [ -n "${ZSH_VERSION:-}" ]; then eval '__mt_precmd(){ local ec=$?; [ -n "${__mt_run:-}" ] && printf "\033]133;D;%d\007" "$ec"; __mt_run=""; printf "\033]7;file://%s%s\007\033]133;A\007\033]133;B\007" "${HOST:-localhost}" "$PWD"; }; __mt_preexec(){ __mt_run=1; printf "\033]133;C\007"; }; precmd_functions+=(__mt_precmd); preexec_functions+=(__mt_preexec)'; elif [ -n "${BASH_VERSION:-}" ]; then export PROMPT_COMMAND='__mt_ec=$?; [ -n "${__mt_run:-}" ] && printf "\033]133;D;%d\007" "$__mt_ec"; __mt_run=""; printf "\033]7;file://%s%s\007\033]133;A\007\033]133;B\007" "${HOSTNAME:-localhost}" "$PWD"'; fi; clear` + "\n"
}

type SSHSession struct {
	core       *sessionCore
	client      *ssh.Client
	rawConn     net.Conn
	muxLease    *sshMuxLease
	jumpClients []*ssh.Client
	jumpConns   []net.Conn
	shellSess  *ssh.Session
	stdin      io.WriteCloser
	writeMu    sync.Mutex
	localAddr  string
	remoteAddr string
	splitter   FrameSplitter

	// Lazily initialized multiplexed SFTP client over the same *ssh.Client (never locked across network handshake)
	sftpMu       sync.Mutex
	sftpClient   *sftp.Client
	sftpInflight chan struct{}

	// Lazily initialized persistent fileless `memfd` remote agent
	agentMu           sync.Mutex
	agentUser         *remoteagent.Client
	agentSudo         *remoteagent.Client
	agentBootUser     chan struct{}
	agentBootSudo     chan struct{}
	agentUserDisabled bool
	agentSudoDisabled bool

	// Port forwarding & X11/Wayland GUI display forwarding manager
	fwdMu    sync.RWMutex
	forwards map[string]*PortForwardRule
	fwdSeq   atomic.Uint64
	guiFwd   *sshGUIForwarder

	streamActive atomic.Bool
	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ StreamSession = (*SSHSession)(nil)
	_ PacketSession = (*SSHSession)(nil)
	_ VFSSession    = (*SSHSession)(nil)
	_ TunnelSession = (*SSHSession)(nil)
)

// IsMultiplexed reports whether this SSHSession shares an already-authenticated master connection from DefaultSSHPool().
func (s *SSHSession) IsMultiplexed() bool { return s != nil && s.muxLease != nil && s.muxLease.IsShared() }

func (s *SSHSession) ID() string          { return s.core.ID() }
func (s *SSHSession) Protocol() string    { return s.core.Protocol() }
func (s *SSHSession) URI() string         { return s.core.URI() }
func (s *SSHSession) State() SessionState { return s.core.State() }
func (s *SSHSession) Stats() SessionStats { return s.core.statsSnapshot(1) }

func (s *SSHSession) OnStateChange(fn func(SessionState, error)) func() {
	return s.core.OnStateChange(fn)
}

func (s *SSHSession) Tap(fn func(Frame)) func() {
	return s.core.Tap(fn)
}

func (s *SSHSession) sendKeepaliveBounded(timeout time.Duration) error {
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	default:
	}
	if s.client == nil {
		return ErrSessionClosed
	}
	if timeout <= 0 {
		timeout = defaultSSHKeepaliveTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := runBoundedWithClose(ctx, s.closeCh, timeout, nil, func() (bool, error) {
		ok, _, reqErr := s.client.SendRequest("keepalive@openssh.com", true, nil)
		return ok, reqErr
	})
	return err
}

// SendKeepalive sends a bounded out-of-band SSH protocol keepalive request without disturbing terminal output.
// If the underlying TCP socket is blackholed and fails to respond within defaultSSHKeepaliveTimeout, the dead transport is aborted.
func (s *SSHSession) SendKeepalive() error {
	err := s.sendKeepaliveBounded(defaultSSHKeepaliveTimeout)
	if err != nil && !errors.Is(err, ErrSessionClosed) {
		s.abortDeadTransport(fmt.Errorf("ssh keepalive failed: %w", err))
	}
	return err
}

func (s *SSHSession) keepaliveLoop(interval time.Duration) {
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	probeTimeout := min(max(interval/2, 2*time.Second), defaultSSHKeepaliveTimeout)
	if interval < 2*time.Second {
		probeTimeout = max(interval, 400*time.Millisecond)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.closeCh:
			return
		case <-ticker.C:
			if err := s.sendKeepaliveBounded(probeTimeout); err != nil {
				if !errors.Is(err, ErrSessionClosed) {
					s.abortDeadTransport(fmt.Errorf("ssh dead-peer keepalive timeout: %w", err))
				}
				return
			}
		}
	}
}

func (s *SSHSession) watchMasterLeaseDone() {
	if s.muxLease == nil {
		return
	}
	select {
	case <-s.closeCh:
		return
	case <-s.muxLease.Done():
		s.closeWithCause(errors.New("ssh multiplexed master connection closed"), false)
	}
}

func (s *SSHSession) abortDeadTransport(cause error) {
	if cause == nil {
		cause = errors.New("ssh transport unresponsive")
	}
	s.closeWithCause(cause, true)
}

func (s *SSHSession) pumpReader(r io.Reader) {
	buf := make([]byte, 16384)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			s.streamCond.L.Lock()
			if s.streamActive.Load() {
				for s.streamBuf.Len() >= maxStreamBacklog && !s.streamClosed {
					s.streamCond.Wait()
				}
				if !s.streamClosed {
					_, _ = s.streamBuf.Write(chunk)
					s.streamCond.Broadcast()
				}
			} else if !s.streamClosed {
				if overflow := s.streamBuf.Len() + len(chunk) - maxStreamBacklog; overflow > 0 {
					_ = s.streamBuf.Next(overflow)
				}
				_, _ = s.streamBuf.Write(chunk)
				s.streamCond.Broadcast()
			}
			s.streamCond.L.Unlock()

			for _, f := range s.splitter.Feed(chunk) {
				s.core.emitFrame(DirRX, "ssh", s.localAddr, s.remoteAddr, f, nil)
			}
		}
		if err != nil {
			_ = s.Close()
			return
		}
	}
}

func (s *SSHSession) Read(p []byte) (int, error) {
	s.streamActive.Store(true)
	s.streamCond.L.Lock()
	defer s.streamCond.L.Unlock()
	for s.streamBuf.Len() == 0 && !s.streamClosed {
		s.streamCond.Wait()
	}
	if s.streamBuf.Len() > 0 {
		n, err := s.streamBuf.Read(p)
		s.streamCond.Broadcast()
		return n, err
	}
	return 0, io.EOF
}

func (s *SSHSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *SSHSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	default:
	}
	sh := s.shellSess
	if sh == nil {
		return ErrSessionClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultSSHControlReqTimeout)
	defer cancel()
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHControlReqTimeout, nil, func() (struct{}, error) {
		return struct{}{}, sh.WindowChange(rows, cols)
	})
	return err
}

func (s *SSHSession) SetControlLine(line ControlLine, active bool) error { return ErrUnsupportedFeature }
func (s *SSHSession) ControlLines() (map[ControlLine]bool, error)        { return nil, ErrUnsupportedFeature }

func (s *SSHSession) SendBreak(duration time.Duration) error {
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	default:
	}
	sh := s.shellSess
	if sh == nil {
		return ErrSessionClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultSSHControlReqTimeout)
	defer cancel()
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHControlReqTimeout, nil, func() (bool, error) {
		return sh.SendRequest("break", false, ssh.Marshal(struct{ Len uint32 }{uint32(duration.Milliseconds())}))
	})
	return err
}

func (s *SSHSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	in := s.stdin
	if in == nil {
		return ErrSessionClosed
	}
	buf := append([]byte(nil), payload...)
	n, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHWriteFrameTimeout, nil, func() (int, error) {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		if s.stdin == nil {
			return 0, ErrSessionClosed
		}
		return s.stdin.Write(buf)
	})
	if err != nil {
		if isTimeoutOrClosedError(err) && ctx.Err() == nil {
			go func() {
				if kErr := s.sendKeepaliveBounded(2 * time.Second); kErr != nil && !errors.Is(kErr, ErrSessionClosed) {
					s.abortDeadTransport(fmt.Errorf("ssh write stalled on dead peer: %w", kErr))
				}
			}()
		}
		return err
	}
	s.core.emitFrame(DirTX, "ssh", s.localAddr, s.remoteAddr, buf[:n], opts.Meta)
	return nil
}

func (s *SSHSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

// Dialer implements TunnelSession so nested protocols can dial/listen over this SSH connection.
// RemoteAddr returns the remote SSH endpoint address (host:port).
func (s *SSHSession) RemoteAddr() string {
	return s.remoteAddr
}

func (s *SSHSession) openSessionBounded(ctx context.Context) (*ssh.Session, error) {
	sess, err := openSSHClientSessionBounded(ctx, s.client, s.closeCh)
	if err != nil && isTimeoutOrClosedError(err) && (ctx == nil || ctx.Err() == nil) && !errors.Is(err, ErrSessionClosed) {
		s.abortDeadTransport(fmt.Errorf("ssh channel open timeout on dead peer: %w", err))
	}
	return sess, err
}

// ExecCommand executes a non-interactive background command over an independent
// multiplexed SSHv2 channel on the active *ssh.Client without disturbing the user's PTY shell.
func (s *SSHSession) ExecCommand(ctx context.Context, command string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.closeCh:
		return "", ErrSessionClosed
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}
	if s.client == nil {
		return "", ErrSessionClosed
	}

	execSess, err := s.openSessionBounded(ctx)
	if err != nil {
		return "", fmt.Errorf("ssh exec session: %w", err)
	}
	closeAsync := func(sendSignals bool) {
		go func(es *ssh.Session, sig bool) {
			if sig {
				_ = es.Signal(ssh.SIGINT)
				time.Sleep(80 * time.Millisecond)
				_ = es.Signal(ssh.SIGTERM)
			}
			_ = es.Close()
		}(execSess, sendSignals)
	}

	type execRes struct {
		out []byte
		err error
	}
	done := make(chan execRes, 1)
	go func() {
		b, cErr := execSess.CombinedOutput(command)
		done <- execRes{out: b, err: cErr}
	}()

	select {
	case <-s.closeCh:
		closeAsync(true)
		return "", ErrSessionClosed
	case <-ctx.Done():
		closeAsync(true)
		return "", ctx.Err()
	case r := <-done:
		closeAsync(false)
		if r.err != nil && len(r.out) == 0 {
			return "", r.err
		}
		return string(r.out), nil
	}
}

// DialUnix opens a remote Unix domain socket channel ("direct-streamlocal@openssh.com")
// over the active SSH connection (e.g. /var/run/docker.sock or /run/podman/podman.sock)
// wrapped in a deadline-capable net.Conn so HTTP timeouts and dead-network drops never hang.
func (s *SSHSession) DialUnix(ctx context.Context, socketPath string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.closeCh:
		return nil, ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	cli := s.client
	if cli == nil {
		return nil, ErrSessionClosed
	}
	dialTimeout := defaultSSHChannelOpenTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < dialTimeout {
			dialTimeout = rem
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	rawCh, err := runBoundedWithClose(
		dialCtx,
		s.closeCh,
		dialTimeout,
		func(c net.Conn) {
			if c != nil {
				_ = c.Close()
			}
		},
		func() (net.Conn, error) {
			return cli.DialContext(dialCtx, "unix", socketPath)
		},
	)
	if err != nil {
		if isTimeoutOrClosedError(err) && ctx.Err() == nil && !errors.Is(err, ErrSessionClosed) {
			go func() {
				if kErr := s.sendKeepaliveBounded(2 * time.Second); kErr != nil && !errors.Is(kErr, ErrSessionClosed) {
					s.abortDeadTransport(fmt.Errorf("ssh streamlocal dial timeout on dead peer: %w", kErr))
				}
			}()
		}
		return nil, err
	}
	return newSSHDeadlineConn(rawCh, s.closeCh), nil
}

// ExecStream executes a remote command over an independent multiplexed SSHv2 channel
// streaming arbitrary binary stdin, stdout, and stderr (ideal for sudo -S & tar import/export).
func (s *SSHSession) ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	if s.client == nil {
		return ErrSessionClosed
	}
	execSess, err := s.openSessionBounded(ctx)
	if err != nil {
		return fmt.Errorf("ssh stream session: %w", err)
	}
	closeAsync := func(sendSignals bool) {
		go func(es *ssh.Session, sig bool) {
			if sig {
				_ = es.Signal(ssh.SIGINT)
				time.Sleep(80 * time.Millisecond)
				_ = es.Signal(ssh.SIGTERM)
			}
			_ = es.Close()
		}(execSess, sendSignals)
	}

	execSess.Stdin = stdin
	execSess.Stdout = stdout
	execSess.Stderr = stderr

	done := make(chan error, 1)
	go func() {
		done <- execSess.Run(command)
	}()

	select {
	case <-s.closeCh:
		closeAsync(true)
		return ErrSessionClosed
	case <-ctx.Done():
		closeAsync(true)
		return ctx.Err()
	case rErr := <-done:
		closeAsync(false)
		return rErr
	}
}

func (s *SSHSession) Dialer() TransportDialer {
	base := NewDirectTransport(DirectOptions{})
	mw := TunnelMiddleware(TunnelHooks{
		LayerName: "ssh(" + s.remoteAddr + ")",
		DialStream: func(ctx context.Context, network, addr string) (net.Conn, error) {
			cli := s.client
			if cli == nil {
				return nil, ErrSessionClosed
			}
			c, err := runBoundedWithClose(
				ctx,
				s.closeCh,
				defaultSSHChannelOpenTimeout,
				func(late net.Conn) {
					if late != nil {
						_ = late.Close()
					}
				},
				func() (net.Conn, error) {
					return cli.DialContext(ctx, network, addr)
				},
			)
			if err != nil {
				return nil, err
			}
			return newSSHDeadlineConn(c, s.closeCh), nil
		},
		ListenStream: func(ctx context.Context, network, addr string) (net.Listener, error) {
			cli := s.client
			if cli == nil {
				return nil, ErrSessionClosed
			}
			return runBoundedWithClose(
				ctx,
				s.closeCh,
				defaultSSHChannelOpenTimeout,
				func(ln net.Listener) {
					if ln != nil {
						_ = ln.Close()
					}
				},
				func() (net.Listener, error) {
					return cli.Listen(network, addr)
				},
			)
		},
	})
	return mw(base)
}

// --- SSH Port Forwarding Manager (-L, -R, -D SOCKS5) ---

// StartForward starts a Local (-L), Remote (-R), or Dynamic SOCKS5 (-D) tunnel over this SSH connection.
func (s *SSHSession) StartForward(fwdType ForwardType, bindAddr, targetAddr string) (*PortForwardRule, error) {
	select {
	case <-s.closeCh:
		return nil, ErrSessionClosed
	default:
	}
	var ln net.Listener
	var err error

	switch fwdType {
	case ForwardLocal, ForwardDynamic:
		ln, err = net.Listen("tcp", bindAddr)
	case ForwardRemote:
		cli := s.client
		if cli == nil {
			return nil, ErrSessionClosed
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultSSHChannelOpenTimeout)
		defer cancel()
		ln, err = runBoundedWithClose(
			ctx,
			s.closeCh,
			defaultSSHChannelOpenTimeout,
			func(late net.Listener) {
				if late != nil {
					_ = late.Close()
				}
			},
			func() (net.Listener, error) {
				return cli.Listen("tcp", bindAddr)
			},
		)
	default:
		return nil, fmt.Errorf("ssh forward: unsupported type %q", fwdType)
	}
	if err != nil {
		return nil, fmt.Errorf("ssh forward bind %s: %w", bindAddr, err)
	}

	id := fmt.Sprintf("fwd-%d", s.fwdSeq.Add(1))
	rule := &PortForwardRule{
		ID:         id,
		Type:       fwdType,
		BindAddr:   ln.Addr().String(),
		TargetAddr: targetAddr,
		listener:   ln,
	}

	s.fwdMu.Lock()
	s.forwards[id] = rule
	s.fwdMu.Unlock()

	go s.serveForward(rule)
	return rule, nil
}

func (s *SSHSession) Forwards() []*PortForwardRule {
	s.fwdMu.RLock()
	out := make([]*PortForwardRule, 0, len(s.forwards))
	for _, r := range s.forwards {
		out = append(out, r)
	}
	s.fwdMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *SSHSession) StopForward(id string) error {
	s.fwdMu.Lock()
	r, ok := s.forwards[id]
	if ok {
		delete(s.forwards, id)
	}
	s.fwdMu.Unlock()
	if !ok {
		return fmt.Errorf("ssh forward %q not found", id)
	}
	r.Stop()
	return nil
}

func (s *SSHSession) serveForward(rule *PortForwardRule) {
	defer rule.Stop()
	for {
		inConn, err := rule.listener.Accept()
		if err != nil {
			return
		}
		rule.ActiveConns.Add(1)
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				rule.ActiveConns.Add(-1)
			}()
			switch rule.Type {
			case ForwardLocal:
				dCtx, cancel := context.WithTimeout(context.Background(), defaultSSHChannelOpenTimeout)
				outRaw, dErr := s.client.DialContext(dCtx, "tcp", rule.TargetAddr)
				cancel()
				if dErr != nil {
					return
				}
				outConn := newSSHDeadlineConn(outRaw, s.closeCh)
				defer outConn.Close()
				pipeBidirectional(c, outConn, &rule.BytesMoved)

			case ForwardRemote:
				outConn, dErr := net.DialTimeout("tcp", rule.TargetAddr, 10*time.Second)
				if dErr != nil {
					return
				}
				defer outConn.Close()
				pipeBidirectional(c, outConn, &rule.BytesMoved)

			case ForwardDynamic:
				s.serveDynamicSOCKS5Conn(c, &rule.BytesMoved)
			}
		}(inConn)
	}
}

func (s *SSHSession) serveDynamicSOCKS5Conn(c net.Conn, counter *atomic.Uint64) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{0x05, 0x00}) // No auth on local dynamic port

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(c, dLen[:]); err != nil {
			return
		}
		dom := make([]byte, dLen[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(c, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:]))))
	dCtx, cancel := context.WithTimeout(context.Background(), defaultSSHChannelOpenTimeout)
	remoteRaw, err := s.client.DialContext(dCtx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	remoteConn := newSSHDeadlineConn(remoteRaw, s.closeCh)
	defer remoteConn.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	pipeBidirectional(c, remoteConn, counter)
}

func pipeBidirectional(a, b net.Conn, counter *atomic.Uint64) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyCount := func(dst, src net.Conn) {
		defer wg.Done()
		n, _ := io.Copy(dst, src)
		if n > 0 && counter != nil {
			counter.Add(uint64(n))
		}
		_ = dst.SetReadDeadline(time.Now())
	}
	go copyCount(a, b)
	go copyCount(b, a)
	wg.Wait()
}

// --- Multiplexed SFTP VFSSession Methods on SSHSession ---

// ensureSFTP lazily opens the multiplexed SFTP subsystem without holding s.sftpMu across network I/O
// so SSHSession.Close() and concurrent UI operations never block on dead TCP connections.
func (s *SSHSession) ensureSFTP(ctx context.Context) (*sftp.Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		select {
		case <-s.closeCh:
			return nil, ErrSessionClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		s.sftpMu.Lock()
		if s.sftpClient != nil {
			sc := s.sftpClient
			s.sftpMu.Unlock()
			return sc, nil
		}
		if waitCh := s.sftpInflight; waitCh != nil {
			s.sftpMu.Unlock()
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
		s.sftpInflight = waitCh
		s.sftpMu.Unlock()

		cli := s.client
		if cli == nil {
			s.sftpMu.Lock()
			s.sftpInflight = nil
			close(waitCh)
			s.sftpMu.Unlock()
			return nil, ErrSessionClosed
		}

		sc, err := runBoundedWithClose(
			ctx,
			s.closeCh,
			defaultSSHMetadataOpTimeout,
			func(late *sftp.Client) {
				if late != nil {
					_ = late.Close()
				}
			},
			func() (*sftp.Client, error) {
				return sftp.NewClient(cli)
			},
		)

		s.sftpMu.Lock()
		s.sftpInflight = nil
		close(waitCh)
		select {
		case <-s.closeCh:
			s.sftpMu.Unlock()
			if sc != nil {
				go func() { _ = sc.Close() }()
			}
			return nil, ErrSessionClosed
		default:
		}
		if err != nil {
			s.sftpMu.Unlock()
			if isTimeoutOrClosedError(err) && ctx.Err() == nil && !errors.Is(err, ErrSessionClosed) {
				go func() {
					if kErr := s.sendKeepaliveBounded(2 * time.Second); kErr != nil && !errors.Is(kErr, ErrSessionClosed) {
						s.abortDeadTransport(fmt.Errorf("ssh sftp subsystem timeout on dead peer: %w", kErr))
					}
				}()
			}
			return nil, fmt.Errorf("ssh sftp subsystem: %w", err)
		}
		s.sftpClient = sc
		s.sftpMu.Unlock()
		return sc, nil
	}
}

func runSFTPOp[T any](s *SSHSession, ctx context.Context, onLate func(T), fn func(*sftp.Client) (T, error)) (T, error) {
	var zero T
	sc, err := s.ensureSFTP(ctx)
	if err != nil {
		return zero, err
	}
	res, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, onLate, func() (T, error) {
		return fn(sc)
	})
	if err != nil && isTimeoutOrClosedError(err) && (ctx == nil || ctx.Err() == nil) && !errors.Is(err, ErrSessionClosed) {
		go func() {
			if kErr := s.sendKeepaliveBounded(2 * time.Second); kErr != nil && !errors.Is(kErr, ErrSessionClosed) {
				s.abortDeadTransport(fmt.Errorf("ssh sftp request timeout on dead peer: %w", kErr))
			}
		}()
	}
	return res, err
}

func normalizeSFTPPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if len(p) >= 2 && p[1] == ':' {
		p = "/" + p
	}
	return p
}

func normalizeSFTPDirQuery(p string) string {
	p = normalizeSFTPPath(p)
	if len(p) == 3 && p[0] == '/' && p[2] == ':' {
		return p + "/"
	}
	return p
}

func (s *SSHSession) Pwd(ctx context.Context) (string, error) {
	return runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (string, error) {
		wd, err := sc.Getwd()
		return normalizeSFTPPath(wd), err
	})
}

func (s *SSHSession) ReadDir(ctx context.Context, dirPath string) ([]FileEntry, error) {
	return runSFTPOp(s, ctx, nil, func(sc *sftp.Client) ([]FileEntry, error) {
		return sftpReadDir(sc, dirPath)
	})
}

func (s *SSHSession) Stat(ctx context.Context, p string) (FileEntry, error) {
	return runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (FileEntry, error) {
		return sftpStat(sc, p)
	})
}

func (s *SSHSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	_, err := runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (struct{}, error) {
		return struct{}{}, sc.MkdirAll(p)
	})
	return err
}

func (s *SSHSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	return runSFTPOp(
		s,
		ctx,
		func(rc io.ReadCloser) {
			if rc != nil {
				_ = rc.Close()
			}
		},
		func(sc *sftp.Client) (io.ReadCloser, error) {
			return sftpOpenReader(sc, p, offset)
		},
	)
}

func (s *SSHSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	return runSFTPOp(
		s,
		ctx,
		func(wc io.WriteCloser) {
			if wc != nil {
				_ = wc.Close()
			}
		},
		func(sc *sftp.Client) (io.WriteCloser, error) {
			return sftpOpenWriter(sc, p, opts)
		},
	)
}

func (s *SSHSession) Rename(ctx context.Context, oldPath, newPath string) error {
	_, err := runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (struct{}, error) {
		return struct{}{}, sc.PosixRename(oldPath, newPath)
	})
	return err
}

func (s *SSHSession) Remove(ctx context.Context, p string, recursive bool) error {
	_, err := runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (struct{}, error) {
		return struct{}{}, sftpRemove(sc, p, recursive)
	})
	return err
}

func (s *SSHSession) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	_, err := runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (struct{}, error) {
		return struct{}{}, sc.Chmod(p, mode)
	})
	return err
}

func (s *SSHSession) CreateSymlink(ctx context.Context, targetPath, linkPath string) error {
	_, err := runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (struct{}, error) {
		return struct{}{}, sc.Symlink(normalizeSFTPPath(targetPath), normalizeSFTPPath(linkPath))
	})
	return err
}

func (s *SSHSession) ReadLink(ctx context.Context, linkPath string) (string, error) {
	return runSFTPOp(s, ctx, nil, func(sc *sftp.Client) (string, error) {
		return sc.ReadLink(normalizeSFTPPath(linkPath))
	})
}

func (s *SSHSession) closeWithCause(cause error, forceEvictMaster bool) {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, cause)
		close(s.closeCh)

		if asyncSp, ok := s.splitter.(AsyncFrameSplitter); ok {
			_ = asyncSp.Close()
		}

		// Wake stream readers and ring waiters immediately before any network teardown
		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()
		s.core.closeRing()

		// Detach active port-forward rules under pointer-only lock
		s.fwdMu.Lock()
		fwds := make([]*PortForwardRule, 0, len(s.forwards))
		for _, r := range s.forwards {
			fwds = append(fwds, r)
		}
		s.forwards = make(map[string]*PortForwardRule)
		s.fwdMu.Unlock()

		// Detach fileless remote agents and SFTP subsystem under microsecond pointer-only locks
		agentU, agentSu := s.detachRemoteAgents()

		s.sftpMu.Lock()
		sc := s.sftpClient
		s.sftpClient = nil
		s.sftpMu.Unlock()

		stdin := s.stdin
		shellSess := s.shellSess
		lease := s.muxLease
		cli := s.client
		rawC := s.rawConn
		jClis := append([]*ssh.Client(nil), s.jumpClients...)
		jConns := append([]net.Conn(nil), s.jumpConns...)

		// Release or force-evict multiplex pool lease synchronously (<2us in-memory + non-blocking rawConn abort)
		// so immediate in-place ReconnectTab never reuses a closing master entry!
		if lease != nil {
			if forceEvictMaster {
				lease.ForceEvictAndAbort()
			} else {
				lease.Release()
			}
		} else {
			abortNetConnImmediate(rawC)
			for i := len(jConns) - 1; i >= 0; i-- {
				abortNetConnImmediate(jConns[i])
			}
		}

		if cause != nil {
			s.core.setState(StateError, cause)
		} else {
			s.core.setState(StateClosed, nil)
		}

		// Drain all SSH channel / subsystem close messages asynchronously off the caller's thread
		go func() {
			for _, r := range fwds {
				r.Stop()
			}
			if agentU != nil {
				_ = agentU.Close()
			}
			if agentSu != nil {
				_ = agentSu.Close()
			}
			if sc != nil {
				_ = sc.Close()
			}
			if stdin != nil {
				_ = stdin.Close()
			}
			if shellSess != nil {
				_ = shellSess.Close()
			}
			if lease == nil {
				if cli != nil {
					_ = cli.Close()
				}
				for i := len(jClis) - 1; i >= 0; i-- {
					if jClis[i] != nil {
						_ = jClis[i].Close()
					}
				}
			}
		}()
	})
}

func (s *SSHSession) Close() error {
	s.closeWithCause(nil, false)
	return nil
}

// --- Shared SFTP Helper Functions ---

func expandHomePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func sftpReadDir(sc *sftp.Client, dirPath string) ([]FileEntry, error) {
	if dirPath == "" {
		var err error
		dirPath, err = sc.Getwd()
		if err != nil {
			dirPath = "."
		}
	}
	dirPath = normalizeSFTPPath(dirPath)
	infos, err := sc.ReadDir(normalizeSFTPDirQuery(dirPath))
	if err != nil {
		return nil, err
	}
	out := make([]FileEntry, 0, len(infos))
	for _, info := range infos {
		full := path.Join(dirPath, info.Name())
		isDir := info.IsDir()
		var linkTarget string
		if info.Mode()&os.ModeSymlink != 0 {
			linkTarget, _ = sc.ReadLink(full)
			if st, sErr := sc.Stat(full); sErr == nil && st.IsDir() {
				isDir = true
			}
		}
		out = append(out, FileEntry{
			Name:    info.Name(),
			Path:    full,
			Size:    info.Size(),
			Mode:    info.Mode(),
			ModTime: info.ModTime(),
			IsDir:   isDir,
			Symlink: linkTarget,
		})
	}
	return out, nil
}

func sftpStat(sc *sftp.Client, p string) (FileEntry, error) {
	p = normalizeSFTPPath(p)
	info, err := sc.Stat(p)
	if err != nil {
		return FileEntry{}, err
	}
	return FileEntry{
		Name:    info.Name(),
		Path:    p,
		Size:    info.Size(),
		Mode:    info.Mode(),
		ModTime: info.ModTime(),
		IsDir:   info.IsDir(),
	}, nil
}

func sftpOpenReader(sc *sftp.Client, p string, offset int64) (io.ReadCloser, error) {
	p = normalizeSFTPPath(p)
	f, err := sc.Open(p)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

func sftpOpenWriter(sc *sftp.Client, p string, opts WriteOptions) (io.WriteCloser, error) {
	p = normalizeSFTPPath(p)
	flags := os.O_WRONLY | os.O_CREATE
	if opts.Append {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}
	f, err := sc.OpenFile(p, flags)
	if err != nil {
		return nil, err
	}
	if opts.Perm != 0 {
		_ = f.Chmod(opts.Perm)
	}
	return f, nil
}

func sftpRemove(sc *sftp.Client, p string, recursive bool) error {
	p = normalizeSFTPPath(p)
	info, err := sc.Lstat(p)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return sc.Remove(p)
	}
	if !recursive {
		return sc.RemoveDirectory(p)
	}
	children, err := sc.ReadDir(p)
	if err != nil {
		return err
	}
	for _, ch := range children {
		if err := sftpRemove(sc, path.Join(p, ch.Name()), true); err != nil {
			return err
		}
	}
	return sc.RemoveDirectory(p)
}

func dialSSHJumpChain(
	ctx context.Context,
	baseTransport TransportDialer,
	jumpSpec string,
	targetCfg ConfigMap,
	hostKeyCB ssh.HostKeyCallback,
	promptCB AuthPromptCallback,
) (TransportDialer, []*ssh.Client, []net.Conn, error) {
	tx, clis, conns, closers, err := dialSSHJumpChainWithClosers(ctx, baseTransport, jumpSpec, targetCfg, hostKeyCB, promptCB)
	if err != nil {
		for _, c := range closers {
			if c != nil {
				_ = c.Close()
			}
		}
	}
	return tx, clis, conns, err
}

func dialSSHJumpChainWithClosers(
	ctx context.Context,
	baseTransport TransportDialer,
	jumpSpec string,
	targetCfg ConfigMap,
	hostKeyCB ssh.HostKeyCallback,
	promptCB AuthPromptCallback,
) (TransportDialer, []*ssh.Client, []net.Conn, []io.Closer, error) {
	if resolved := sshconfig.ResolveProxyJumpFromFile(jumpSpec, ""); resolved != "" {
		jumpSpec = resolved
	}
	hops := sshconfig.SplitProxyJumpHops(jumpSpec)
	curTransport := baseTransport
	var clients []*ssh.Client
	var conns []net.Conn
	var closers []io.Closer

	cleanup := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			_ = clients[i].Close()
		}
		for i := len(conns) - 1; i >= 0; i-- {
			_ = conns[i].Close()
		}
		for _, c := range closers {
			if c != nil {
				_ = c.Close()
			}
		}
	}

	for _, rawHop := range hops {
		hop := strings.TrimSpace(rawHop)
		if hop == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(hop), "wg://") || strings.HasPrefix(strings.ToLower(hop), "wireguard://") {
			mw, pErr := ProxyURIMiddleware(hop)
			if pErr != nil {
				cleanup()
				return nil, nil, nil, nil, pErr
			}
			if mw != nil {
				curTransport = mw(curTransport)
			}
			continue
		}
		hopCfg := targetCfg.Clone()
		hopCfg["jump_host"] = ""
		var hopHost string
		hopPort := 22

		if strings.Contains(hop, "://") {
			u, err := url.Parse(hop)
			if err != nil {
				cleanup()
				return nil, nil, nil, nil, err
			}
			hopHost = u.Hostname()
			if pStr := u.Port(); pStr != "" {
				if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv > 0 {
					hopPort = pv
				}
			}
			if u.User != nil {
				if un := u.User.Username(); un != "" {
					hopCfg["user"] = un
				}
				if pw, hasPw := u.User.Password(); hasPw {
					hopCfg["password"] = pw
					hopCfg["auth_method"] = "auto"
				}
			}
			q := u.Query()
			if q.Get("key_path") != "" || q.Get("auth_method") != "" || q.Get("cert_path") != "" || q.Get("identity_agent") != "" {
				delete(hopCfg, "key_path")
				delete(hopCfg, "cert_path")
				delete(hopCfg, "identity_agent")
				delete(hopCfg, "private_key_pem")
				delete(hopCfg, "passphrase")
				delete(hopCfg, "keyring_id")
				if u.User == nil {
					delete(hopCfg, "password")
				} else if _, hasPw := u.User.Password(); !hasPw {
					delete(hopCfg, "password")
				}
			}
			for k, vals := range q {
				if len(vals) > 0 {
					hopCfg[k] = vals[0]
				}
			}
		} else {
			userPart := ""
			hostPortPart := hop
			if at := strings.LastIndexByte(hop, '@'); at > 0 {
				userPart = hop[:at]
				hostPortPart = hop[at+1:]
			}
			if userPart != "" {
				if colon := strings.IndexByte(userPart, ':'); colon >= 0 {
					hopCfg["user"] = userPart[:colon]
					hopCfg["password"] = userPart[colon+1:]
					hopCfg["auth_method"] = "auto"
				} else {
					hopCfg["user"] = userPart
				}
			}
			if h, pStr, sErr := net.SplitHostPort(hostPortPart); sErr == nil {
				hopHost = h
				if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv > 0 {
					hopPort = pv
				}
			} else {
				trimmedHost := strings.TrimSpace(hostPortPart)
				if strings.HasPrefix(trimmedHost, "[") && strings.HasSuffix(trimmedHost, "]") {
					trimmedHost = trimmedHost[1 : len(trimmedHost)-1]
				}
				hopHost = trimmedHost
			}
		}

		if strings.TrimSpace(hopHost) == "" {
			cleanup()
			return nil, nil, nil, nil, fmt.Errorf("invalid jump host %q", hop)
		}

		hopAddr := net.JoinHostPort(hopHost, strconv.Itoa(hopPort))
		hopSSHCfg, hopCloser, err := buildSSHClientConfigWithAgentCloser(ctx, hopCfg.String("user")+"@"+hopAddr, hopCfg, promptCB)
		if hopCloser != nil {
			closers = append(closers, hopCloser)
		}
		if err != nil {
			cleanup()
			return nil, nil, nil, nil, err
		}
		if hostKeyCB != nil {
			hopSSHCfg.HostKeyCallback = hostKeyCB
		}
		cli, rawC, err := dialSSHClientOverTransport(ctx, curTransport, hopAddr, hopSSHCfg)
		if err != nil {
			cleanup()
			return nil, nil, nil, nil, err
		}
		clients = append(clients, cli)
		conns = append(conns, rawC)

		hopCli := cli
		mw := TunnelMiddleware(TunnelHooks{
			LayerName: "ssh-jump(" + hopAddr + ")",
			DialStream: func(dCtx context.Context, network, addr string) (net.Conn, error) {
				c, dErr := hopCli.DialContext(dCtx, network, addr)
				if dErr != nil {
					return nil, dErr
				}
				return newSSHDeadlineConn(c, nil), nil
			},
			ListenStream: func(_ context.Context, network, addr string) (net.Listener, error) {
				return hopCli.Listen(network, addr)
			},
		})
		curTransport = mw(curTransport)
	}
	return curTransport, clients, conns, closers, nil
}
