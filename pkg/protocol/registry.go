/**
 * @file registry.go
 * @brief Thread-safe multi-protocol driver registry, interactive MFA/Passphrase prompt hooks, and URI dispatcher.
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/s3vendor"
)

// AuthPromptQuestion describes a single interactive authentication challenge field
// (such as an SSH Keyboard-Interactive PAM/OTP prompt, missing password, or encrypted private-key passphrase).
type AuthPromptQuestion struct {
	Prompt       string
	Echo         bool
	DefaultValue string
}

// AuthPromptRequest encapsulates an interactive authentication challenge emitted during session establishment.
type AuthPromptRequest struct {
	Kind        string // "keyboard-interactive", "password", "passphrase", or "agent-sign"
	Target      string // e.g. "ops@bastion.corp:22"
	User        string
	Instruction string
	TOTPSecret  string // Optional configured RFC 6238 TOTP secret for 1-click UI generation
	Questions   []AuthPromptQuestion
}

// AuthPromptCallback synchronously resolves an interactive authentication challenge (for example via a UI modal).
type AuthPromptCallback func(ctx context.Context, req AuthPromptRequest) ([]string, error)

// DriverMeta describes a protocol plugin for UI discovery, command palette search, and session dialogs.
type DriverMeta struct {
	Name         string         // Canonical driver ID, e.g. "raw-tcp"
	DisplayName  string         // Human-readable title, e.g. "Raw TCP (Client / Server)"
	Category     string         // Grouping, e.g. "Raw & Transport", "Shell", "File System"
	Description  string         // Short summary shown in connection picker
	Schemes      []string       // Supported URI schemes, e.g. ["tcp", "tcp-listen"]
	Capabilities CapabilityMask // Bitmask of supported session interfaces
}

// OpenRequest encapsulates validated parameters handed to Driver.Open.
type OpenRequest struct {
	SessionID       string
	Scheme          string
	URI             string
	Config          ConfigMap
	Transport       TransportDialer
	Splitter        FrameSplitter
	HostKeyCallback ssh.HostKeyCallback
	AuthPrompt      AuthPromptCallback
}

// Driver is the plugin contract registered in ProtocolRegistry.
type Driver interface {
	Meta() DriverMeta
	Schema() ConfigSchema
	Open(ctx context.Context, req OpenRequest) (Session, error)
}

// OpenOption customizes Registry.Open and Registry.OpenURI calls.
type OpenOption func(*openOptions)

type openOptions struct {
	transport       TransportDialer
	middlewares     []TransportMiddleware
	splitter        FrameSplitter
	overrides       ConfigMap
	sessionID       string
	hostKeyCallback ssh.HostKeyCallback
	authPrompt      AuthPromptCallback
	rawURI          string
}

// WithHostKeyCallback attaches an OpenSSH known_hosts TOFU, strict, and `@cert-authority` host key verifier to SSH and SFTP handshakes.
func WithHostKeyCallback(cb ssh.HostKeyCallback) OpenOption {
	return func(o *openOptions) { o.hostKeyCallback = cb }
}

// WithAuthPromptCallback attaches an interactive MFA / Keyboard-Interactive / Passphrase prompt handler.
func WithAuthPromptCallback(cb AuthPromptCallback) OpenOption {
	return func(o *openOptions) { o.authPrompt = cb }
}

// WithTransport overrides the base TransportDialer (defaults to DirectTransport).
func WithTransport(t TransportDialer) OpenOption {
	return func(o *openOptions) { o.transport = t }
}

// WithMiddlewares appends transport layers (e.g., SOCKS5, HTTP CONNECT, SSH tunnel, TLS) onto the base transport.
func WithMiddlewares(mws ...TransportMiddleware) OpenOption {
	return func(o *openOptions) { o.middlewares = append(o.middlewares, mws...) }
}

// WithFrameSplitter attaches a stream framing pipeline (idle-timeout, delimiter, or length-prefixed).
func WithFrameSplitter(s FrameSplitter) OpenOption {
	return func(o *openOptions) { o.splitter = s }
}

// WithConfigOverrides merges explicit parameters on top of URI-parsed config values.
func WithConfigOverrides(cfg ConfigMap) OpenOption {
	return func(o *openOptions) { o.overrides = cfg }
}

// WithSessionID assigns a deterministic session identifier instead of an auto-generated one.
func WithSessionID(id string) OpenOption {
	return func(o *openOptions) { o.sessionID = id }
}

// ProtocolRegistry manages registered protocol drivers and orchestrates URI parsing,
// schema validation, pre-connect hooks, transport chaining, and session creation.
type ProtocolRegistry struct {
	mu       sync.RWMutex
	byName   map[string]Driver
	byScheme map[string]Driver
	seq      atomic.Uint64
}

// NewRegistry creates an empty ProtocolRegistry.
func NewRegistry() *ProtocolRegistry {
	return &ProtocolRegistry{
		byName:   make(map[string]Driver),
		byScheme: make(map[string]Driver),
	}
}

// NewDefaultRegistry creates a ProtocolRegistry pre-populated with all built-in protocol drivers.
func NewDefaultRegistry() *ProtocolRegistry {
	r := NewRegistry()
	_ = r.Register(NewSSHDriver())
	_ = r.Register(NewSFTPDriver())
	_ = r.Register(NewFTPDriver())
	_ = r.Register(NewTFTPDriver())
	_ = r.Register(NewS3Driver())
	_ = r.Register(NewWebDAVDriver())
	_ = r.Register(NewSerialDriver())
	_ = r.Register(NewTelnetDriver())
	_ = r.Register(NewWebSocketDriver())
	_ = r.Register(NewUnixSocketDriver())
	_ = r.Register(NewRawTCPDriver())
	_ = r.Register(NewRawUDPDriver())
	return r
}

// Register adds a Driver to the registry, checking for duplicate driver names or URI schemes.
func (r *ProtocolRegistry) Register(d Driver) error {
	if d == nil {
		return fmt.Errorf("protocol registry: nil driver")
	}
	meta := d.Meta()
	name := strings.ToLower(strings.TrimSpace(meta.Name))
	if name == "" {
		return fmt.Errorf("protocol registry: driver has empty Name")
	}
	if len(meta.Schemes) == 0 {
		return fmt.Errorf("protocol registry: driver %q must declare at least one URI scheme", name)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byName[name]; exists {
		return fmt.Errorf("protocol registry: driver %q already registered", name)
	}
	normalizedSchemes := make([]string, 0, len(meta.Schemes))
	for _, sc := range meta.Schemes {
		s := strings.ToLower(strings.TrimSpace(sc))
		if s == "" {
			continue
		}
		if existing, conflict := r.byScheme[s]; conflict {
			return fmt.Errorf("protocol registry: scheme %q already owned by %q", s, existing.Meta().Name)
		}
		normalizedSchemes = append(normalizedSchemes, s)
	}

	r.byName[name] = d
	for _, s := range normalizedSchemes {
		r.byScheme[s] = d
	}
	return nil
}

// DriverByName looks up a registered Driver by canonical name.
func (r *ProtocolRegistry) DriverByName(name string) (Driver, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.byName[strings.ToLower(strings.TrimSpace(name))]
	return d, ok
}

// DriverByScheme looks up a registered Driver by URI scheme (e.g. "tcp", "tcp-listen", "udp-mcast").
func (r *ProtocolRegistry) DriverByScheme(scheme string) (Driver, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.byScheme[strings.ToLower(strings.TrimSpace(scheme))]
	return d, ok
}

// List returns metadata for all registered drivers sorted alphabetically by Name.
func (r *ProtocolRegistry) List() []DriverMeta {
	r.mu.RLock()
	out := make([]DriverMeta, 0, len(r.byName))
	for _, d := range r.byName {
		out = append(out, d.Meta())
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// ListByCapability returns drivers advertising all bits in requiredCap.
func (r *ProtocolRegistry) ListByCapability(requiredCap CapabilityMask) []DriverMeta {
	all := r.List()
	filtered := make([]DriverMeta, 0, len(all))
	for _, m := range all {
		if m.Capabilities.Has(requiredCap) {
			filtered = append(filtered, m)
		}
	}
	return filtered
}

// OpenURI parses rawURI, resolves the matching Driver, validates config against its Schema,
// executes any pre-connect hooks, composes the TransportChain, and opens the Session.
func withRawURI(raw string) OpenOption {
	return func(o *openOptions) { o.rawURI = strings.TrimSpace(raw) }
}

func redactOriginalURISecrets(raw string, schema *ConfigSchema) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" {
		return raw
	}
	if u.User != nil {
		if un := u.User.Username(); un != "" {
			u.User = url.User(un)
		} else {
			u.User = nil
		}
	}
	if u.RawQuery != "" {
		secretKeys := map[string]bool{"password": true, "passphrase": true, "token": true, "private_key_pem": true}
		if schema != nil {
			for _, f := range schema.Fields {
				if f.Type == FieldSecret {
					secretKeys[f.Key] = true
				}
			}
		}
		q := u.Query()
		mutated := false
		for k := range q {
			if secretKeys[k] {
				q.Del(k)
				mutated = true
			} else if k == "proxy_url" || k == "jump_host" {
				q.Set(k, RedactProxyChainSecrets(q.Get(k)))
				mutated = true
			}
		}
		if mutated {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

func (r *ProtocolRegistry) OpenURI(ctx context.Context, rawURI string, opts ...OpenOption) (Session, error) {
	scheme, cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}
	mergedOpts := make([]OpenOption, 0, len(opts)+1)
	mergedOpts = append(mergedOpts, withRawURI(rawURI))
	mergedOpts = append(mergedOpts, opts...)
	return r.Open(ctx, scheme, cfg, mergedOpts...)
}

func (r *ProtocolRegistry) prepareOpenRequest(ctx context.Context, scheme string, cfg ConfigMap, opts ...OpenOption) (Driver, OpenRequest, error) {
	normScheme := strings.ToLower(strings.TrimSpace(scheme))
	driver, ok := r.DriverByScheme(normScheme)
	if !ok {
		return nil, OpenRequest{}, fmt.Errorf("protocol registry: unknown scheme %q", scheme)
	}

	var o openOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	merged := make(ConfigMap)
	for k, v := range cfg {
		merged[k] = v
	}
	for k, v := range o.overrides {
		merged[k] = v
	}
	rawProxyURL := strings.TrimSpace(fmt.Sprint(merged["proxy_url"]))
	if merged["proxy_url"] == nil {
		rawProxyURL = ""
	}
	rawWOL := strings.TrimSpace(fmt.Sprint(merged["wol_mac"]))
	if merged["wol_mac"] == nil {
		rawWOL = ""
	}
	rawWOLBcast := strings.TrimSpace(fmt.Sprint(merged["wol_bcast"]))
	if merged["wol_bcast"] == nil {
		rawWOLBcast = ""
	}
	rawKnock := strings.TrimSpace(fmt.Sprint(merged["port_knock"]))
	if merged["port_knock"] == nil {
		rawKnock = ""
	}
	rawKeyringID := strings.TrimSpace(fmt.Sprint(merged["keyring_id"]))
	if merged["keyring_id"] == nil {
		rawKeyringID = ""
	}
	rawPrivKeyPEM := strings.TrimSpace(fmt.Sprint(merged["private_key_pem"]))
	if merged["private_key_pem"] == nil {
		rawPrivKeyPEM = ""
	}
	_, hadExplicitPathStyle := merged["path_style"]

	applySchemePresets(normScheme, merged)

	schema := driver.Schema()
	validated, err := schema.ValidateAndNormalize(merged)
	if err != nil {
		return nil, OpenRequest{}, err
	}
	if (normScheme == "s3" || normScheme == "s3s") && !hadExplicitPathStyle {
		validated["_auto_path_style"] = "1"
	}
	if rawProxyURL != "" && validated.String("proxy_url") == "" {
		validated["proxy_url"] = rawProxyURL
	}
	if rawWOL != "" && validated.String("wol_mac") == "" {
		validated["wol_mac"] = rawWOL
	}
	if rawWOLBcast != "" && validated.String("wol_bcast") == "" {
		validated["wol_bcast"] = rawWOLBcast
	}
	if rawKnock != "" && validated.String("port_knock") == "" {
		validated["port_knock"] = rawKnock
	}
	if rawKeyringID != "" && validated.String("keyring_id") == "" {
		validated["keyring_id"] = rawKeyringID
	}
	if rawPrivKeyPEM != "" && validated.String("private_key_pem") == "" {
		validated["private_key_pem"] = rawPrivKeyPEM
	}

	if err := RunPreConnectHooksIfConfigured(ctx, validated); err != nil {
		return nil, OpenRequest{}, err
	}

	baseTransport := o.transport
	if baseTransport == nil {
		baseTransport = NewDirectTransport(DirectOptions{
			Timeout:   validated.Duration("connect_timeout"),
			KeepAlive: validated.Duration("keepalive"),
			LocalAddr: validated.String("local_addr"),
		})
	}

	allMiddlewares := make([]TransportMiddleware, 0, len(o.middlewares)+2)
	if proxySpec := strings.TrimSpace(validated.String("proxy_url")); proxySpec != "" {
		proxyMWs, pErr := ChainProxyMiddlewares(proxySpec)
		if pErr != nil {
			return nil, OpenRequest{}, pErr
		}
		allMiddlewares = append(allMiddlewares, proxyMWs...)
	}
	allMiddlewares = append(allMiddlewares, o.middlewares...)
	chainedTransport := ChainTransport(baseTransport, allMiddlewares...)

	splitter := o.splitter
	if splitter == nil {
		splitter = PassthroughSplitter{}
	}

	sessID := o.sessionID
	if sessID == "" {
		sessID = fmt.Sprintf("%s-%d", driver.Meta().Name, r.seq.Add(1))
	}

	cleanForFormat := make(ConfigMap, len(validated))
	for k, v := range validated {
		if !strings.HasPrefix(k, "_") {
			cleanForFormat[k] = v
		}
	}
	safeURI := FormatURI(normScheme, cleanForFormat, false, &schema)
	if o.rawURI != "" {
		switch driver.Meta().Name {
		case "adb", "hdc", "k8s", "ipmi", "libvirt", "pve", "vsphere":
			safeURI = redactOriginalURISecrets(o.rawURI, &schema)
		}
	}
	return driver, OpenRequest{
		SessionID:       sessID,
		Scheme:          normScheme,
		URI:             safeURI,
		Config:          validated,
		Transport:       chainedTransport,
		Splitter:        splitter,
		HostKeyCallback: o.hostKeyCallback,
		AuthPrompt:      o.authPrompt,
	}, nil
}

// Open resolves a Driver by scheme, merges overrides, validates against Driver.Schema(),
// runs pre-connect Wake-on-LAN / Port Knocking hooks, wires any `proxy_url`, and launches a new Session.
func (r *ProtocolRegistry) Open(ctx context.Context, scheme string, cfg ConfigMap, opts ...OpenOption) (Session, error) {
	driver, openReq, err := r.prepareOpenRequest(ctx, scheme, cfg, opts...)
	if err != nil {
		return nil, err
	}
	return driver.Open(ctx, openReq)
}

// ExecSSHCommand executes a non-PTY one-shot SSH command over a pooled (or newly dialed) SSHv2 master connection
// without allocating an unused login PTY channel—used by the parallel Cluster Batch Runner (`pkg/batchrun`).
func (r *ProtocolRegistry) ExecSSHCommand(
	ctx context.Context,
	rawURI string,
	command string,
	stdout io.Writer,
	stderr io.Writer,
	opts ...OpenOption,
) (multiplexed bool, err error) {
	scheme, cfg, err := ParseURI(rawURI)
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(scheme, "ssh") {
		return false, fmt.Errorf("batch ssh exec requires an ssh:// target URI (got %q)", scheme)
	}
	_, openReq, err := r.prepareOpenRequest(ctx, "ssh", cfg, opts...)
	if err != nil {
		return false, err
	}
	lease, err := acquireSSHMaster(ctx, openReq)
	if err != nil {
		return false, err
	}
	defer lease.Release()

	execSess, err := openSSHClientSessionBounded(ctx, lease.Client(), lease.Done())
	if err != nil {
		if isTimeoutOrClosedError(err) && ctx.Err() == nil {
			lease.ForceEvictAndAbort()
		}
		return lease.IsShared(), fmt.Errorf("ssh exec channel: %w", err)
	}
	closeAsync := func() {
		go func(es *ssh.Session) { _ = es.Close() }(execSess)
	}

	execSess.Stdout = stdout
	execSess.Stderr = stderr

	done := make(chan error, 1)
	go func() {
		done <- execSess.Run(command)
	}()

	select {
	case <-ctx.Done():
		closeAsync()
		return lease.IsShared(), ctx.Err()
	case runErr := <-done:
		closeAsync()
		return lease.IsShared(), runErr
	}
}

func applySchemePresets(scheme string, cfg ConfigMap) {
	switch scheme {
	case "tcp-listen":
		cfg["role"] = "server"
	case "udp-listen":
		cfg["mode"] = "listen"
	case "udp-mcast":
		cfg["mode"] = "multicast"
	case "udp-bcast":
		cfg["mode"] = "broadcast"
	case "ftps":
		cfg["tls_mode"] = "explicit"
	case "unix-listen":
		cfg["role"] = "server"
	case "s3", "s3s":
		if cfg["tls"] == nil {
			if scheme == "s3s" {
				cfg["tls"] = true
			} else {
				// For `s3://`, default to HTTPS on recognized public cloud endpoints or port 443, and HTTP on local/custom endpoints (e.g. 127.0.0.1:9000)
				v := s3vendor.InferVendorFromHost(cfg.String("host"))
				p := cfg.Int("port")
				cfg["tls"] = (v != "custom" && cfg.String("host") != "") || p == 443
			}
		}
		if cfg["port"] == nil {
			if cfg.Bool("tls") {
				cfg["port"] = 443
			} else {
				cfg["port"] = 80
			}
		}
		if cfg["bucket"] == nil || strings.TrimSpace(fmt.Sprint(cfg["bucket"])) == "" {
			if rawP := strings.Trim(strings.TrimSpace(cfg.String("path")), "/"); rawP != "" {
				parts := strings.SplitN(rawP, "/", 2)
				cfg["bucket"] = parts[0]
				if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
					cfg["path"] = "/" + parts[1]
				} else {
					cfg["path"] = "/"
				}
			}
		}
	case "webdav":
		if cfg["port"] == nil {
			cfg["port"] = 80
		}
		if cfg["tls"] == nil {
			cfg["tls"] = false
		}
		if cfg["base_path"] == nil && cfg["path"] != nil {
			cfg["base_path"] = cfg["path"]
			cfg["path"] = "/"
		}
	case "mydesk":
		if cfg["device_id"] == nil || strings.TrimSpace(fmt.Sprint(cfg["device_id"])) == "" {
			if rawP := strings.Trim(strings.TrimSpace(cfg.String("path")), "/"); rawP != "" {
				cfg["device_id"] = rawP
			}
		}
		if cfg["port"] == nil {
			if strings.TrimSpace(fmt.Sprint(cfg["device_id"])) != "" && cfg["device_id"] != nil {
				cfg["port"] = 21118
			} else {
				cfg["port"] = 21119
			}
		}
	case "webdavs":
		if cfg["port"] == nil {
			cfg["port"] = 443
		}
		if cfg["tls"] == nil {
			cfg["tls"] = true
		}
		if cfg["base_path"] == nil && cfg["path"] != nil {
			cfg["base_path"] = cfg["path"]
			cfg["path"] = "/"
		}
	}
}

// ReplaceDriver registers or hot-swaps a Driver in the registry (useful for custom driver plugins and hardware-in-the-loop simulators).
func (r *ProtocolRegistry) ReplaceDriver(d Driver) {
	if d == nil {
		return
	}
	meta := d.Meta()
	name := strings.ToLower(strings.TrimSpace(meta.Name))
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byName[name] = d
	for _, sc := range meta.Schemes {
		clean := strings.ToLower(strings.TrimSpace(sc))
		if clean != "" {
			r.byScheme[clean] = d
		}
	}
}
