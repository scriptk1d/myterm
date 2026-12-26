/**
 * @file unix_engine.go
 * @brief Direct Unix Domain Socket REST client & CLI fallback for Docker, Podman, nerdctl, crictl, and LXC/Incus,
 *        supporting sudo privilege escalation and direct local .tar container/image import & export.
 * @ingroup containerctl
 */
package containerctl

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"path/filepath"
	"myterm/pkg/sysfallback"
)

// Client manages containers across Docker, Podman, nerdctl/containerd, crictl, and LXC/Incus
// using direct Unix Domain Socket HTTP APIs with automatic sudo escalation & streaming tar import/export.
type Client struct {
	opts ClientOptions
}

// NewClient constructs a container management Client with the supplied transport hooks.
func NewClient(opts ClientOptions) *Client {
	if opts.PreferredRuntime == "" {
		opts.PreferredRuntime = RuntimeAuto
	}
	return &Client{opts: opts}
}

// normalizeSocketPath strips optional "unix://" prefix and whitespace.
func normalizeSocketPath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "unix://")
	return strings.TrimSpace(s)
}

func candidateSocketsFor(kind RuntimeKind) []struct {
	kind RuntimeKind
	path string
} {
	type sockCand struct {
		kind RuntimeKind
		path string
	}
	var dockerCands []sockCand
	var podmanCands []sockCand

	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		dockerCands = append(dockerCands, sockCand{RuntimeDocker, filepath.Join(xdg, "docker.sock")})
		podmanCands = append(podmanCands, sockCand{RuntimePodman, filepath.Join(xdg, "podman", "podman.sock")})
	}
	dockerCands = append(dockerCands,
		sockCand{RuntimeDocker, "/var/run/docker.sock"},
		sockCand{RuntimeDocker, "/run/docker.sock"},
	)
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dockerCands = append(dockerCands,
			sockCand{RuntimeDocker, filepath.Join(home, ".docker", "run", "docker.sock")},
			sockCand{RuntimeDocker, filepath.Join(home, ".orbstack", "run", "docker.sock")},
			sockCand{RuntimeDocker, filepath.Join(home, ".colima", "default", "docker.sock")},
		)
	}
	podmanCands = append(podmanCands,
		sockCand{RuntimePodman, "/run/podman/podman.sock"},
		sockCand{RuntimePodman, "/run/user/1000/podman/podman.sock"},
		sockCand{RuntimePodman, "/run/user/0/podman/podman.sock"},
	)

	var out []struct {
		kind RuntimeKind
		path string
	}
	add := func(list []sockCand) {
		for _, item := range list {
			out = append(out, struct {
				kind RuntimeKind
				path string
			}{kind: item.kind, path: item.path})
		}
	}
	switch kind {
	case RuntimeDocker:
		add(dockerCands)
	case RuntimePodman:
		add(podmanCands)
	default:
		add(dockerCands)
		add(podmanCands)
	}
	return out
}

func (c *Client) newUnixHTTPClient(sockPath string) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if c.opts.DialUnix == nil {
				return nil, fmt.Errorf("unix socket dialer not configured")
			}
			return c.opts.DialUnix(ctx, sockPath)
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
	}
}

// sudoPrefix builds a safe `sudo -S -p ''` prefix when privilege escalation is enabled.
func (c *Client) sudoPrefix() string {
	if !c.opts.UseSudo {
		return ""
	}
	if c.opts.SudoPassword == "" {
		return "sudo -n "
	}
	return "sudo -S -p '' "
}

func (c *Client) wrapStdinWithSudo(body io.Reader) io.Reader {
	if !c.opts.UseSudo || c.opts.SudoPassword == "" {
		return body
	}
	pwReader := strings.NewReader(c.opts.SudoPassword + "\n")
	if body == nil {
		return pwReader
	}
	return io.MultiReader(pwReader, body)
}

func isMissingBinaryOutput(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "not found") || strings.Contains(low, "no such file")
}

func (c *Client) runSingleExec(ctx context.Context, fullCmd string) (string, error) {
	if c.opts.UseSudo && c.opts.SudoPassword != "" && c.opts.StreamExec != nil {
		var outBuf, errBuf bytes.Buffer
		err := c.opts.StreamExec(ctx, fullCmd, c.wrapStdinWithSudo(nil), &outBuf, &errBuf)
		combined := outBuf.String()
		if errBuf.Len() > 0 {
			if combined != "" && !strings.HasSuffix(combined, "\n") {
				combined += "\n"
			}
			combined += errBuf.String()
		}
		if IsSudoAuthFailure(combined) {
			return combined, fmt.Errorf("sudo authentication failed: verify sudo password")
		}
		return combined, err
	}
	if c.opts.Exec == nil {
		return "", fmt.Errorf("command execution hook unavailable")
	}
	out, err := c.opts.Exec(ctx, fullCmd)
	if IsSudoAuthFailure(out) {
		return out, fmt.Errorf("sudo password required (enter sudo password to escalate)")
	}
	return out, err
}

func (c *Client) execCmd(ctx context.Context, rawCmd string) (string, error) {
	out, err := c.runSingleExec(ctx, c.sudoPrefix()+rawCmd)
	if err != nil && isMissingBinaryOutput(out) {
		// Fallback to normalized PATH + multi-tier uid==0 / sudo / doas / su wrapper when binary or sudo is missing in default PATH
		fbCmd := sysfallback.WrapPOSIXPrivilegeCommand(rawCmd, c.opts.UseSudo, c.opts.SudoPassword != "")
		return c.runSingleExec(ctx, fbCmd)
	}
	return out, err
}

func validRuntimeBinary(rt RuntimeKind) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(string(rt)))
	switch clean {
	case "", "auto":
		return "docker", nil
	case "docker", "podman", "nerdctl", "crictl", "incus", "lxc":
		return clean, nil
	default:
		return "", fmt.Errorf("containerctl: unsupported runtime binary %q", rt)
	}
}

// unixSocketRequestViaSudoCurl executes a REST request against a root-protected Unix domain socket
// using `curl --unix-socket` first, automatically falling back to `python3` AF_UNIX or `nc -U` when `curl` is absent.
func (c *Client) unixSocketRequestViaSudoCurl(ctx context.Context, sockPath, method, apiPath string) ([]byte, int, error) {
	if strings.ContainsAny(method, "\r\n\x00 \t") || strings.ContainsAny(apiPath, "\r\n\x00 \t") {
		return nil, 0, fmt.Errorf("containerctl: invalid HTTP request characters in method or apiPath")
	}
	urlStr := "http://localhost" + apiPath
	curlCmd := fmt.Sprintf("curl -sS -i -X %s --unix-socket %s %s",
		shSingleQuote(method), shSingleQuote(sockPath), shSingleQuote(urlStr))
	out, err := c.execCmd(ctx, curlCmd)
	if err != nil && isMissingBinaryOutput(out) {
		pyFallback := fmt.Sprintf(
			`if command -v python3 >/dev/null 2>&1; then python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(15); s.connect(sys.argv[1]); s.sendall((sys.argv[2]+" "+sys.argv[3]+" HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode()); out=b"";
while True:
 b=s.recv(65536)
 if not b: break
 out+=b
sys.stdout.buffer.write(out)' %s %s %s; else printf '%%s %%s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' %s %s | nc -U %s; fi`,
			shSingleQuote(sockPath), shSingleQuote(method), shSingleQuote(apiPath),
			shSingleQuote(method), shSingleQuote(apiPath), shSingleQuote(sockPath),
		)
		out, err = c.execCmd(ctx, pyFallback)
	}
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, 0, err
	}
	status, body := splitHTTPResponseHeaders([]byte(out))
	if status == 0 {
		if IsPermissionDeniedText(out) {
			return nil, 0, newPermErr(RuntimeDocker, sockPath, out)
		}
		if err != nil {
			return nil, 0, fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
		}
	}
	return body, status, nil
}

func splitHTTPResponseHeaders(raw []byte) (int, []byte) {
	// Handle HTTP/1.1 100 Continue followed by final header block
	data := raw
	for {
		sep := bytes.Index(data, []byte("\r\n\r\n"))
		sepLen := 4
		if sep < 0 {
			sep = bytes.Index(data, []byte("\n\n"))
			sepLen = 2
		}
		if sep < 0 {
			return 0, raw
		}
		hdr := string(data[:sep])
		firstLine := hdr
		if nl := strings.IndexByte(hdr, '\n'); nl >= 0 {
			firstLine = strings.TrimSpace(hdr[:nl])
		}
		fields := strings.Fields(firstLine)
		if len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") {
			code, _ := strconv.Atoi(fields[1])
			rest := data[sep+sepLen:]
			if code == 100 {
				data = rest
				continue
			}
			return code, rest
		}
		return 0, raw
	}
}

func newPermErr(rt RuntimeKind, sockPath, detail string) *PermissionDeniedError {
	grp := "docker"
	if rt == RuntimePodman {
		grp = "podman"
	}
	if rt == "" || rt == RuntimeAuto {
		if strings.Contains(sockPath, "podman") {
			rt = RuntimePodman
			grp = "podman"
		} else {
			rt = RuntimeDocker
		}
	}
	return &PermissionDeniedError{
		Runtime:           rt,
		SocketPath:        sockPath,
		Detail:            strings.TrimSpace(detail),
		SuggestedGroupCmd: fmt.Sprintf("sudo usermod -aG %s $USER", grp),
	}
}

// doUnixJSON performs an HTTP request against a Docker / Podman Unix Domain Socket,
// automatically falling back to sudo-elevated Unix socket transport if UseSudo is enabled.
func (c *Client) doUnixRequest(ctx context.Context, rt RuntimeKind, sockPath, method, apiPath string, body io.Reader, contentType string) ([]byte, int, error) {
	sockPath = normalizeSocketPath(sockPath)
	if c.opts.DialUnix != nil && !c.opts.UseSudo {
		hc := c.newUnixHTTPClient(sockPath)
		req, err := http.NewRequestWithContext(ctx, method, "http://unix"+apiPath, body)
		if err != nil {
			return nil, 0, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := hc.Do(req)
		if err != nil {
			if IsPermissionDeniedText(err.Error()) {
				return nil, 0, newPermErr(rt, sockPath, err.Error())
			}
			return nil, 0, err
		}
		defer resp.Body.Close()
		b, rErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return b, resp.StatusCode, rErr
	}

	if c.opts.UseSudo && body == nil {
		return c.unixSocketRequestViaSudoCurl(ctx, sockPath, method, apiPath)
	}

	if c.opts.DialUnix != nil {
		hc := c.newUnixHTTPClient(sockPath)
		req, err := http.NewRequestWithContext(ctx, method, "http://unix"+apiPath, body)
		if err != nil {
			return nil, 0, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := hc.Do(req)
		if err != nil {
			if IsPermissionDeniedText(err.Error()) {
				return nil, 0, newPermErr(rt, sockPath, err.Error())
			}
			return nil, 0, err
		}
		defer resp.Body.Close()
		b, rErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		return b, resp.StatusCode, rErr
	}

	return nil, 0, fmt.Errorf("unix socket %s unreachable", sockPath)
}

type engineVersionResp struct {
	Version    string `json:"Version"`
	APIVersion string `json:"ApiVersion"`
	Os         string `json:"Os"`
	Arch       string `json:"Arch"`
	Components []struct {
		Name string `json:"Name"`
	} `json:"Components"`
}

type engineContainerJSON struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	Command string   `json:"Command"`
	Created int64    `json:"Created"`
	State   string   `json:"State"`
	Status  string   `json:"Status"`
	PodName string   `json:"PodName"` // Podman Libpod compat extension
	Labels  map[string]string `json:"Labels"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort uint16 `json:"PrivatePort"`
		PublicPort  uint16 `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
	NetworkSettings *struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// ListContainers discovers and lists containers via Unix Domain Socket (preferred for Docker & Podman)
// or multi-runtime CLI (Docker, Podman, nerdctl, crictl, Incus, LXC).
// If socket access fails due to OS permissions and UseSudo is false, it returns *PermissionDeniedError
// so the workbench can prompt the user to escalate with sudo!
func (c *Client) isWindowsTarget() bool {
	return strings.EqualFold(strings.TrimSpace(c.opts.TargetOS), "windows")
}

func (c *Client) ListContainers(ctx context.Context) (RuntimeEndpoint, []ContainerInfo, error) {
	explicitSock := normalizeSocketPath(c.opts.CustomSocketPath)
	pref := c.opts.PreferredRuntime
	if pref == "" {
		pref = RuntimeAuto
	}
	if c.isWindowsTarget() {
		if c.opts.Exec == nil && c.opts.StreamExec == nil {
			return RuntimeEndpoint{}, nil, nil
		}
		return c.listViaWindowsPowerShellCLI(ctx, pref)
	}

	var permFailure *PermissionDeniedError

	// 0. 1-RTT Verified Unix Socket Fast-Path (skips redundant `id -u` SSH exec + `/version` probe on refreshes)
	hint := c.opts.HintEndpoint
	if hint.ViaSocket && hint.SocketPath != "" && hint.Kind != "" && hint.ViaSudo == c.opts.UseSudo &&
		(explicitSock == "" || explicitSock == normalizeSocketPath(hint.SocketPath)) &&
		(pref == RuntimeAuto || pref == hint.Kind) {
		if ep, list, err := c.listViaKnownUnixSocket(ctx, hint); err == nil {
			return ep, list, nil
		}
	}

	// 1. Direct Unix Domain Socket Engine Probe (Docker & Podman REST API)
	if explicitSock != "" || pref == RuntimeAuto || pref == RuntimeDocker || pref == RuntimePodman {
		var targets []struct {
			kind RuntimeKind
			path string
		}
		if explicitSock != "" {
			rt := pref
			if rt == RuntimeAuto {
				if strings.Contains(explicitSock, "podman") {
					rt = RuntimePodman
				} else {
					rt = RuntimeDocker
				}
			}
			targets = append(targets, struct {
				kind RuntimeKind
				path string
			}{rt, explicitSock})
		} else {
			targets = candidateSocketsFor(pref)
			// Also dynamically discover rootless `/run/user/$UID/podman/podman.sock` if Exec is available
			if (pref == RuntimeAuto || pref == RuntimePodman) && c.opts.Exec != nil {
				if uidOut, err := c.opts.Exec(ctx, "id -u 2>/dev/null # __CTR_RT__"); err == nil {
					uid := strings.TrimSpace(uidOut)
					if _, nErr := strconv.Atoi(uid); nErr == nil && uid != "1000" && uid != "0" {
						targets = append([]struct {
							kind RuntimeKind
							path string
						}{{RuntimePodman, "/run/user/" + uid + "/podman/podman.sock"}}, targets...)
					}
				}
			}
		}

		for _, cand := range targets {
			ep, list, err := c.listViaUnixSocket(ctx, cand.kind, cand.path)
			if err == nil {
				return ep, list, nil
			}
			if pe, ok := AsPermissionDenied(err); ok {
				permFailure = pe
				if explicitSock != "" {
					return RuntimeEndpoint{Kind: cand.kind, SocketPath: cand.path}, nil, pe
				}
			} else if explicitSock != "" && c.opts.UseSudo {
				// Fallback to CLI with explicit DOCKER_HOST / CONTAINER_HOST if curl isn't installed
				break
			}
		}
	}

	// If we hit EACCES on /var/run/docker.sock or podman.sock without UseSudo, surface PermissionDeniedError immediately!
	if permFailure != nil && !c.opts.UseSudo && (pref == RuntimeDocker || pref == RuntimePodman || explicitSock != "") {
		return RuntimeEndpoint{Kind: permFailure.Runtime, SocketPath: permFailure.SocketPath}, nil, permFailure
	}

	// 2. Multi-Runtime CLI Discovery (Docker, Podman, nerdctl, crictl, Incus, LXC)
	if c.opts.Exec != nil || c.opts.StreamExec != nil {
		ep, list, cliErr := c.listViaMultiRuntimeCLI(ctx, pref, explicitSock)
		if cliErr == nil && ep.Kind != "" {
			return ep, list, nil
		}
		if cliErr != nil {
			if pe, ok := AsPermissionDenied(cliErr); ok {
				return RuntimeEndpoint{Kind: pe.Runtime, SocketPath: pe.SocketPath}, nil, pe
			}
			if permFailure != nil {
				return RuntimeEndpoint{Kind: permFailure.Runtime, SocketPath: permFailure.SocketPath}, nil, permFailure
			}
			return ep, nil, cliErr
		}
	}

	if permFailure != nil {
		return RuntimeEndpoint{Kind: permFailure.Runtime, SocketPath: permFailure.SocketPath}, nil, permFailure
	}
	return RuntimeEndpoint{}, nil, nil
}

func (c *Client) listViaUnixSocket(ctx context.Context, hintKind RuntimeKind, sockPath string) (RuntimeEndpoint, []ContainerInfo, error) {
	verBytes, vCode, err := c.doUnixRequest(ctx, hintKind, sockPath, http.MethodGet, "/version", nil, "")
	if err != nil {
		return RuntimeEndpoint{}, nil, err
	}
	if vCode < 200 || vCode >= 300 {
		return RuntimeEndpoint{}, nil, fmt.Errorf("socket %s /version HTTP %d", sockPath, vCode)
	}
	var ver engineVersionResp
	_ = json.Unmarshal(verBytes, &ver)

	detectedKind := hintKind
	lowerVer := strings.ToLower(string(verBytes))
	if strings.Contains(lowerVer, "podman") || strings.Contains(lowerVer, "libpod") || strings.Contains(sockPath, "podman") {
		detectedKind = RuntimePodman
	} else if detectedKind == RuntimeAuto {
		detectedKind = RuntimeDocker
	}

	verLabel := strings.ToUpper(string(detectedKind))
	if ver.Version != "" {
		verLabel += " " + ver.Version
		if ver.APIVersion != "" {
			verLabel += " (API " + ver.APIVersion + ")"
		}
	}
	return c.listViaKnownUnixSocket(ctx, RuntimeEndpoint{
		Kind:       detectedKind,
		SocketPath: sockPath,
		ViaSocket:  true,
		ViaSudo:    c.opts.UseSudo,
		Version:    verLabel,
	})
}

func (c *Client) listViaKnownUnixSocket(ctx context.Context, ep RuntimeEndpoint) (RuntimeEndpoint, []ContainerInfo, error) {
	sockPath := normalizeSocketPath(ep.SocketPath)
	detectedKind := ep.Kind
	if detectedKind == "" || detectedKind == RuntimeAuto {
		detectedKind = RuntimeDocker
	}
	body, code, err := c.doUnixRequest(ctx, detectedKind, sockPath, http.MethodGet, "/containers/json?all=true", nil, "")
	if err != nil {
		return RuntimeEndpoint{}, nil, err
	}
	if code < 200 || code >= 300 {
		return RuntimeEndpoint{}, nil, fmt.Errorf("socket %s /containers/json HTTP %d: %s", sockPath, code, strings.TrimSpace(string(body)))
	}

	var rawList []engineContainerJSON
	if err := json.Unmarshal(body, &rawList); err != nil {
		return RuntimeEndpoint{}, nil, fmt.Errorf("decode containers json: %w", err)
	}

	out := make([]ContainerInfo, 0, len(rawList))
	for _, rc := range rawList {
		name := rc.ID
		if len(name) > 12 {
			name = name[:12]
		}
		if len(rc.Names) > 0 && rc.Names[0] != "" {
			name = strings.TrimPrefix(rc.Names[0], "/")
		}
		shortID := rc.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		var portParts []string
		for _, p := range rc.Ports {
			if p.PublicPort > 0 {
				ip := p.IP
				if ip == "" {
					ip = "0.0.0.0"
				}
				portParts = append(portParts, fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, p.Type))
			} else if p.PrivatePort > 0 {
				portParts = append(portParts, fmt.Sprintf("%d/%s", p.PrivatePort, p.Type))
			}
		}
		var ipAddr string
		if rc.NetworkSettings != nil {
			for _, nw := range rc.NetworkSettings.Networks {
				if nw.IPAddress != "" {
					ipAddr = nw.IPAddress
					break
				}
			}
		}
		podName := rc.PodName
		if podName == "" && rc.Labels != nil {
			podName = rc.Labels["io.kubernetes.pod.name"]
			if podName == "" {
				podName = rc.Labels["io.podman.compose.pod"]
			}
		}
		stateLower := strings.ToLower(strings.TrimSpace(rc.State))
		createdStr := ""
		if rc.Created > 0 {
			createdStr = time.Unix(rc.Created, 0).Format("2006-01-02 15:04")
		}
		out = append(out, ContainerInfo{
			ID:         shortID,
			Name:       name,
			Runtime:    detectedKind,
			SocketPath: sockPath,
			Image:      rc.Image,
			PodName:    podName,
			State:      stateLower,
			Status:     rc.Status,
			Ports:      strings.Join(portParts, ", "),
			IPAddress:  ipAddr,
			Command:    rc.Command,
			CreatedStr: createdStr,
			Running:    stateLower == "running",
			Paused:     stateLower == "paused",
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Running != out[j].Running {
			return out[i].Running
		}
		return out[i].Name < out[j].Name
	})

	verLabel := ep.Version
	if verLabel == "" {
		verLabel = strings.ToUpper(string(detectedKind))
	}
	return RuntimeEndpoint{
		Kind:       detectedKind,
		SocketPath: sockPath,
		ViaSocket:  true,
		ViaSudo:    c.opts.UseSudo,
		Version:    verLabel,
	}, out, nil
}

func (c *Client) listViaWindowsPowerShellCLI(ctx context.Context, pref RuntimeKind) (RuntimeEndpoint, []ContainerInfo, error) {
	var script string
	switch pref {
	case RuntimeDocker:
		script = `if (Get-Command docker -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|docker'; docker ps -a --format '__CTR__|docker|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}' }`
	case RuntimePodman:
		script = `if (Get-Command podman -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|podman'; podman ps -a --format '__CTR__|podman|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}|{{.PodName}}' }`
	case RuntimeNerdctl:
		script = `if (Get-Command nerdctl -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|nerdctl'; nerdctl ps -a --format '__CTR__|nerdctl|{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Status}}|{{.Ports}}' }`
	default:
		script = `if (Get-Command docker -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|docker'; docker ps -a --format '__CTR__|docker|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}' } elseif (Get-Command podman -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|podman'; podman ps -a --format '__CTR__|podman|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}|{{.PodName}}' } elseif (Get-Command nerdctl -ErrorAction SilentlyContinue) { Write-Output '__CTR_RT__|nerdctl'; nerdctl ps -a --format '__CTR__|nerdctl|{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Status}}|{{.Ports}}' }`
	}
	out, err := c.execCmd(ctx, script)
	if err != nil && strings.TrimSpace(out) == "" {
		return RuntimeEndpoint{}, nil, err
	}
	return c.parseCLIDiscoveryLines(out, "")
}

func (c *Client) parseCLIDiscoveryLines(out string, explicitSock string) (RuntimeEndpoint, []ContainerInfo, error) {
	var detected RuntimeKind
	var items []ContainerInfo
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if ln == "" {
			continue
		}
		parts := strings.Split(ln, "|")
		if parts[0] == "__CTR_RT__" && len(parts) >= 2 {
			detected = RuntimeKind(strings.TrimSpace(parts[1]))
			continue
		}
		if parts[0] == "__CTR__" && len(parts) >= 7 {
			rt := RuntimeKind(strings.TrimSpace(parts[1]))
			if detected == "" {
				detected = rt
			}
			stLower := strings.ToLower(strings.TrimSpace(parts[5]))
			status := strings.TrimSpace(parts[6])
			ports := ""
			if len(parts) >= 8 {
				ports = strings.TrimSpace(parts[7])
			}
			pod := ""
			if len(parts) >= 9 {
				pod = strings.TrimSpace(parts[8])
			}
			running := stLower == "running" || strings.HasPrefix(stLower, "up")
			paused := stLower == "paused" || strings.Contains(strings.ToLower(status), "(paused)")
			if running && stLower != "running" {
				stLower = "running"
			}
			items = append(items, ContainerInfo{
				ID:         strings.TrimSpace(parts[2]),
				Name:       strings.TrimSpace(parts[3]),
				Runtime:    rt,
				SocketPath: explicitSock,
				Image:      strings.TrimSpace(parts[4]),
				PodName:    pod,
				State:      stLower,
				Status:     status,
				Ports:      ports,
				Running:    running,
				Paused:     paused,
			})
		}
	}
	if detected == "" {
		return RuntimeEndpoint{}, nil, nil
	}
	return RuntimeEndpoint{
		Kind:       detected,
		SocketPath: explicitSock,
		ViaSocket:  false,
		ViaSudo:    c.opts.UseSudo && !c.isWindowsTarget(),
		Version:    strings.ToUpper(string(detected)) + " CLI",
	}, items, nil
}

func (c *Client) listViaMultiRuntimeCLI(ctx context.Context, pref RuntimeKind, explicitSock string) (RuntimeEndpoint, []ContainerInfo, error) {
	var script string
	envPrefix := ""
	if explicitSock != "" {
		envPrefix = fmt.Sprintf("DOCKER_HOST=unix://%s CONTAINER_HOST=unix://%s ", shSingleQuote(explicitSock), shSingleQuote(explicitSock))
	}

	buildProbe := func(rt RuntimeKind) string {
		switch rt {
		case RuntimeDocker:
			return envPrefix + `docker ps -a --format '__CTR__|docker|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}'`
		case RuntimePodman:
			return envPrefix + `podman ps -a --format '__CTR__|podman|{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}|{{.PodName}}'`
		case RuntimeNerdctl:
			return `nerdctl ps -a --format '__CTR__|nerdctl|{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Status}}|{{.Ports}}'`
		case RuntimeCRICtl:
			return `crictl ps -a -o table 2>/dev/null | awk 'NR>1 && NF>=5 {print "__CTR__|crictl|"$1"|"$NF"|"$2"|"$5"|"$5"|"}'`
		case RuntimeIncus:
			return `incus list -f csv -c ns4t 2>/dev/null | awk -F, 'NF>=2 {print "__CTR__|incus|"$1"|"$1"|incus-"$4"|"$2"|"$2"|"$3}'`
		case RuntimeLXC:
			return `lxc list -f csv -c ns4t 2>/dev/null | awk -F, 'NF>=2 {print "__CTR__|lxc|"$1"|"$1"|lxd-"$4"|"$2"|"$2"|"$3}'`
		default:
			return ""
		}
	}

	if pref != RuntimeAuto {
		rtBin, vErr := validRuntimeBinary(pref)
		if vErr != nil {
			return RuntimeEndpoint{}, nil, vErr
		}
		probeCmd := buildProbe(RuntimeKind(rtBin))
		if probeCmd == "" {
			return RuntimeEndpoint{}, nil, fmt.Errorf("containerctl: unsupported runtime probe %q", pref)
		}
		script = fmt.Sprintf("echo '__CTR_RT__|%s'; %s 2>&1", rtBin, probeCmd)
	} else {
		script = strings.Join([]string{
			`if command -v docker >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|docker"`,
			`  ` + buildProbe(RuntimeDocker) + ` 2>&1`,
			`elif command -v podman >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|podman"`,
			`  ` + buildProbe(RuntimePodman) + ` 2>&1`,
			`elif command -v nerdctl >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|nerdctl"`,
			`  ` + buildProbe(RuntimeNerdctl) + ` 2>&1`,
			`elif command -v crictl >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|crictl"`,
			`  ` + buildProbe(RuntimeCRICtl) + ` 2>&1`,
			`elif command -v incus >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|incus"`,
			`  ` + buildProbe(RuntimeIncus) + ` 2>&1`,
			`elif command -v lxc >/dev/null 2>&1; then`,
			`  echo "__CTR_RT__|lxc"`,
			`  ` + buildProbe(RuntimeLXC) + ` 2>&1`,
			`fi`,
		}, "\n")
	}

	out, err := c.execCmd(ctx, script)
	if IsPermissionDeniedText(out) {
		rt := pref
		if rt == RuntimeAuto {
			if strings.Contains(strings.ToLower(out), "podman") {
				rt = RuntimePodman
			} else {
				rt = RuntimeDocker
			}
		}
		sock := explicitSock
		if sock == "" {
			if rt == RuntimePodman {
				sock = "/run/podman/podman.sock"
			} else {
				sock = "/var/run/docker.sock"
			}
		}
		return RuntimeEndpoint{Kind: rt, SocketPath: sock}, nil, newPermErr(rt, sock, out)
	}
	if err != nil && strings.TrimSpace(out) == "" {
		return RuntimeEndpoint{}, nil, err
	}

	var detected RuntimeKind
	var items []ContainerInfo
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if ln == "" {
			continue
		}
		parts := strings.Split(ln, "|")
		if parts[0] == "__CTR_RT__" && len(parts) >= 2 {
			detected = RuntimeKind(strings.TrimSpace(parts[1]))
			continue
		}
		if parts[0] == "__CTR__" && len(parts) >= 7 {
			rt := RuntimeKind(strings.TrimSpace(parts[1]))
			if detected == "" {
				detected = rt
			}
			st := strings.ToLower(strings.TrimSpace(parts[5]))
			status := strings.TrimSpace(parts[6])
			ports := ""
			if len(parts) >= 8 {
				ports = strings.TrimSpace(parts[7])
			}
			podName := ""
			if len(parts) >= 9 {
				podName = strings.TrimSpace(parts[8])
			}
			running := st == "running" || strings.HasPrefix(strings.ToLower(status), "up ")
			paused := strings.Contains(st, "pause") || strings.Contains(strings.ToLower(status), "paused")
			items = append(items, ContainerInfo{
				ID:      strings.TrimSpace(parts[2]),
				Name:    strings.TrimSpace(parts[3]),
				Runtime: rt,
				Image:   strings.TrimSpace(parts[4]),
				PodName: podName,
				State:   st,
				Status:  status,
				Ports:   ports,
				Running: running && !paused,
				Paused:  paused,
			})
		}
	}
	return RuntimeEndpoint{
		Kind:       detected,
		SocketPath: explicitSock,
		ViaSocket:  false,
		ViaSudo:    c.opts.UseSudo,
		Version:    strings.ToUpper(string(detected)),
	}, items, nil
}

// PerformAction executes lifecycle operations:
// "start", "stop", "restart", "pause", "unpause", "kill", "remove", "force_remove".
func (c *Client) PerformAction(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo, action string) error {
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	if ep.ViaSocket && ep.SocketPath != "" {
		var method, apiPath string
		esc := url.PathEscape(target)
		switch action {
		case "start":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/start"
		case "stop":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/stop?t=5"
		case "restart":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/restart?t=5"
		case "pause":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/pause"
		case "unpause":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/unpause"
		case "kill":
			method, apiPath = http.MethodPost, "/containers/"+esc+"/kill"
		case "remove":
			method, apiPath = http.MethodDelete, "/containers/"+esc+"?force=false"
		case "force_remove":
			method, apiPath = http.MethodDelete, "/containers/"+esc+"?force=true"
		}
		if apiPath != "" {
			body, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, method, apiPath, nil, "")
			if err != nil {
				return err
			}
			if code >= 200 && code < 305 {
				return nil
			}
			return fmt.Errorf("%s %s HTTP %d: %s", action, target, code, strings.TrimSpace(string(body)))
		}
	}

	rt, vErr := validRuntimeBinary(ctr.Runtime)
	if vErr != nil {
		return vErr
	}
	q := shSingleQuote(target)
	var cmd string
	switch rt {
	case "incus", "lxc":
		switch action {
		case "start", "stop", "restart", "pause":
			cmd = fmt.Sprintf("%s %s %s", rt, action, q)
		case "unpause":
			cmd = fmt.Sprintf("%s start %s", rt, q)
		case "kill":
			cmd = fmt.Sprintf("%s stop -f %s", rt, q)
		case "force_remove", "remove":
			cmd = fmt.Sprintf("%s delete -f %s", rt, q)
		default:
			return fmt.Errorf("containerctl: unsupported lifecycle action %q", action)
		}
	default:
		switch action {
		case "start", "stop", "restart", "pause", "unpause", "kill":
			cmd = fmt.Sprintf("%s %s %s", rt, action, q)
		case "remove":
			cmd = fmt.Sprintf("%s rm %s", rt, q)
		case "force_remove":
			cmd = fmt.Sprintf("%s rm -f %s", rt, q)
		default:
			return fmt.Errorf("containerctl: unsupported lifecycle action %q", action)
		}
	}
	out, err := c.execCmd(ctx, cmd+" 2>&1")
	if IsPermissionDeniedText(out) {
		return newPermErr(ctr.Runtime, ep.SocketPath, out)
	}
	if err != nil {
		return fmt.Errorf("%s: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// RenameContainer renames an existing container via Unix socket or CLI.
func (c *Client) RenameContainer(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo, newName string) error {
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return fmt.Errorf("new container name cannot be empty")
	}
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	if ep.ViaSocket && ep.SocketPath != "" {
		apiPath := fmt.Sprintf("/containers/%s/rename?name=%s", url.PathEscape(target), url.QueryEscape(newName))
		body, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, http.MethodPost, apiPath, nil, "")
		if err != nil {
			return err
		}
		if code >= 200 && code < 300 {
			return nil
		}
		return fmt.Errorf("rename HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	rt, vErr := validRuntimeBinary(ctr.Runtime)
	if vErr != nil {
		return vErr
	}
	out, err := c.execCmd(ctx, fmt.Sprintf("%s rename %s %s 2>&1", rt, shSingleQuote(target), shSingleQuote(newName)))
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// CommitContainer snapshots a container's current filesystem state into a new image (`repo:tag`).
func (c *Client) CommitContainer(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo, repoTag string) (string, error) {
	repoTag = strings.TrimSpace(repoTag)
	if repoTag == "" {
		repoTag = ctr.Name + "-snapshot:latest"
	}
	repo, tag := repoTag, "latest"
	if colon := strings.LastIndexByte(repoTag, ':'); colon > 0 && !strings.Contains(repoTag[colon:], "/") {
		repo = repoTag[:colon]
		tag = repoTag[colon+1:]
	}
	target := ctr.ID
	if target == "" {
		target = ctr.Name
	}
	if ep.ViaSocket && ep.SocketPath != "" {
		apiPath := fmt.Sprintf("/commit?container=%s&repo=%s&tag=%s",
			url.QueryEscape(target), url.QueryEscape(repo), url.QueryEscape(tag))
		body, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, http.MethodPost, apiPath, bytes.NewReader([]byte("{}")), "application/json")
		if err != nil {
			return "", err
		}
		if code >= 200 && code < 300 {
			return repo + ":" + tag, nil
		}
		return "", fmt.Errorf("commit HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	rt, vErr := validRuntimeBinary(ctr.Runtime)
	if vErr != nil {
		return "", vErr
	}
	out, err := c.execCmd(ctx, fmt.Sprintf("%s commit %s %s 2>&1", rt, shSingleQuote(target), shSingleQuote(repo+":"+tag)))
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return repo + ":" + tag, nil
}

// FetchLogs fetches and demultiplexes the tail logs of a container.
func (c *Client) FetchLogs(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo, tail int) (string, error) {
	tailParam := "all"
	if tail == 0 {
		tail = 1000
	}
	if tail > 0 {
		tailParam = fmt.Sprintf("%d", tail)
	}
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	if ep.ViaSocket && ep.SocketPath != "" {
		apiPath := fmt.Sprintf("/containers/%s/logs?stdout=true&stderr=true&tail=%s", url.PathEscape(target), tailParam)
		raw, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, http.MethodGet, apiPath, nil, "")
		if err != nil {
			return "", err
		}
		if code >= 200 && code < 300 {
			return demuxDockerLogStream(raw), nil
		}
		return "", fmt.Errorf("logs HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	rt, vErr := validRuntimeBinary(ctr.Runtime)
	if vErr != nil {
		return "", vErr
	}
	if tail < 0 {
		out, err := c.execCmd(ctx, fmt.Sprintf("%s logs %s 2>&1", rt, shSingleQuote(target)))
		return out, err
	}
	out, err := c.execCmd(ctx, fmt.Sprintf("%s logs --tail %d %s 2>&1", rt, tail, shSingleQuote(target)))
	return out, err
}

// demuxDockerLogStream strips Docker/Podman 8-byte multiplexed stdcopy headers ([1|2, 0, 0, 0, sizeBE32])
// while leaving raw TTY log streams intact.
func demuxDockerLogStream(raw []byte) string {
	if len(raw) < 8 || (raw[0] != 1 && raw[0] != 2) || raw[1] != 0 || raw[2] != 0 || raw[3] != 0 {
		return string(raw)
	}
	var out bytes.Buffer
	pos := 0
	for pos+8 <= len(raw) {
		st := raw[pos]
		if (st != 0 && st != 1 && st != 2) || raw[pos+1] != 0 || raw[pos+2] != 0 || raw[pos+3] != 0 {
			out.Write(raw[pos:])
			break
		}
		frameLen := int(binary.BigEndian.Uint32(raw[pos+4 : pos+8]))
		pos += 8
		if frameLen < 0 || pos+frameLen > len(raw) {
			out.Write(raw[pos:])
			break
		}
		out.Write(raw[pos : pos+frameLen])
		pos += frameLen
	}
	return out.String()
}

// InspectContainer retrieves structured inspection details (Env, Mounts, Network, Entrypoint, RestartPolicy) + formatted JSON.
func (c *Client) InspectContainer(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo) (string, error) {
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	var rawJSON []byte
	if ep.ViaSocket && ep.SocketPath != "" {
		b, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, http.MethodGet, "/containers/"+url.PathEscape(target)+"/json", nil, "")
		if err != nil {
			return "", err
		}
		if code < 200 || code >= 300 {
			return "", fmt.Errorf("inspect HTTP %d: %s", code, strings.TrimSpace(string(b)))
		}
		rawJSON = b
	} else {
		rt, vErr := validRuntimeBinary(ctr.Runtime)
		if vErr != nil {
			return "", vErr
		}
		out, err := c.execCmd(ctx, fmt.Sprintf("%s inspect %s 2>&1", rt, shSingleQuote(target)))
		if err != nil && strings.TrimSpace(out) == "" {
			return "", err
		}
		rawJSON = []byte(out)
	}

	var pretty bytes.Buffer
	if err := json.Indent(&pretty, bytes.TrimSpace(rawJSON), "", "  "); err == nil {
		return formatInspectSummaryHeader(rawJSON) + pretty.String(), nil
	}
	return string(rawJSON), nil
}

func formatInspectSummaryHeader(rawJSON []byte) string {
	var obj map[string]any
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []map[string]any
		if json.Unmarshal(trimmed, &arr) == nil && len(arr) > 0 {
			obj = arr[0]
		}
	} else {
		_ = json.Unmarshal(trimmed, &obj)
	}
	if len(obj) == 0 {
		return ""
	}
	var sb strings.Builder
	if id, _ := obj["Id"].(string); id != "" {
		if len(id) > 16 {
			id = id[:16]
		}
		sb.WriteString("ID: " + id + "\n")
	}
	if cfg, ok := obj["Config"].(map[string]any); ok {
		if img, _ := cfg["Image"].(string); img != "" {
			sb.WriteString("Image: " + img + "\n")
		}
		if envs, ok := cfg["Env"].([]any); ok && len(envs) > 0 {
			sb.WriteString(fmt.Sprintf("Env (%d): ", len(envs)))
			limit := min(len(envs), 5)
			parts := make([]string, 0, limit)
			for i := 0; i < limit; i++ {
				parts = append(parts, fmt.Sprint(envs[i]))
			}
			sb.WriteString(strings.Join(parts, ", ") + "\n")
		}
	}
	if mounts, ok := obj["Mounts"].([]any); ok && len(mounts) > 0 {
		var mParts []string
		for _, m := range mounts {
			if mm, ok := m.(map[string]any); ok {
				src, _ := mm["Source"].(string)
				dst, _ := mm["Destination"].(string)
				if src != "" || dst != "" {
					mParts = append(mParts, src+" -> "+dst)
				}
			}
		}
		if len(mParts) > 0 {
			sb.WriteString("Mounts: " + strings.Join(mParts, " | ") + "\n")
		}
	}
	if sb.Len() > 0 {
		sb.WriteString("────────────────────────────────────────\n")
	}
	return sb.String()
}

// FetchStats queries live CPU %, Memory Usage/Limit, Network RX/TX, and PIDs of a running container.
func (c *Client) FetchStats(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo) (ContainerStats, error) {
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	if ep.ViaSocket && ep.SocketPath != "" {
		b, code, err := c.doUnixRequest(ctx, ep.Kind, ep.SocketPath, http.MethodGet, "/containers/"+url.PathEscape(target)+"/stats?stream=false", nil, "")
		if err != nil {
			return ContainerStats{}, err
		}
		if code >= 200 && code < 300 {
			return parseEngineStatsJSON(target, b), nil
		}
	}
	rt, vErr := validRuntimeBinary(ctr.Runtime)
	if vErr != nil {
		return ContainerStats{}, vErr
	}
	out, err := c.execCmd(ctx, fmt.Sprintf("%s stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.PIDs}}' %s 2>&1", rt, shSingleQuote(target)))
	if err != nil {
		return ContainerStats{}, err
	}
	line := strings.TrimSpace(out)
	return ContainerStats{
		Name:        target,
		SummaryLine: strings.ReplaceAll(line, "|", "  ·  "),
	}, nil
}

func parseEngineStatsJSON(name string, raw []byte) ContainerStats {
	var payload struct {
		CPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
			OnlineCPUs     uint32 `json:"online_cpus"`
		} `json:"cpu_stats"`
		PreCPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		MemoryStats struct {
			Usage uint64 `json:"usage"`
			Limit uint64 `json:"limit"`
		} `json:"memory_stats"`
		PidsStats struct {
			Current uint64 `json:"current"`
		} `json:"pids_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		} `json:"networks"`
	}
	_ = json.Unmarshal(raw, &payload)

	var cpuPct float64
	cpuDelta := float64(payload.CPUStats.CPUUsage.TotalUsage) - float64(payload.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := float64(payload.CPUStats.SystemCPUUsage) - float64(payload.PreCPUStats.SystemCPUUsage)
	if sysDelta > 0 && cpuDelta > 0 {
		cpus := float64(payload.CPUStats.OnlineCPUs)
		if cpus <= 0 {
			cpus = 1
		}
		cpuPct = (cpuDelta / sysDelta) * cpus * 100.0
	}
	var memPct float64
	if payload.MemoryStats.Limit > 0 {
		memPct = (float64(payload.MemoryStats.Usage) / float64(payload.MemoryStats.Limit)) * 100.0
	}
	var rx, tx uint64
	for _, nw := range payload.Networks {
		rx += nw.RxBytes
		tx += nw.TxBytes
	}
	st := ContainerStats{
		Name:       name,
		CPUPercent: cpuPct,
		MemUsed:    payload.MemoryStats.Usage,
		MemLimit:   payload.MemoryStats.Limit,
		MemPercent: memPct,
		NetRXBytes: rx,
		NetTXBytes: tx,
		PIDs:       payload.PidsStats.Current,
	}
	st.SummaryLine = fmt.Sprintf("CPU %.2f%%  ·  MEM %s / %s (%.1f%%)  ·  NET RX %s / TX %s  ·  PIDs %d",
		st.CPUPercent, humanBytes(st.MemUsed), humanBytes(st.MemLimit), st.MemPercent,
		humanBytes(st.NetRXBytes), humanBytes(st.NetTXBytes), st.PIDs)
	return st
}

// ============================================================================
// Direct Local <-> Server Container & Image Tar Import / Export
// ============================================================================

// ExportContainerToLocalTar streams a container's complete filesystem tar archive (`docker/podman export`)
// directly from the local or remote SSH server Unix socket (or CLI) straight into localDestPath on the user's machine!
func (c *Client) ExportContainerToLocalTar(ctx context.Context, ep RuntimeEndpoint, ctr ContainerInfo, localDestPath string, onProg ProgressFunc) (int64, error) {
	target := ctr.Name
	if target == "" {
		target = ctr.ID
	}
	dst, err := os.OpenFile(localDestPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return 0, err
	}
	defer dst.Close()

	// Path A: Direct Unix Domain Socket Streaming (`GET /containers/{id}/export`)
	if ep.ViaSocket && ep.SocketPath != "" && c.opts.DialUnix != nil && !c.opts.UseSudo {
		hc := c.newUnixHTTPClient(ep.SocketPath)
		hc.Timeout = 0 // no fixed timeout for large multi-GB tar streams
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/containers/"+url.PathEscape(target)+"/export", nil)
		if err != nil {
			return 0, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			if IsPermissionDeniedText(err.Error()) {
				return 0, newPermErr(ep.Kind, ep.SocketPath, err.Error())
			}
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return 0, fmt.Errorf("export HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		n, copyErr := copyWithProgress(dst, resp.Body, resp.ContentLength, onProg)
		return n, copyErr
	}

	// Path B: Binary Stream via StreamExec (`sudo -S` + `curl --unix-socket` or `docker/podman export`)
	if c.opts.StreamExec == nil {
		return 0, fmt.Errorf("binary stream transport unavailable for container export")
	}
	var cmd string
	if ep.ViaSocket && ep.SocketPath != "" {
		apiURL := "http://localhost/containers/" + url.PathEscape(target) + "/export"
		cmd = c.sudoPrefix() + fmt.Sprintf("curl -fsS --unix-socket %s %s", shSingleQuote(ep.SocketPath), shSingleQuote(apiURL))
	} else {
		rt, vErr := validRuntimeBinary(ctr.Runtime)
		if vErr != nil {
			return 0, vErr
		}
		cmd = c.sudoPrefix() + fmt.Sprintf("%s export %s", rt, shSingleQuote(target))
	}

	pw := &progressWriter{dst: dst, onProg: onProg}
	var errBuf bytes.Buffer
	if err := c.opts.StreamExec(ctx, cmd, c.wrapStdinWithSudo(nil), pw, &errBuf); err != nil {
		errText := strings.TrimSpace(errBuf.String())
		if IsPermissionDeniedText(errText) {
			return pw.written, newPermErr(ctr.Runtime, ep.SocketPath, errText)
		}
		return pw.written, fmt.Errorf("%v (%s)", err, errText)
	}
	return pw.written, nil
}

// ImportFromLocalTar streams a `.tar` / `.tar.gz` archive directly from the user's LOCAL workstation disk
// into the connected local or remote SSH server's Docker / Podman / nerdctl engine!
//   - mode == "import": imports a container filesystem tarball (`POST /images/create?fromSrc=-&repo=...&tag=...` or `<rt> import - repo:tag`)
//   - mode == "load":   loads a saved image archive (`POST /images/load` or `<rt> load`)
func (c *Client) ImportFromLocalTar(ctx context.Context, ep RuntimeEndpoint, localSrcPath, mode, repoTag string, onProg ProgressFunc) (string, error) {
	src, err := os.Open(localSrcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()
	fi, _ := src.Stat()
	var total int64
	if fi != nil {
		total = fi.Size()
	}

	if mode == "" {
		mode = "import"
	}
	repoTag = strings.TrimSpace(repoTag)
	if repoTag == "" {
		repoTag = "imported-container:latest"
	}
	repo, tag := repoTag, "latest"
	if colon := strings.LastIndexByte(repoTag, ':'); colon > 0 && !strings.Contains(repoTag[colon:], "/") {
		repo = repoTag[:colon]
		tag = repoTag[colon+1:]
	}

	pr := &progressReader{src: src, total: total, onProg: onProg}

	// Path A: Direct Unix Domain Socket Streaming (`POST /images/create?fromSrc=-` or `POST /images/load`)
	if ep.ViaSocket && ep.SocketPath != "" && c.opts.DialUnix != nil && !c.opts.UseSudo {
		hc := c.newUnixHTTPClient(ep.SocketPath)
		hc.Timeout = 0
		apiPath := "/images/load?quiet=0"
		if mode == "import" {
			apiPath = fmt.Sprintf("/images/create?fromSrc=-&repo=%s&tag=%s", url.QueryEscape(repo), url.QueryEscape(tag))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+apiPath, pr)
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-tar")
		if total > 0 {
			req.ContentLength = total
		}
		resp, err := hc.Do(req)
		if err != nil {
			if IsPermissionDeniedText(err.Error()) {
				return "", newPermErr(ep.Kind, ep.SocketPath, err.Error())
			}
			return "", err
		}
		defer resp.Body.Close()
		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("import HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
		}
		if mode == "import" {
			return fmt.Sprintf("Imported %s (%s)", repo+":"+tag, humanBytes(uint64(pr.readBytes))), nil
		}
		return fmt.Sprintf("Loaded image archive (%s)", humanBytes(uint64(pr.readBytes))), nil
	}

	// Path B: Binary Stdin Stream via StreamExec (`sudo -S` + `curl --unix-socket --data-binary @-` or `docker/podman import/load`)
	if c.opts.StreamExec == nil {
		return "", fmt.Errorf("binary stream transport unavailable for container import")
	}
	var cmd string
	if ep.ViaSocket && ep.SocketPath != "" {
		apiURL := "http://localhost/images/load?quiet=0"
		if mode == "import" {
			apiURL = fmt.Sprintf("http://localhost/images/create?fromSrc=-&repo=%s&tag=%s", url.QueryEscape(repo), url.QueryEscape(tag))
		}
		cmd = c.sudoPrefix() + fmt.Sprintf("curl -fsS -X POST -H 'Content-Type: application/x-tar' --data-binary @- --unix-socket %s %s",
			shSingleQuote(ep.SocketPath), shSingleQuote(apiURL))
	} else {
		rt, vErr := validRuntimeBinary(ep.Kind)
		if vErr != nil {
			return "", vErr
		}
		if mode == "load" {
			cmd = c.sudoPrefix() + fmt.Sprintf("%s load", rt)
		} else {
			cmd = c.sudoPrefix() + fmt.Sprintf("%s import - %s", rt, shSingleQuote(repo+":"+tag))
		}
	}

	var outBuf, errBuf bytes.Buffer
	if err := c.opts.StreamExec(ctx, cmd, c.wrapStdinWithSudo(pr), &outBuf, &errBuf); err != nil {
		errText := strings.TrimSpace(errBuf.String() + " " + outBuf.String())
		if IsPermissionDeniedText(errText) {
			return "", newPermErr(ep.Kind, ep.SocketPath, errText)
		}
		return "", fmt.Errorf("%v (%s)", err, errText)
	}
	_, cleanBody := splitHTTPResponseHeaders(outBuf.Bytes())
	resText := strings.TrimSpace(string(cleanBody))
	if resText == "" {
		resText = repo + ":" + tag
	}
	return resText, nil
}

type progressWriter struct {
	dst     io.Writer
	written int64
	onProg  ProgressFunc
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	n, err := pw.dst.Write(p)
	if n > 0 {
		pw.written += int64(n)
		if pw.onProg != nil {
			pw.onProg(pw.written, 0)
		}
	}
	return n, err
}

type progressReader struct {
	src       io.Reader
	total     int64
	readBytes int64
	onProg    ProgressFunc
}

func (pr *progressReader) Read(p []byte) (int, error) {
	n, err := pr.src.Read(p)
	if n > 0 {
		pr.readBytes += int64(n)
		if pr.onProg != nil {
			pr.onProg(pr.readBytes, pr.total)
		}
	}
	return n, err
}

func copyWithProgress(dst io.Writer, src io.Reader, total int64, onProg ProgressFunc) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
				if onProg != nil {
					onProg(written, total)
				}
			}
			if wErr != nil {
				return written, wErr
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				return written, nil
			}
			return written, rErr
		}
	}
}

func shSingleQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func humanBytes(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GiB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KiB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
