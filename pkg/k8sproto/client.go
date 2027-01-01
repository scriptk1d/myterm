// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file client.go
 * @brief Pure-Go Kubernetes REST, Log Streaming, Pod Exec, Manifest CRUD, and
 *        Port-Forwarding client supporting Bearer Token, X.509 mTLS, Basic Auth,
 *        Kubeconfig contexts, and custom TransportDialer / SSH Jump Hosts.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DialFunc dials TCP connections to the Kubernetes API server directly or via SSH/proxy tunnels.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return d.DialContext(ctx, network, addr)
}

// ClusterInventory aggregates a non-jumping snapshot of nodes, namespaces, workloads, pods, services, events, and local port forwards.
type ClusterInventory struct {
	ClusterVersion string
	Platform       string
	APIServerURL   string
	Namespaces     []string
	Nodes          []NodeSummary
	Workloads      []WorkloadSummary
	Pods           []PodSummary
	Services       []ServiceSummary
	Events         []EventSummary
	PortForwards   []PortForwardInfo
	SampledAt      time.Time
}

type NodeSummary struct {
	Name          string
	Roles         string
	Ready         bool
	Unschedulable bool
	Version       string
	InternalIP    string
	OSImage       string
	Architecture  string
	CPUCapacity   string
	MemCapacity   string
	Age           string
}

type WorkloadSummary struct {
	Kind            string // "Deployment", "StatefulSet", "DaemonSet"
	Namespace       string
	Name            string
	ReadyReplicas   int
	DesiredReplicas int
	UpdatedReplicas int
	Images          string
	Age             string
}

type PodSummary struct {
	Namespace      string
	Name           string
	Phase          string
	ReadyText      string // e.g. "2/2"
	Restarts       int
	NodeName       string
	PodIP          string
	Containers     []string
	ContainerPorts []int
	Labels         map[string]string
	Age            string
}

type ServiceSummary struct {
	Namespace  string
	Name       string
	Type       string // "ClusterIP", "NodePort", "LoadBalancer"
	ClusterIP  string
	ExternalIP string
	Ports      string
	TargetPort int
	Selector   map[string]string
	Age        string
}

type EventSummary struct {
	Namespace      string
	Type           string // "Normal", "Warning"
	Reason         string
	InvolvedObject string
	Message        string
	Count          int
	LastTimestamp  string
}

type PortForwardInfo struct {
	ID         string
	Namespace  string
	PodName    string
	LocalAddr  string
	RemotePort int
	ActiveConn int
}

type activeK8sForward struct {
	info   PortForwardInfo
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	conns  atomic.Int32
	mu     sync.Mutex
	active map[io.Closer]struct{}
}

func (af *activeK8sForward) trackCloser(cl io.Closer) bool {
	af.mu.Lock()
	defer af.mu.Unlock()
	if af.ctx.Err() != nil {
		return false
	}
	af.active[cl] = struct{}{}
	return true
}

func (af *activeK8sForward) untrackCloser(cl io.Closer) {
	af.mu.Lock()
	delete(af.active, cl)
	af.mu.Unlock()
}

func (af *activeK8sForward) closeAll() error {
	af.cancel()
	err := af.ln.Close()
	af.mu.Lock()
	closers := make([]io.Closer, 0, len(af.active))
	for cl := range af.active {
		closers = append(closers, cl)
		delete(af.active, cl)
	}
	af.mu.Unlock()
	for _, cl := range closers {
		_ = cl.Close()
	}
	return err
}

// Client talks to a Kubernetes API server over HTTPS/HTTP and RFC 6455 WebSocket channels.
type Client struct {
	cfg        EndpointConfig
	baseURL    string
	dial       DialFunc
	tlsCfg     *tls.Config
	httpClient *http.Client

	fwdMu    sync.Mutex
	forwards map[string]*activeK8sForward
	fwdSeq   atomic.Uint64
	closed   atomic.Bool
}

// NewClient initializes a Kubernetes Client from EndpointConfig and an optional custom DialFunc.
func NewClient(cfg EndpointConfig, dial DialFunc) (*Client, error) {
	if cfg.KubeconfigPath != "" || (cfg.APIServerURL == "" && cfg.Host == "") {
		if kc, err := LoadKubeconfigFile(cfg.KubeconfigPath); err == nil {
			_ = kc.ResolveIntoEndpoint(&cfg)
		} else if cfg.KubeconfigPath != "" {
			return nil, err
		}
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.APIServerURL), "/")
	if base == "" {
		if cfg.Host == "" {
			return nil, errors.New("k8s: API server address or kubeconfig is required")
		}
		p := cfg.Port
		if p <= 0 {
			p = DefaultAPIPort
		}
		base = "https://" + net.JoinHostPort(strings.Trim(cfg.Host, "[]"), strconv.Itoa(p))
	}
	if dial == nil {
		dial = defaultDial
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureTLS,
	}
	if len(cfg.CACertPEM) > 0 {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(cfg.CACertPEM) {
			tlsCfg.RootCAs = pool
		}
	}
	if len(cfg.ClientCertPEM) > 0 && len(cfg.ClientKeyPEM) > 0 {
		cert, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("k8s: load client certificate failed: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	tr := &http.Transport{
		DialContext:     dial,
		TLSClientConfig: tlsCfg,
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
	return &Client{
		cfg:     cfg,
		baseURL: base,
		dial:    dial,
		tlsCfg:  tlsCfg,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		},
		forwards: make(map[string]*activeK8sForward),
	}, nil
}

func (c *Client) BaseURL() string        { return c.baseURL }
func (c *Client) Config() EndpointConfig { return c.cfg }

func (c *Client) authHeaders() http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	if tok := strings.TrimSpace(c.cfg.BearerToken); tok != "" {
		h.Set("Authorization", "Bearer "+tok)
	} else if c.cfg.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(c.cfg.Username + ":" + c.cfg.Password))
		h.Set("Authorization", "Basic "+cred)
	}
	return h
}

func (c *Client) doJSON(ctx context.Context, method, apiPath, contentType string, body []byte, out any) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+apiPath, bodyReader)
	if err != nil {
		return err
	}
	req.Header = c.authHeaders()
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var st struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &st) == nil && st.Message != "" {
			return fmt.Errorf("k8s API (%d): %s", resp.StatusCode, st.Message)
		}
		return fmt.Errorf("k8s API (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		if bPtr, ok := out.(*[]byte); ok {
			*bPtr = raw
			return nil
		}
		return json.Unmarshal(raw, out)
	}
	return nil
}

// ServerVersion queries GET /version.
func (c *Client) ServerVersion(ctx context.Context) (gitVersion, platform string, err error) {
	var v struct {
		GitVersion string `json:"gitVersion"`
		Platform   string `json:"platform"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/version", "", nil, &v); err != nil {
		return "", "", err
	}
	return v.GitVersion, v.Platform, nil
}

// FetchInventory queries cluster version, namespaces, nodes, workloads, pods, services, and events concurrently.
func (c *Client) FetchInventory(ctx context.Context, namespace string) (*ClusterInventory, error) {
	gitVer, plat, err := c.ServerVersion(ctx)
	if err != nil {
		return nil, err
	}
	inv := &ClusterInventory{
		ClusterVersion: gitVer,
		Platform:       plat,
		APIServerURL:   c.baseURL,
		SampledAt:      time.Now(),
	}

	ns := strings.TrimSpace(namespace)
	if ns == "all" || ns == "*" {
		ns = ""
	}

	var (
		mu   sync.Mutex
		errs []error
		wg   sync.WaitGroup
	)
	recordErr := func(scope string, e error) {
		if e != nil {
			mu.Lock()
			errs = append(errs, fmt.Errorf("%s: %w", scope, e))
			mu.Unlock()
		}
	}

	wg.Add(6)
	go func() {
		defer wg.Done()
		nsList, e := c.ListNamespaces(ctx)
		if e == nil {
			mu.Lock()
			inv.Namespaces = nsList
			mu.Unlock()
		} else {
			recordErr("namespaces", e)
		}
	}()
	go func() {
		defer wg.Done()
		nodes, e := c.ListNodes(ctx)
		if e == nil {
			mu.Lock()
			inv.Nodes = nodes
			mu.Unlock()
		} else {
			recordErr("nodes", e)
		}
	}()
	go func() {
		defer wg.Done()
		wls, e := c.ListWorkloads(ctx, ns)
		mu.Lock()
		inv.Workloads = wls
		mu.Unlock()
		recordErr("workloads", e)
	}()
	go func() {
		defer wg.Done()
		pods, e := c.ListPods(ctx, ns)
		if e == nil {
			mu.Lock()
			inv.Pods = pods
			mu.Unlock()
		} else {
			recordErr("pods", e)
		}
	}()
	go func() {
		defer wg.Done()
		svcs, e := c.ListServices(ctx, ns)
		if e == nil {
			mu.Lock()
			inv.Services = svcs
			mu.Unlock()
		} else {
			recordErr("services", e)
		}
	}()
	go func() {
		defer wg.Done()
		evs, e := c.ListEvents(ctx, ns)
		if e == nil {
			mu.Lock()
			inv.Events = evs
			mu.Unlock()
		} else {
			recordErr("events", e)
		}
	}()
	wg.Wait()

	inv.PortForwards = c.ListPortForwards()
	return inv, errors.Join(errs...)
}

func (c *Client) ListNamespaces(ctx context.Context) ([]string, error) {
	var resp struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/namespaces", "", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Items))
	for _, item := range resp.Items {
		if item.Metadata.Name != "" {
			out = append(out, item.Metadata.Name)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (c *Client) ListNodes(ctx context.Context) ([]NodeSummary, error) {
	var resp struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Labels            map[string]string `json:"labels"`
				CreationTimestamp string            `json:"creationTimestamp"`
			} `json:"metadata"`
			Spec struct {
				Unschedulable bool `json:"unschedulable"`
			} `json:"spec"`
			Status struct {
				Capacity   map[string]string `json:"capacity"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
					OSImage        string `json:"osImage"`
					Architecture   string `json:"architecture"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/nodes", "", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]NodeSummary, 0, len(resp.Items))
	for _, n := range resp.Items {
		var roles []string
		for k := range n.Metadata.Labels {
			if strings.HasPrefix(k, "node-role.kubernetes.io/") {
				r := strings.TrimPrefix(k, "node-role.kubernetes.io/")
				if r != "" {
					roles = append(roles, r)
				}
			}
		}
		sort.Strings(roles)
		roleStr := "worker"
		if len(roles) > 0 {
			roleStr = strings.Join(roles, ",")
		}
		ready := false
		for _, cond := range n.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				ready = true
			}
		}
		ip := ""
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" {
				ip = a.Address
				break
			}
		}
		out = append(out, NodeSummary{
			Name:          n.Metadata.Name,
			Roles:         roleStr,
			Ready:         ready,
			Unschedulable: n.Spec.Unschedulable,
			Version:       n.Status.NodeInfo.KubeletVersion,
			InternalIP:    ip,
			OSImage:       n.Status.NodeInfo.OSImage,
			Architecture:  n.Status.NodeInfo.Architecture,
			CPUCapacity:   n.Status.Capacity["cpu"],
			MemCapacity:   n.Status.Capacity["memory"],
			Age:           formatK8sAge(n.Metadata.CreationTimestamp),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// SetNodeSchedulable cordons (`schedulable=false`) or uncordons (`schedulable=true`) a cluster node.
func (c *Client) SetNodeSchedulable(ctx context.Context, nodeName string, schedulable bool) error {
	patch := fmt.Sprintf(`{"spec":{"unschedulable":%v}}`, !schedulable)
	return c.doJSON(
		ctx,
		http.MethodPatch,
		"/api/v1/nodes/"+url.PathEscape(strings.TrimSpace(nodeName)),
		"application/strategic-merge-patch+json",
		[]byte(patch),
		nil,
	)
}

func (c *Client) ListWorkloads(ctx context.Context, namespace string) ([]WorkloadSummary, error) {
	type workloadItem struct {
		Metadata struct {
			Name              string `json:"name"`
			Namespace         string `json:"namespace"`
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int `json:"replicas"`
			Template struct {
				Spec struct {
					Containers []struct {
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
		Status struct {
			ReadyReplicas          int `json:"readyReplicas"`
			UpdatedReplicas        int `json:"updatedReplicas"`
			DesiredNumberScheduled int `json:"desiredNumberScheduled"`
			NumberReady            int `json:"numberReady"`
		} `json:"status"`
	}
	type workloadList struct {
		Items []workloadItem `json:"items"`
	}

	kinds := []struct {
		kind   string
		plural string
	}{
		{"Deployment", "deployments"},
		{"StatefulSet", "statefulsets"},
		{"DaemonSet", "daemonsets"},
	}

	var (
		mu   sync.Mutex
		out  []WorkloadSummary
		errs []error
		wg   sync.WaitGroup
	)
	for _, kd := range kinds {
		wg.Add(1)
		go func(kind, plural string) {
			defer wg.Done()
			apiPath := "/apis/apps/v1/" + plural
			if namespace != "" {
				apiPath = "/apis/apps/v1/namespaces/" + url.PathEscape(namespace) + "/" + plural
			}
			var wl workloadList
			if err := c.doJSON(ctx, http.MethodGet, apiPath, "", nil, &wl); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				return
			}
			local := make([]WorkloadSummary, 0, len(wl.Items))
			for _, item := range wl.Items {
				desired := 1
				if item.Spec.Replicas != nil {
					desired = *item.Spec.Replicas
				}
				ready := item.Status.ReadyReplicas
				if kind == "DaemonSet" {
					desired = item.Status.DesiredNumberScheduled
					ready = item.Status.NumberReady
				}
				var imgs []string
				for _, ct := range item.Spec.Template.Spec.Containers {
					if ct.Image != "" {
						imgs = append(imgs, ct.Image)
					}
				}
				local = append(local, WorkloadSummary{
					Kind:            kind,
					Namespace:       item.Metadata.Namespace,
					Name:            item.Metadata.Name,
					ReadyReplicas:   ready,
					DesiredReplicas: desired,
					UpdatedReplicas: item.Status.UpdatedReplicas,
					Images:          strings.Join(imgs, ", "),
					Age:             formatK8sAge(item.Metadata.CreationTimestamp),
				})
			}
			mu.Lock()
			out = append(out, local...)
			mu.Unlock()
		}(kd.kind, kd.plural)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out, errors.Join(errs...)
}

// ScaleWorkload updates the replica count of a Deployment or StatefulSet via PATCH /scale.
func (c *Client) ScaleWorkload(ctx context.Context, kind, namespace, name string, replicas int) error {
	if replicas < 0 {
		return errors.New("k8s: replica count cannot be negative")
	}
	plural, err := workloadPlural(kind)
	if err != nil || plural == "daemonsets" {
		return fmt.Errorf("k8s: workload kind %q does not support replica scaling", kind)
	}
	if namespace == "" {
		namespace = "default"
	}
	apiPath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s/%s/scale",
		url.PathEscape(namespace), plural, url.PathEscape(name))
	patch := fmt.Sprintf(`{"spec":{"replicas":%d}}`, replicas)
	return c.doJSON(ctx, http.MethodPatch, apiPath, "application/merge-patch+json", []byte(patch), nil)
}

// RolloutRestartWorkload triggers a rolling restart by patching the pod template restartedAt annotation.
func (c *Client) RolloutRestartWorkload(ctx context.Context, kind, namespace, name string) error {
	plural, err := workloadPlural(kind)
	if err != nil {
		return err
	}
	if namespace == "" {
		namespace = "default"
	}
	apiPath := fmt.Sprintf("/apis/apps/v1/namespaces/%s/%s/%s",
		url.PathEscape(namespace), plural, url.PathEscape(name))
	patch := fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":%q}}}}}`,
		time.Now().UTC().Format(time.RFC3339))
	return c.doJSON(ctx, http.MethodPatch, apiPath, "application/strategic-merge-patch+json", []byte(patch), nil)
}

func workloadPlural(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "deployment", "deployments":
		return "deployments", nil
	case "statefulset", "statefulsets":
		return "statefulsets", nil
	case "daemonset", "daemonsets":
		return "daemonsets", nil
	default:
		return "", fmt.Errorf("k8s: unsupported workload kind %q", kind)
	}
}

func (c *Client) ListPods(ctx context.Context, namespace string) ([]PodSummary, error) {
	apiPath := "/api/v1/pods"
	if namespace != "" {
		apiPath = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods"
	}
	var resp struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Namespace         string            `json:"namespace"`
				Labels            map[string]string `json:"labels"`
				CreationTimestamp string            `json:"creationTimestamp"`
			} `json:"metadata"`
			Spec struct {
				NodeName   string `json:"nodeName"`
				Containers []struct {
					Name  string `json:"name"`
					Ports []struct {
						ContainerPort int `json:"containerPort"`
					} `json:"ports"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase             string `json:"phase"`
				PodIP             string `json:"podIP"`
				ContainerStatuses []struct {
					Name         string `json:"name"`
					Ready        bool   `json:"ready"`
					RestartCount int    `json:"restartCount"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, apiPath, "", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]PodSummary, 0, len(resp.Items))
	for _, p := range resp.Items {
		total := len(p.Spec.Containers)
		var containers []string
		var cPorts []int
		seenPorts := make(map[int]bool)
		for _, ct := range p.Spec.Containers {
			containers = append(containers, ct.Name)
			for _, pt := range ct.Ports {
				if pt.ContainerPort > 0 && !seenPorts[pt.ContainerPort] {
					seenPorts[pt.ContainerPort] = true
					cPorts = append(cPorts, pt.ContainerPort)
				}
			}
		}
		readyCnt := 0
		restarts := 0
		for _, cs := range p.Status.ContainerStatuses {
			if cs.Ready {
				readyCnt++
			}
			restarts += cs.RestartCount
		}
		out = append(out, PodSummary{
			Namespace:      p.Metadata.Namespace,
			Name:           p.Metadata.Name,
			Phase:          p.Status.Phase,
			ReadyText:      fmt.Sprintf("%d/%d", readyCnt, total),
			Restarts:       restarts,
			NodeName:       p.Spec.NodeName,
			PodIP:          p.Status.PodIP,
			Containers:     containers,
			ContainerPorts: cPorts,
			Labels:         p.Metadata.Labels,
			Age:            formatK8sAge(p.Metadata.CreationTimestamp),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// DeletePod deletes a Pod (`gracePeriodSeconds=0` when force is true).
func (c *Client) DeletePod(ctx context.Context, namespace, name string, force bool) error {
	if namespace == "" {
		namespace = "default"
	}
	apiPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name))
	if force {
		apiPath += "?gracePeriodSeconds=0"
	}
	return c.doJSON(ctx, http.MethodDelete, apiPath, "", nil, nil)
}

// GetPodManifestJSON fetches the pretty-printed JSON manifest of a Pod.
func (c *Client) GetPodManifestJSON(ctx context.Context, namespace, name string) (string, error) {
	if namespace == "" {
		namespace = "default"
	}
	apiPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name))
	var raw []byte
	if err := c.doJSON(ctx, http.MethodGet, apiPath, "", nil, &raw); err != nil {
		return "", err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		return pretty.String(), nil
	}
	return string(raw), nil
}

// ApplyPodManifestJSON updates a Pod or creates one via PUT/POST JSON manifest.
func (c *Client) ApplyPodManifestJSON(ctx context.Context, namespace, name, manifestJSON string) error {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(manifestJSON), &parsed); err != nil {
		return fmt.Errorf("k8s: invalid JSON manifest: %w", err)
	}
	if namespace == "" {
		namespace = "default"
	}
	apiPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(name))
	return c.doJSON(ctx, http.MethodPut, apiPath, "application/json", []byte(manifestJSON), nil)
}

// StreamPodLogs streams live or tailed container logs from `/api/v1/namespaces/{ns}/pods/{name}/log`.
func (c *Client) StreamPodLogs(ctx context.Context, namespace, pod, container string, tailLines int, follow bool, onLine func(string)) error {
	if namespace == "" {
		namespace = "default"
	}
	q := url.Values{}
	q.Set("timestamps", "true")
	if container != "" {
		q.Set("container", container)
	}
	if tailLines > 0 {
		q.Set("tailLines", strconv.Itoa(tailLines))
	}
	if follow {
		q.Set("follow", "true")
	}
	apiPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?%s",
		url.PathEscape(namespace), url.PathEscape(pod), q.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+apiPath, nil)
	if err != nil {
		return err
	}
	req.Header = c.authHeaders()

	streamCli := &http.Client{Transport: c.httpClient.Transport}
	resp, err := streamCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("k8s log stream (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ln := strings.TrimRight(sc.Text(), "\r")
		if onLine != nil {
			onLine(ln)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return sc.Err()
}

// ExecPodInteractive opens an interactive PTY shell inside a Pod container via WebSocket v5.channel.k8s.io.
func (c *Client) ExecPodInteractive(ctx context.Context, namespace, pod, container string, command []string, tty bool) (*PodExecStream, error) {
	if namespace == "" {
		namespace = "default"
	}
	if len(command) == 0 {
		command = []string{"/bin/sh"}
	}
	q := url.Values{}
	q.Set("stdin", "true")
	q.Set("stdout", "true")
	q.Set("stderr", "true")
	if tty {
		q.Set("tty", "true")
	} else {
		q.Set("tty", "false")
	}
	if container != "" {
		q.Set("container", container)
	}
	for _, cmdTok := range command {
		q.Add("command", cmdTok)
	}
	target := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/exec?%s",
		c.baseURL, url.PathEscape(namespace), url.PathEscape(pod), q.Encode())

	ws, err := DialWSChannel(ctx, c.dial, c.tlsCfg, target, c.authHeaders(), []string{
		"v5.channel.k8s.io",
		"v4.channel.k8s.io",
		"channel.k8s.io",
	})
	if err != nil {
		return nil, err
	}
	return NewPodExecStream(ws), nil
}

// ExecPodOneShot runs a non-TTY `/bin/sh -c <script>` command inside a Pod container and returns combined output.
func (c *Client) ExecPodOneShot(ctx context.Context, namespace, pod, container, script string) ([]byte, error) {
	st, err := c.ExecPodInteractive(ctx, namespace, pod, container, []string{"/bin/sh", "-c", script}, false)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		const maxOneShotBytes = 32 * 1024 * 1024
		b, rErr := io.ReadAll(io.LimitReader(st, maxOneShotBytes+1))
		if len(b) > maxOneShotBytes && rErr == nil {
			rErr = fmt.Errorf("k8s: exec output exceeded %d bytes", maxOneShotBytes)
		}
		ch <- res{b, rErr}
	}()
	select {
	case <-ctx.Done():
		_ = st.Close()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil && !errors.Is(r.err, io.EOF) {
			return r.data, r.err
		}
		return r.data, nil
	}
}

func (c *Client) ListServices(ctx context.Context, namespace string) ([]ServiceSummary, error) {
	apiPath := "/api/v1/services"
	if namespace != "" {
		apiPath = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/services"
	}
	var resp struct {
		Items []struct {
			Metadata struct {
				Name              string `json:"name"`
				Namespace         string `json:"namespace"`
				CreationTimestamp string `json:"creationTimestamp"`
			} `json:"metadata"`
			Spec struct {
				Type      string            `json:"type"`
				ClusterIP string            `json:"clusterIP"`
				Selector  map[string]string `json:"selector"`
				Ports     []struct {
					Port       int    `json:"port"`
					NodePort   int    `json:"nodePort"`
					Protocol   string `json:"protocol"`
					TargetPort any    `json:"targetPort"`
				} `json:"ports"`
			} `json:"spec"`
			Status struct {
				LoadBalancer struct {
					Ingress []struct {
						IP       string `json:"ip"`
						Hostname string `json:"hostname"`
					} `json:"ingress"`
				} `json:"loadBalancer"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, apiPath, "", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]ServiceSummary, 0, len(resp.Items))
	for _, sv := range resp.Items {
		var portStrs []string
		targetPort := 0
		for _, pt := range sv.Spec.Ports {
			proto := pt.Protocol
			if proto == "" {
				proto = "TCP"
			}
			if targetPort == 0 {
				switch tv := pt.TargetPort.(type) {
				case float64:
					if int(tv) > 0 {
						targetPort = int(tv)
					}
				case string:
					if parsed, pErr := strconv.Atoi(strings.TrimSpace(tv)); pErr == nil && parsed > 0 {
						targetPort = parsed
					}
				}
				if targetPort == 0 && pt.Port > 0 {
					targetPort = pt.Port
				}
			}
			if pt.NodePort > 0 {
				portStrs = append(portStrs, fmt.Sprintf("%d:%d/%s", pt.Port, pt.NodePort, proto))
			} else {
				portStrs = append(portStrs, fmt.Sprintf("%d/%s", pt.Port, proto))
			}
		}
		extIP := "-"
		if len(sv.Status.LoadBalancer.Ingress) > 0 {
			ing := sv.Status.LoadBalancer.Ingress[0]
			if ing.IP != "" {
				extIP = ing.IP
			} else if ing.Hostname != "" {
				extIP = ing.Hostname
			}
		}
		out = append(out, ServiceSummary{
			Namespace:  sv.Metadata.Namespace,
			Name:       sv.Metadata.Name,
			Type:       sv.Spec.Type,
			ClusterIP:  sv.Spec.ClusterIP,
			ExternalIP: extIP,
			Ports:      strings.Join(portStrs, ", "),
			TargetPort: targetPort,
			Selector:   sv.Spec.Selector,
			Age:        formatK8sAge(sv.Metadata.CreationTimestamp),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (c *Client) ListEvents(ctx context.Context, namespace string) ([]EventSummary, error) {
	apiPath := "/api/v1/events"
	if namespace != "" {
		apiPath = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/events"
	}
	var resp struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			InvolvedObject struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"involvedObject"`
			Type          string `json:"type"`
			Reason        string `json:"reason"`
			Message       string `json:"message"`
			Count         int    `json:"count"`
			LastTimestamp string `json:"lastTimestamp"`
		} `json:"items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, apiPath, "", nil, &resp); err != nil {
		return nil, err
	}
	out := make([]EventSummary, 0, len(resp.Items))
	for _, ev := range resp.Items {
		cnt := ev.Count
		if cnt <= 0 {
			cnt = 1
		}
		out = append(out, EventSummary{
			Namespace:      ev.Metadata.Namespace,
			Type:           ev.Type,
			Reason:         ev.Reason,
			InvolvedObject: ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Name,
			Message:        ev.Message,
			Count:          cnt,
			LastTimestamp:  ev.LastTimestamp,
		})
	}
	return out, nil
}

// StartPortForward binds a local TCP listener on 127.0.0.1:<localPort> (0 = ephemeral)
// and tunnels each accepted connection over WebSocket `/portforward` to Pod:<remotePort>.
func (c *Client) StartPortForward(ctx context.Context, namespace, pod string, localPort, remotePort int) (PortForwardInfo, error) {
	if namespace == "" {
		namespace = "default"
	}
	if strings.TrimSpace(pod) == "" {
		return PortForwardInfo{}, errors.New("k8s: target pod name is required for port forwarding")
	}
	if remotePort <= 0 || remotePort > 65535 {
		return PortForwardInfo{}, fmt.Errorf("k8s: invalid remote port %d", remotePort)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return PortForwardInfo{}, err
	}
	id := fmt.Sprintf("pf-%d", c.fwdSeq.Add(1))
	info := PortForwardInfo{
		ID:         id,
		Namespace:  namespace,
		PodName:    pod,
		LocalAddr:  ln.Addr().String(),
		RemotePort: remotePort,
	}
	fwdCtx, fwdCancel := context.WithCancel(context.Background())
	af := &activeK8sForward{
		info:   info,
		ln:     ln,
		ctx:    fwdCtx,
		cancel: fwdCancel,
		active: make(map[io.Closer]struct{}),
	}
	c.fwdMu.Lock()
	if c.closed.Load() {
		c.fwdMu.Unlock()
		fwdCancel()
		_ = ln.Close()
		return PortForwardInfo{}, errors.New("k8s: client is closed")
	}
	c.forwards[id] = af
	c.fwdMu.Unlock()

	go func() {
		for {
			cliConn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			if !af.trackCloser(cliConn) {
				_ = cliConn.Close()
				return
			}
			af.conns.Add(1)
			go func(tcpConn net.Conn) {
				defer func() {
					af.untrackCloser(tcpConn)
					af.conns.Add(-1)
					_ = tcpConn.Close()
				}()
				dialCtx, dialCancel := context.WithTimeout(af.ctx, 15*time.Second)
				wsConn, dErr := c.DialPodPortStream(dialCtx, namespace, pod, remotePort)
				dialCancel()
				if dErr != nil {
					return
				}
				if !af.trackCloser(wsConn) {
					_ = wsConn.Close()
					return
				}
				defer func() {
					af.untrackCloser(wsConn)
					_ = wsConn.Close()
				}()
				var copyWG sync.WaitGroup
				copyWG.Add(2)
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(wsConn, tcpConn)
					_ = wsConn.Close()
					_ = tcpConn.Close()
				}()
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(tcpConn, wsConn)
					_ = tcpConn.Close()
					_ = wsConn.Close()
				}()
				copyWG.Wait()
			}(cliConn)
		}
	}()
	return info, nil
}

// DialPodPortStream opens a WebSocket `/portforward?ports=<remotePort>` data stream as an io.ReadWriteCloser.
func (c *Client) DialPodPortStream(ctx context.Context, namespace, pod string, remotePort int) (io.ReadWriteCloser, error) {
	if namespace == "" {
		namespace = "default"
	}
	target := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/portforward?ports=%d",
		c.baseURL, url.PathEscape(namespace), url.PathEscape(pod), remotePort)
	ws, err := DialWSChannel(ctx, c.dial, c.tlsCfg, target, c.authHeaders(), []string{
		"v4.channel.k8s.io",
		"channel.k8s.io",
	})
	if err != nil {
		return nil, err
	}
	// Per K8s WebSocket portforward protocol, the server sends a 2-byte little-endian port header on ch 0 and ch 1 first.
	return &k8sPortForwardStream{ws: ws, expectedPort: uint16(remotePort)}, nil
}

func (c *Client) ListPortForwards() []PortForwardInfo {
	c.fwdMu.Lock()
	defer c.fwdMu.Unlock()
	out := make([]PortForwardInfo, 0, len(c.forwards))
	for _, f := range c.forwards {
		cp := f.info
		cp.ActiveConn = int(f.conns.Load())
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (c *Client) StopPortForward(id string) error {
	c.fwdMu.Lock()
	af, ok := c.forwards[id]
	if ok {
		delete(c.forwards, id)
	}
	c.fwdMu.Unlock()
	if !ok {
		return fmt.Errorf("k8s: port forward %q not found", id)
	}
	return af.closeAll()
}

func (c *Client) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.fwdMu.Lock()
	fwds := make([]*activeK8sForward, 0, len(c.forwards))
	for id, af := range c.forwards {
		fwds = append(fwds, af)
		delete(c.forwards, id)
	}
	c.fwdMu.Unlock()
	for _, af := range fwds {
		_ = af.closeAll()
	}
	c.httpClient.CloseIdleConnections()
	return nil
}

type k8sPortForwardStream struct {
	ws           *WSChannelConn
	expectedPort uint16
	hdrStripped0 bool
	hdrStripped1 bool
	readMu       sync.Mutex
	buf          bytes.Buffer
}

func (p *k8sPortForwardStream) Read(b []byte) (int, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	if p.buf.Len() > 0 {
		return p.buf.Read(b)
	}
	for {
		ch, data, err := p.ws.ReadChannel()
		if err != nil {
			return 0, err
		}
		if ch == 0 {
			if !p.hdrStripped0 && len(data) >= 2 && binary.LittleEndian.Uint16(data[:2]) == p.expectedPort {
				p.hdrStripped0 = true
				data = data[2:]
			} else {
				p.hdrStripped0 = true
			}
			if len(data) == 0 {
				continue
			}
			p.buf.Write(data)
			return p.buf.Read(b)
		}
		if ch == 1 {
			if !p.hdrStripped1 && len(data) >= 2 {
				p.hdrStripped1 = true
				data = data[2:]
			}
			if len(data) > 0 {
				return 0, fmt.Errorf("k8s portforward remote error: %s", strings.TrimSpace(string(data)))
			}
		}
	}
}

func (p *k8sPortForwardStream) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := p.ws.WriteChannel(0, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *k8sPortForwardStream) Close() error {
	return p.ws.Close()
}

func formatK8sAge(ts string) string {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(ts))
	if err != nil {
		return "-"
	}
	d := time.Since(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}
