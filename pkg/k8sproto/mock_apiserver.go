// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mock_apiserver.go
 * @brief Authentic in-memory TLS 1.3 Kubernetes v1.31 API Server implementing
 *        Bearer Token authentication, Kubeconfig generation, Nodes (with cordon/uncordon),
 *        Namespaces, Deployments/StatefulSets/DaemonSets (with scale & rollout restart),
 *        Pods (with live /log follow streaming, RFC 6455 WebSocket v5.channel.k8s.io /exec
 *        interactive PTY & VFS filesystem, WebSocket /portforward echo, manifest GET/PUT,
 *        and DELETE), Services, and Cluster Events for deterministic CI & GUI chaos tests.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MockPodFile represents a virtual file or directory inside a MockAPIServer Pod container.
type MockPodFile struct {
	Path    string
	IsDir   bool
	Mode    uint32
	Data    []byte
	ModTime time.Time
}

type mockWorkloadState struct {
	Kind      string
	Namespace string
	Name      string
	Replicas  int
	Image     string
	CreatedAt string
	Restarts  int
}

type mockPodState struct {
	Namespace   string
	Name        string
	Phase       string
	NodeName    string
	PodIP       string
	Containers  []string
	Restarts    int
	CreatedAt   string
	Files       map[string]*MockPodFile
	Logs        []string
	Annotations map[string]string
}

type mockNodeState struct {
	Name          string
	Role          string
	Ready         bool
	Unschedulable bool
	IP            string
	CPU           string
	Memory        string
	CreatedAt     string
}

// MockAPIServer runs a live local TLS 1.3 Kubernetes v1.31 API Server.
type MockAPIServer struct {
	ValidToken string
	CACertPEM  []byte

	mu         sync.Mutex
	namespaces []string
	nodes      map[string]*mockNodeState
	workloads  map[string]*mockWorkloadState // key: kind/ns/name
	pods       map[string]*mockPodState      // key: ns/name
	logSubs    map[uint64]chan string
	nextLogSub uint64
	lastResize [2]int

	ln     net.Listener
	srv    *http.Server
	closed atomic.Bool
}

// NewMockAPIServer starts an in-memory TLS 1.3 Kubernetes v1.31 API Server on 127.0.0.1:0.
func NewMockAPIServer() (*MockAPIServer, error) {
	caPEM, tlsCert, err := generateSelfSignedK8sCert()
	if err != nil {
		return nil, err
	}
	created := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	m := &MockAPIServer{
		ValidToken: "k8s-prod-admin-token-2027",
		CACertPEM:  caPEM,
		namespaces: []string{"default", "kube-system", "production"},
		nodes:      make(map[string]*mockNodeState),
		workloads:  make(map[string]*mockWorkloadState),
		pods:       make(map[string]*mockPodState),
		logSubs:    make(map[uint64]chan string),
	}

	m.nodes["k8s-ctrl-01"] = &mockNodeState{
		Name: "k8s-ctrl-01", Role: "control-plane", Ready: true,
		IP: "10.240.0.10", CPU: "8", Memory: "16Gi", CreatedAt: created,
	}
	m.nodes["k8s-worker-01"] = &mockNodeState{
		Name: "k8s-worker-01", Role: "worker", Ready: true,
		IP: "10.240.0.21", CPU: "16", Memory: "32Gi", CreatedAt: created,
	}
	m.nodes["k8s-worker-02"] = &mockNodeState{
		Name: "k8s-worker-02", Role: "worker", Ready: true,
		IP: "10.240.0.22", CPU: "16", Memory: "32Gi", CreatedAt: created,
	}

	m.workloads["Deployment/default/gateway-api"] = &mockWorkloadState{
		Kind: "Deployment", Namespace: "default", Name: "gateway-api",
		Replicas: 2, Image: "registry.internal/gateway-api:v2.4.0", CreatedAt: created,
	}
	m.workloads["StatefulSet/production/redis-cluster"] = &mockWorkloadState{
		Kind: "StatefulSet", Namespace: "production", Name: "redis-cluster",
		Replicas: 3, Image: "redis:7.4-alpine", CreatedAt: created,
	}
	m.workloads["DaemonSet/kube-system/node-exporter"] = &mockWorkloadState{
		Kind: "DaemonSet", Namespace: "kube-system", Name: "node-exporter",
		Replicas: 3, Image: "prom/node-exporter:v1.8.2", CreatedAt: created,
	}

	m.pods["default/gateway-api-7c9d4-x8k2p"] = newMockPod("default", "gateway-api-7c9d4-x8k2p", "k8s-worker-01", "10.244.1.14", []string{"gateway", "envoy"}, created)
	m.pods["default/gateway-api-7c9d4-m4q9z"] = newMockPod("default", "gateway-api-7c9d4-m4q9z", "k8s-worker-02", "10.244.2.19", []string{"gateway", "envoy"}, created)
	m.pods["production/redis-cluster-0"] = newMockPod("production", "redis-cluster-0", "k8s-worker-01", "10.244.1.31", []string{"redis"}, created)
	m.pods["kube-system/coredns-6f6b679f8f-92abc"] = newMockPod("kube-system", "coredns-6f6b679f8f-92abc", "k8s-ctrl-01", "10.244.0.4", []string{"coredns"}, created)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})
	m.ln = tlsLn

	mux := http.NewServeMux()
	mux.HandleFunc("/", m.handleHTTP)
	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(tlsLn) }()
	return m, nil
}

func newMockPod(ns, name, node, ip string, containers []string, created string) *mockPodState {
	now := time.Now()
	files := make(map[string]*MockPodFile)
	for _, d := range []string{"/", "/app", "/etc", "/tmp", "/var", "/var/log"} {
		files[d] = &MockPodFile{Path: d, IsDir: true, Mode: posixIFDIR | 0o755, ModTime: now}
	}
	files["/etc/hostname"] = &MockPodFile{
		Path: "/etc/hostname", Mode: 0o100644, Data: []byte(name + "\n"), ModTime: now,
	}
	files["/app/config.yaml"] = &MockPodFile{
		Path:    "/app/config.yaml",
		Mode:    0o100644,
		Data:    []byte("server:\n  listen: :8080\n  namespace: " + ns + "\n"),
		ModTime: now,
	}
	return &mockPodState{
		Namespace:   ns,
		Name:        name,
		Phase:       "Running",
		NodeName:    node,
		PodIP:       ip,
		Containers:  containers,
		CreatedAt:   created,
		Files:       files,
		Annotations: map[string]string{"app.kubernetes.io/part-of": "myterm-cloud"},
		Logs: []string{
			fmt.Sprintf("%s [INFO] %s/%s started on %s (%s)", now.Add(-2*time.Minute).UTC().Format(time.RFC3339), ns, name, node, ip),
			fmt.Sprintf("%s [INFO] HTTP/2 & gRPC healthcheck ready on :8080", now.Add(-1*time.Minute).UTC().Format(time.RFC3339)),
		},
	}
}

func (m *MockAPIServer) Addr() string { return m.ln.Addr().String() }
func (m *MockAPIServer) URL() string  { return "https://" + m.ln.Addr().String() }

// KubeconfigYAML generates a multi-context kubeconfig YAML pointing to this MockAPIServer.
func (m *MockAPIServer) KubeconfigYAML() string {
	caB64 := base64.StdEncoding.EncodeToString(m.CACertPEM)
	return strings.Join([]string{
		"apiVersion: v1",
		"kind: Config",
		"current-context: prod-sg-cluster",
		"clusters:",
		"- name: prod-sg",
		"  cluster:",
		"    server: " + m.URL(),
		"    certificate-authority-data: " + caB64,
		"users:",
		"- name: prod-admin",
		"  user:",
		"    token: " + m.ValidToken,
		"contexts:",
		"- name: prod-sg-cluster",
		"  context:",
		"    cluster: prod-sg",
		"    user: prod-admin",
		"    namespace: default",
		"- name: prod-redis-ctx",
		"  context:",
		"    cluster: prod-sg",
		"    user: prod-admin",
		"    namespace: production",
	}, "\n") + "\n"
}

// EmitPodLog appends a live log line to ns/pod and broadcasts it to any active follow stream.
func (m *MockAPIServer) EmitPodLog(ns, pod, line string) {
	tsLine := time.Now().UTC().Format(time.RFC3339) + " " + line
	m.mu.Lock()
	if p := m.pods[ns+"/"+pod]; p != nil {
		p.Logs = append(p.Logs, tsLine)
	}
	for _, ch := range m.logSubs {
		select {
		case ch <- tsLine:
		default:
		}
	}
	m.mu.Unlock()
}

func (m *MockAPIServer) LastPTYResize() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastResize[0], m.lastResize[1]
}

func (m *MockAPIServer) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	m.mu.Lock()
	for id, ch := range m.logSubs {
		close(ch)
		delete(m.logSubs, id)
	}
	m.mu.Unlock()
	_ = m.srv.Close()
	return m.ln.Close()
}

func (m *MockAPIServer) checkAuth(w http.ResponseWriter, r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "Bearer "+m.ValidToken {
		return true
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","message":"Unauthorized: invalid or missing Bearer token","code":401}`))
	return false
}

func (m *MockAPIServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !m.checkAuth(w, r) {
		return
	}
	up := r.URL.Path

	if up == "/version" {
		writeJSONResp(w, map[string]any{
			"major":      "1",
			"minor":      "31",
			"gitVersion": "v1.31.4",
			"platform":   "linux/amd64",
		})
		return
	}

	if up == "/api/v1/namespaces" {
		m.mu.Lock()
		items := make([]map[string]any, 0, len(m.namespaces))
		for _, ns := range m.namespaces {
			items = append(items, map[string]any{
				"metadata": map[string]any{"name": ns},
			})
		}
		m.mu.Unlock()
		writeJSONResp(w, map[string]any{"items": items})
		return
	}

	if up == "/api/v1/nodes" && r.Method == http.MethodGet {
		m.mu.Lock()
		var names []string
		for k := range m.nodes {
			names = append(names, k)
		}
		sort.Strings(names)
		items := make([]map[string]any, 0, len(names))
		for _, k := range names {
			n := m.nodes[k]
			cond := "False"
			if n.Ready {
				cond = "True"
			}
			items = append(items, map[string]any{
				"metadata": map[string]any{
					"name":              n.Name,
					"creationTimestamp": n.CreatedAt,
					"labels": map[string]string{
						"node-role.kubernetes.io/" + n.Role: "",
					},
				},
				"spec": map[string]any{
					"unschedulable": n.Unschedulable,
				},
				"status": map[string]any{
					"capacity": map[string]string{"cpu": n.CPU, "memory": n.Memory},
					"conditions": []map[string]string{
						{"type": "Ready", "status": cond},
					},
					"addresses": []map[string]string{
						{"type": "InternalIP", "address": n.IP},
					},
					"nodeInfo": map[string]string{
						"kubeletVersion": "v1.31.4",
						"osImage":        "Debian GNU/Linux 12 (bookworm)",
						"architecture":   "amd64",
					},
				},
			})
		}
		m.mu.Unlock()
		writeJSONResp(w, map[string]any{"items": items})
		return
	}

	if strings.HasPrefix(up, "/api/v1/nodes/") && r.Method == http.MethodPatch {
		nodeName := strings.TrimPrefix(up, "/api/v1/nodes/")
		var patch struct {
			Spec struct {
				Unschedulable *bool `json:"unschedulable"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&patch)
		m.mu.Lock()
		n := m.nodes[nodeName]
		if n != nil && patch.Spec.Unschedulable != nil {
			n.Unschedulable = *patch.Spec.Unschedulable
		}
		m.mu.Unlock()
		if n == nil {
			http.NotFound(w, r)
			return
		}
		writeJSONResp(w, map[string]any{"status": "OK"})
		return
	}

	// Workloads: /apis/apps/v1/[namespaces/{ns}/]{deployments|statefulsets|daemonsets}[/{name}[/scale]]
	if strings.HasPrefix(up, "/apis/apps/v1/") {
		m.handleAppsV1(w, r)
		return
	}

	// Pods across all namespaces or single namespace
	if up == "/api/v1/pods" && r.Method == http.MethodGet {
		m.writePodList(w, "")
		return
	}
	if up == "/api/v1/services" && r.Method == http.MethodGet {
		m.writeServices(w, "")
		return
	}
	if up == "/api/v1/events" && r.Method == http.MethodGet {
		m.writeEvents(w, "")
		return
	}

	if strings.HasPrefix(up, "/api/v1/namespaces/") {
		rest := strings.TrimPrefix(up, "/api/v1/namespaces/")
		segs := strings.Split(rest, "/")
		if len(segs) >= 2 {
			ns := segs[0]
			resType := segs[1]
			switch resType {
			case "services":
				m.writeServices(w, ns)
				return
			case "events":
				m.writeEvents(w, ns)
				return
			case "pods":
				if len(segs) == 2 && r.Method == http.MethodGet {
					m.writePodList(w, ns)
					return
				}
				if len(segs) == 3 {
					podName := segs[2]
					m.handleSinglePodREST(w, r, ns, podName)
					return
				}
				if len(segs) == 4 {
					podName, sub := segs[2], segs[3]
					switch sub {
					case "log":
						m.handlePodLogStream(w, r, ns, podName)
						return
					case "exec":
						m.handlePodExecWS(w, r, ns, podName)
						return
					case "portforward":
						m.handlePodPortForwardWS(w, r, ns, podName)
						return
					}
				}
			}
		}
	}

	http.NotFound(w, r)
}

func (m *MockAPIServer) handleAppsV1(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/apis/apps/v1/")
	segs := strings.Split(rest, "/")

	pluralToKind := func(p string) string {
		switch p {
		case "deployments":
			return "Deployment"
		case "statefulsets":
			return "StatefulSet"
		case "daemonsets":
			return "DaemonSet"
		default:
			return ""
		}
	}

	if len(segs) == 1 && r.Method == http.MethodGet {
		kd := pluralToKind(segs[0])
		m.writeWorkloads(w, kd, "")
		return
	}
	if len(segs) >= 3 && segs[0] == "namespaces" {
		ns := segs[1]
		kd := pluralToKind(segs[2])
		if kd == "" {
			http.NotFound(w, r)
			return
		}
		if len(segs) == 3 && r.Method == http.MethodGet {
			m.writeWorkloads(w, kd, ns)
			return
		}
		if len(segs) == 4 && r.Method == http.MethodPatch {
			// Rollout restart
			name := segs[3]
			m.mu.Lock()
			wl := m.workloads[kd+"/"+ns+"/"+name]
			if wl != nil {
				wl.Restarts++
			}
			m.mu.Unlock()
			if wl == nil {
				http.NotFound(w, r)
				return
			}
			writeJSONResp(w, map[string]any{"status": "Restarted"})
			return
		}
		if len(segs) == 5 && segs[4] == "scale" && r.Method == http.MethodPatch {
			name := segs[3]
			var patch struct {
				Spec struct {
					Replicas int `json:"replicas"`
				} `json:"spec"`
			}
			_ = json.NewDecoder(r.Body).Decode(&patch)
			m.mu.Lock()
			wl := m.workloads[kd+"/"+ns+"/"+name]
			if wl != nil {
				wl.Replicas = patch.Spec.Replicas
			}
			m.mu.Unlock()
			if wl == nil {
				http.NotFound(w, r)
				return
			}
			writeJSONResp(w, map[string]any{"spec": map[string]any{"replicas": patch.Spec.Replicas}})
			return
		}
	}
	http.NotFound(w, r)
}

func (m *MockAPIServer) writeWorkloads(w http.ResponseWriter, kind, ns string) {
	m.mu.Lock()
	var items []map[string]any
	for _, wl := range m.workloads {
		if wl.Kind != kind || (ns != "" && wl.Namespace != ns) {
			continue
		}
		rep := wl.Replicas
		items = append(items, map[string]any{
			"metadata": map[string]any{
				"name":              wl.Name,
				"namespace":         wl.Namespace,
				"creationTimestamp": wl.CreatedAt,
			},
			"spec": map[string]any{
				"replicas": rep,
				"template": map[string]any{
					"spec": map[string]any{
						"containers": []map[string]string{{"image": wl.Image}},
					},
				},
			},
			"status": map[string]any{
				"readyReplicas":          rep,
				"updatedReplicas":        rep,
				"desiredNumberScheduled": rep,
				"numberReady":            rep,
			},
		})
	}
	m.mu.Unlock()
	writeJSONResp(w, map[string]any{"items": items})
}

func (m *MockAPIServer) writePodList(w http.ResponseWriter, ns string) {
	m.mu.Lock()
	var keys []string
	for k := range m.pods {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var items []map[string]any
	for _, k := range keys {
		p := m.pods[k]
		if ns != "" && p.Namespace != ns {
			continue
		}
		items = append(items, formatPodJSON(p))
	}
	m.mu.Unlock()
	writeJSONResp(w, map[string]any{"items": items})
}

func formatPodJSON(p *mockPodState) map[string]any {
	cs := make([]map[string]any, 0, len(p.Containers))
	cStatuses := make([]map[string]any, 0, len(p.Containers))
	for _, cn := range p.Containers {
		cs = append(cs, map[string]any{"name": cn, "image": cn + ":latest"})
		cStatuses = append(cStatuses, map[string]any{
			"name":         cn,
			"ready":        p.Phase == "Running",
			"restartCount": p.Restarts,
		})
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":              p.Name,
			"namespace":         p.Namespace,
			"creationTimestamp": p.CreatedAt,
			"annotations":       p.Annotations,
		},
		"spec": map[string]any{
			"nodeName":   p.NodeName,
			"containers": cs,
		},
		"status": map[string]any{
			"phase":             p.Phase,
			"podIP":             p.PodIP,
			"containerStatuses": cStatuses,
		},
	}
}

func (m *MockAPIServer) handleSinglePodREST(w http.ResponseWriter, r *http.Request, ns, name string) {
	key := ns + "/" + name
	switch r.Method {
	case http.MethodGet:
		m.mu.Lock()
		p := m.pods[key]
		var obj map[string]any
		if p != nil {
			obj = formatPodJSON(p)
		}
		m.mu.Unlock()
		if obj == nil {
			http.NotFound(w, r)
			return
		}
		writeJSONResp(w, obj)

	case http.MethodPut:
		var incoming struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"invalid JSON manifest"}`))
			return
		}
		m.mu.Lock()
		p := m.pods[key]
		if p == nil {
			p = newMockPod(ns, name, "k8s-worker-01", "10.244.1.99", []string{"app"}, time.Now().UTC().Format(time.RFC3339))
			m.pods[key] = p
		}
		if incoming.Metadata.Annotations != nil {
			p.Annotations = incoming.Metadata.Annotations
		}
		obj := formatPodJSON(p)
		m.mu.Unlock()
		writeJSONResp(w, obj)

	case http.MethodDelete:
		m.mu.Lock()
		_, ok := m.pods[key]
		delete(m.pods, key)
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSONResp(w, map[string]any{"status": "Success"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (m *MockAPIServer) writeServices(w http.ResponseWriter, ns string) {
	all := []map[string]any{
		{
			"metadata": map[string]any{"name": "gateway-svc", "namespace": "default", "creationTimestamp": time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)},
			"spec": map[string]any{
				"type":      "LoadBalancer",
				"clusterIP": "10.96.14.20",
				"ports":     []map[string]any{{"port": 443, "nodePort": 30443, "protocol": "TCP"}},
			},
			"status": map[string]any{
				"loadBalancer": map[string]any{
					"ingress": []map[string]string{{"ip": "203.0.113.45"}},
				},
			},
		},
		{
			"metadata": map[string]any{"name": "redis-headless", "namespace": "production", "creationTimestamp": time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)},
			"spec": map[string]any{
				"type":      "ClusterIP",
				"clusterIP": "None",
				"ports":     []map[string]any{{"port": 6379, "protocol": "TCP"}},
			},
		},
	}
	var filtered []map[string]any
	for _, sv := range all {
		meta := sv["metadata"].(map[string]any)
		if ns == "" || meta["namespace"] == ns {
			filtered = append(filtered, sv)
		}
	}
	writeJSONResp(w, map[string]any{"items": filtered})
}

func (m *MockAPIServer) writeEvents(w http.ResponseWriter, ns string) {
	all := []map[string]any{
		{
			"metadata":       map[string]any{"namespace": "default"},
			"involvedObject": map[string]any{"kind": "Deployment", "name": "gateway-api"},
			"type":           "Normal",
			"reason":         "ScalingReplicaSet",
			"message":        "Scaled up replica set gateway-api-7c9d4 to 2",
			"count":          1,
			"lastTimestamp":  "2m",
		},
		{
			"metadata":       map[string]any{"namespace": "production"},
			"involvedObject": map[string]any{"kind": "Pod", "name": "redis-cluster-0"},
			"type":           "Warning",
			"reason":         "BackOff",
			"message":        "Readiness probe transient latency 140ms",
			"count":          2,
			"lastTimestamp":  "1m",
		},
	}
	var filtered []map[string]any
	for _, ev := range all {
		meta := ev["metadata"].(map[string]any)
		if ns == "" || meta["namespace"] == ns {
			filtered = append(filtered, ev)
		}
	}
	writeJSONResp(w, map[string]any{"items": filtered})
}

func (m *MockAPIServer) handlePodLogStream(w http.ResponseWriter, r *http.Request, ns, podName string) {
	m.mu.Lock()
	p := m.pods[ns+"/"+podName]
	if p == nil {
		m.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	hist := append([]string(nil), p.Logs...)
	follow := r.URL.Query().Get("follow") == "true"
	var subID uint64
	var ch chan string
	if follow {
		m.nextLogSub++
		subID = m.nextLogSub
		ch = make(chan string, 32)
		m.logSubs[subID] = ch
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	flusher, _ := w.(http.Flusher)
	for _, ln := range hist {
		_, _ = fmt.Fprintln(w, ln)
	}
	if flusher != nil {
		flusher.Flush()
	}
	if !follow {
		return
	}
	defer func() {
		m.mu.Lock()
		if existing, ok := m.logSubs[subID]; ok {
			delete(m.logSubs, subID)
			close(existing)
		}
		m.mu.Unlock()
	}()
	for {
		select {
		case <-r.Context().Done():
			return
		case ln, ok := <-ch:
			if !ok {
				return
			}
			_, _ = fmt.Fprintln(w, ln)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (m *MockAPIServer) handlePodExecWS(w http.ResponseWriter, r *http.Request, ns, podName string) {
	m.mu.Lock()
	p := m.pods[ns+"/"+podName]
	m.mu.Unlock()
	if p == nil {
		http.NotFound(w, r)
		return
	}
	ws, err := UpgradeServerWSChannel(w, r, "v5.channel.k8s.io")
	if err != nil {
		return
	}
	defer ws.Close()

	cmds := r.URL.Query()["command"]
	isTTY := r.URL.Query().Get("tty") == "true"

	// Non-TTY one-shot `/bin/sh -c <script>` execution
	if !isTTY && len(cmds) >= 3 && cmds[1] == "-c" {
		out := m.evalPodShell(p, cmds[2])
		if len(out) > 0 {
			_ = ws.WriteChannel(k8sChanStdout, out)
		}
		_ = ws.WriteChannel(k8sChanError, []byte(`{"status":"Success"}`))
		return
	}

	// Non-TTY streaming `/bin/sh` stdin session (used by streaming PodVFSOpenWriter)
	if !isTTY {
		var lineBuf bytes.Buffer
		for {
			ch, data, rErr := ws.ReadChannel()
			if rErr != nil {
				return
			}
			if ch != k8sChanStdin {
				continue
			}
			for _, b := range data {
				if b == '\n' {
					cmdLine := strings.TrimSpace(lineBuf.String())
					lineBuf.Reset()
					if cmdLine == "exit" {
						_ = ws.WriteChannel(k8sChanError, []byte(`{"status":"Success"}`))
						return
					}
					if cmdLine != "" {
						out := m.evalPodShell(p, cmdLine)
						if len(out) > 0 {
							_ = ws.WriteChannel(k8sChanStdout, out)
						}
					}
				} else if b != '\r' {
					lineBuf.WriteByte(b)
				}
			}
		}
	}

	// Interactive PTY shell inside Pod container
	_ = ws.WriteChannel(k8sChanStdout, []byte(fmt.Sprintf("Connected to %s/%s (%s)\r\nroot@%s:/# ", ns, podName, p.PodIP, podName)))
	var lineBuf bytes.Buffer
	for {
		ch, data, rErr := ws.ReadChannel()
		if rErr != nil {
			return
		}
		switch ch {
		case k8sChanResize:
			var sz struct {
				Width  int `json:"Width"`
				Height int `json:"Height"`
			}
			if json.Unmarshal(data, &sz) == nil {
				m.mu.Lock()
				m.lastResize = [2]int{sz.Width, sz.Height}
				m.mu.Unlock()
			}
		case k8sChanStdin:
			for _, b := range data {
				if b == '\r' || b == '\n' {
					cmdLine := strings.TrimSpace(lineBuf.String())
					lineBuf.Reset()
					_ = ws.WriteChannel(k8sChanStdout, []byte("\r\n"))
					if cmdLine == "exit" {
						_ = ws.WriteChannel(k8sChanError, []byte(`{"status":"Success"}`))
						return
					}
					if cmdLine != "" {
						out := m.evalPodShell(p, cmdLine)
						if len(out) > 0 {
							_ = ws.WriteChannel(k8sChanStdout, bytes.ReplaceAll(out, []byte("\n"), []byte("\r\n")))
						}
					}
					_ = ws.WriteChannel(k8sChanStdout, []byte("root@"+podName+":/# "))
				} else {
					lineBuf.WriteByte(b)
					_ = ws.WriteChannel(k8sChanStdout, []byte{b})
				}
			}
		}
	}
}

func (m *MockAPIServer) evalPodShell(p *mockPodState, rawCmd string) []byte {
	cmd := strings.TrimSpace(rawCmd)
	// Support `{ <inner>; } && echo <OK> || echo <ERR>` sentinel wrappers
	if strings.HasPrefix(cmd, "{ ") && strings.Contains(cmd, "; } && echo ") && strings.Contains(cmd, " || echo ") {
		endBrace := strings.Index(cmd, "; } && echo ")
		inner := strings.TrimSpace(cmd[2:endBrace])
		rest := cmd[endBrace+len("; } && echo "):]
		parts := strings.SplitN(rest, " || echo ", 2)
		okTok := strings.TrimSpace(parts[0])
		errTok := strings.TrimSpace(parts[1])
		res := m.evalPodShell(p, inner)
		lower := strings.ToLower(string(res))
		if strings.Contains(lower, "permission denied") || strings.Contains(lower, "no space left") || strings.Contains(lower, "error") {
			return append(res, []byte(errTok+"\n")...)
		}
		return append(res, []byte(okTok+"\n")...)
	}
	if strings.HasPrefix(cmd, "echo ") {
		return []byte(strings.Trim(strings.TrimPrefix(cmd, "echo "), "'\"") + "\n")
	}
	if cmd == "hostname" {
		return []byte(p.Name + "\n")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.HasPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ") {
		rest := strings.TrimPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ")
		target := cleanContainerPath(unquotePodArg(strings.TrimSuffix(rest, " 2>&1")))
		f := p.Files[target]
		if f == nil {
			return []byte("stat: No such file or directory\n")
		}
		return []byte(fmt.Sprintf("%x|%d|%d|root|root\n", f.Mode, len(f.Data), f.ModTime.Unix()))
	}

	if strings.HasPrefix(cmd, "cd ") && strings.Contains(cmd, "stat -c '%f|%s|%Y|%U|%G|%n'") {
		endIdx := strings.Index(cmd[3:], " 2>&1")
		dir := "/"
		if endIdx > 0 {
			dir = cleanContainerPath(unquotePodArg(cmd[3 : 3+endIdx]))
		}
		df := p.Files[dir]
		if df == nil || !df.IsDir {
			return []byte("can't cd to " + dir + ": No such file or directory\n")
		}
		var lines []string
		for fp, f := range p.Files {
			if fp == "/" || fp == dir {
				continue
			}
			if path.Dir(fp) == dir {
				lines = append(lines, fmt.Sprintf("%x|%d|%d|root|root|%s", f.Mode, len(f.Data), f.ModTime.Unix(), path.Base(fp)))
			}
		}
		sort.Strings(lines)
		if len(lines) == 0 {
			return nil
		}
		return []byte(strings.Join(lines, "\n") + "\n")
	}

	if strings.HasPrefix(cmd, "cat ") {
		target := cleanContainerPath(unquotePodArg(strings.TrimPrefix(cmd, "cat ")))
		if f := p.Files[target]; f != nil && !f.IsDir {
			return append([]byte(nil), f.Data...)
		}
		return []byte("No such file or directory\n")
	}

	if strings.HasPrefix(cmd, "tail -c +") {
		toks := splitPodQuoted(strings.TrimPrefix(cmd, "tail -c +"))
		if len(toks) >= 2 {
			off1, _ := strconv.Atoi(toks[0])
			target := cleanContainerPath(toks[1])
			if f := p.Files[target]; f != nil && !f.IsDir {
				off := off1 - 1
				if off < 0 {
					off = 0
				}
				if off >= len(f.Data) {
					return nil
				}
				return append([]byte(nil), f.Data[off:]...)
			}
		}
		return []byte("No such file or directory\n")
	}

	if strings.HasPrefix(cmd, "mkdir -p ") && strings.Contains(cmd, ": > ") {
		parts := strings.SplitN(cmd, "&& : > ", 2)
		target := cleanContainerPath(unquotePodArg(strings.TrimSpace(parts[1])))
		ensurePodDirsLocked(p, path.Dir(target))
		p.Files[target] = &MockPodFile{
			Path: target, Mode: 0o100644, Data: nil, ModTime: time.Now(),
		}
		return nil
	}

	if strings.HasPrefix(cmd, "mkdir -p ") {
		rest := strings.TrimPrefix(cmd, "mkdir -p ")
		if idx := strings.Index(rest, " &&"); idx > 0 {
			rest = rest[:idx]
		}
		target := cleanContainerPath(unquotePodArg(rest))
		ensurePodDirsLocked(p, target)
		return nil
	}

	if strings.HasPrefix(cmd, "printf '%s' '") && strings.Contains(cmd, "| base64 -d >> ") {
		rest := strings.TrimPrefix(cmd, "printf '%s' '")
		qIdx := strings.IndexByte(rest, '\'')
		if qIdx >= 0 {
			b64 := rest[:qIdx]
			after := rest[qIdx+1:]
			if idx := strings.Index(after, ">> "); idx >= 0 {
				target := cleanContainerPath(unquotePodArg(strings.TrimSpace(after[idx+3:])))
				dec, _ := base64.StdEncoding.DecodeString(b64)
				f := p.Files[target]
				if f == nil {
					f = &MockPodFile{Path: target, Mode: 0o100644, ModTime: time.Now()}
					p.Files[target] = f
				}
				f.Data = append(f.Data, dec...)
				f.ModTime = time.Now()
			}
		}
		return nil
	}

	if strings.HasPrefix(cmd, "mv -f ") {
		toks := splitPodQuoted(strings.TrimPrefix(cmd, "mv -f "))
		if len(toks) >= 2 {
			oldP, newP := cleanContainerPath(toks[0]), cleanContainerPath(toks[1])
			if f := p.Files[oldP]; f != nil {
				delete(p.Files, oldP)
				cp := *f
				cp.Path = newP
				p.Files[newP] = &cp
			}
		}
		return nil
	}

	if strings.HasPrefix(cmd, "rm ") {
		toks := splitPodQuoted(strings.TrimPrefix(cmd, "rm "))
		if len(toks) > 0 {
			target := cleanContainerPath(toks[len(toks)-1])
			for fp := range p.Files {
				if fp == target || strings.HasPrefix(fp, target+"/") {
					delete(p.Files, fp)
				}
			}
		}
		return nil
	}

	if strings.HasPrefix(cmd, "chmod ") {
		toks := splitPodQuoted(strings.TrimPrefix(cmd, "chmod "))
		if len(toks) >= 2 {
			permVal, pErr := strconv.ParseUint(toks[0], 8, 32)
			target := cleanContainerPath(toks[1])
			f := p.Files[target]
			if f == nil {
				return []byte("chmod: No such file or directory\n")
			}
			if pErr == nil {
				f.Mode = (f.Mode &^ 0o777) | uint32(permVal)
			}
		}
		return nil
	}
	return []byte("ok: " + cmd + "\n")
}

func ensurePodDirsLocked(p *mockPodState, dir string) {
	cur := cleanContainerPath(dir)
	for cur != "/" && cur != "." {
		if _, ok := p.Files[cur]; !ok {
			p.Files[cur] = &MockPodFile{Path: cur, IsDir: true, Mode: posixIFDIR | 0o755, ModTime: time.Now()}
		}
		cur = path.Dir(cur)
	}
}

func (m *MockAPIServer) handlePodPortForwardWS(w http.ResponseWriter, r *http.Request, ns, podName string) {
	m.mu.Lock()
	p := m.pods[ns+"/"+podName]
	m.mu.Unlock()
	if p == nil {
		http.NotFound(w, r)
		return
	}
	port, _ := strconv.Atoi(r.URL.Query().Get("ports"))
	if port <= 0 {
		port = 8080
	}
	ws, err := UpgradeServerWSChannel(w, r, "v4.channel.k8s.io")
	if err != nil {
		return
	}
	defer ws.Close()

	// Send 2-byte LE port header on channel 0 (data) and channel 1 (error)
	var ph [2]byte
	binary.LittleEndian.PutUint16(ph[:], uint16(port))
	_ = ws.WriteChannel(0, ph[:])
	_ = ws.WriteChannel(1, ph[:])

	// Echo / HTTP simulated Pod port responder
	for {
		ch, data, rErr := ws.ReadChannel()
		if rErr != nil {
			return
		}
		if ch == 0 && len(data) > 0 {
			resp := append([]byte("K8S-POD-ECHO("+podName+"):"), data...)
			_ = ws.WriteChannel(0, resp)
		}
	}
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func unquotePodArg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "'\"'\"'", "'")
	}
	return strings.Trim(s, "\"'")
}

func splitPodQuoted(s string) []string {
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Split(bufio.ScanWords)
	var out []string
	for sc.Scan() {
		out = append(out, unquotePodArg(sc.Text()))
	}
	return out
}

func generateSelfSignedK8sCert() ([]byte, tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20270101),
		Subject: pkix.Name{
			CommonName:   "k8s-mock-apiserver",
			Organization: []string{"myterm-test"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "kubernetes.default.svc"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	return certPEM, pair, err
}
