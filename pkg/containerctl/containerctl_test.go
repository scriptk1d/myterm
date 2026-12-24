package containerctl_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/containerctl"
)

func TestUnixSocketDockerAndPodmanSudoEscalationAndLocalTarImportExport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	tmpDir := t.TempDir()
	podmanSock := filepath.Join(tmpDir, "podman.sock")

	var (
		mu             sync.Mutex
		paused         bool
		renamedTo      = "edge-podman-api"
		committedImage string
		importedBytes  []byte
		importedRepo   string
	)

	// Build a real tar archive served by GET /containers/{id}/export
	var tarPayload bytes.Buffer
	tw := tar.NewWriter(&tarPayload)
	content := []byte("AFDX_CONTAINER_ROOTFS_SNAPSHOT=OK\n")
	_ = tw.WriteHeader(&tar.Header{Name: "etc/afdx.conf", Mode: 0644, Size: int64(len(content))})
	_, _ = tw.Write(content)
	_ = tw.Close()
	expectedExportTar := tarPayload.Bytes()

	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Version":"5.2.3","ApiVersion":"1.45","Components":[{"Name":"Podman Engine"}]}`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nm := renamedTo
		isPaused := paused
		mu.Unlock()
		st := "running"
		if isPaused {
			st = "paused"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `[{"Id":"9876543210abcdef","Names":["/%s"],"Image":"quay.io/podman/stable:latest","PodName":"afdx-pod","State":%q,"Status":"Up 2 hours","Ports":[{"IP":"0.0.0.0","PrivatePort":8080,"PublicPort":18080,"Type":"tcp"}]}]`, nm, st)
	})
	mux.HandleFunc("/containers/", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/pause"):
			mu.Lock()
			paused = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(p, "/unpause"):
			mu.Lock()
			paused = false
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(p, "/rename"):
			mu.Lock()
			renamedTo = r.URL.Query().Get("name")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(p, "/json"):
			_, _ = w.Write([]byte(`{"Id":"9876543210abcdef","Config":{"Image":"quay.io/podman/stable:latest","Env":["PODMAN_POD=afdx-pod","TZ=Asia/Singapore"]},"Mounts":[{"Source":"/data","Destination":"/var/lib/data"}]}`))
		case strings.HasSuffix(p, "/stats"):
			_, _ = w.Write([]byte(`{"cpu_stats":{"cpu_usage":{"total_usage":250000000},"system_cpu_usage":10000000000,"online_cpus":4},"precpu_stats":{"cpu_usage":{"total_usage":150000000},"system_cpu_usage":9000000000},"memory_stats":{"usage":67108864,"limit":1073741824},"pids_stats":{"current":12},"networks":{"eth0":{"rx_bytes":16384,"tx_bytes":8192}}}`))
		case strings.HasSuffix(p, "/logs"):
			// Multiplexed 8-byte Docker/Podman stdcopy log frame!
			msg := []byte("Podman container ready on :8080\n")
			hdr := []byte{1, 0, 0, 0, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(hdr[4:8], uint32(len(msg)))
			_, _ = w.Write(append(hdr, msg...))
		case strings.HasSuffix(p, "/export"):
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(expectedExportTar)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("/commit", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		committedImage = r.URL.Query().Get("repo") + ":" + r.URL.Query().Get("tag")
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"sha256:committed123"}`))
	})
	mux.HandleFunc("/images/create", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		importedBytes = b
		importedRepo = r.URL.Query().Get("repo") + ":" + r.URL.Query().Get("tag")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"sha256:imported456"}`))
	})

	ln, err := net.Listen("unix", podmanSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 1. Simulate EACCES Permission Denied when UseSudo == false!
	deniedClient := containerctl.NewClient(containerctl.ClientOptions{
		PreferredRuntime: containerctl.RuntimeDocker,
		CustomSocketPath: "/var/run/docker.sock",
		UseSudo:          false,
		DialUnix: func(_ context.Context, sock string) (net.Conn, error) {
			return nil, fmt.Errorf("dial unix %s: connect: permission denied", sock)
		},
	})
	_, _, err = deniedClient.ListContainers(ctx)
	permErr, isPerm := containerctl.AsPermissionDenied(err)
	if !isPerm || permErr.SocketPath != "/var/run/docker.sock" {
		t.Fatalf("expected *PermissionDeniedError on /var/run/docker.sock, got %v", err)
	}

	// 2. Connect directly over Unix Domain Socket to Podman Engine!
	client := containerctl.NewClient(containerctl.ClientOptions{
		PreferredRuntime: containerctl.RuntimeAuto,
		CustomSocketPath: podmanSock,
		DialUnix: func(dCtx context.Context, sock string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dCtx, "unix", sock)
		},
	})

	ep, ctrs, err := client.ListContainers(ctx)
	if err != nil {
		t.Fatalf("ListContainers over Unix socket failed: %v", err)
	}
	if !ep.ViaSocket || ep.Kind != containerctl.RuntimePodman || len(ctrs) != 1 || ctrs[0].PodName != "afdx-pod" {
		t.Fatalf("unexpected Podman Unix socket discovery: ep=%+v ctrs=%+v", ep, ctrs)
	}

	// 3. Test Pause, Unpause, Rename, Commit, Demuxed Logs, Inspect, and Stats over Unix Socket!
	ctr := ctrs[0]
	if err := client.PerformAction(ctx, ep, ctr, "pause"); err != nil {
		t.Fatalf("pause failed: %v", err)
	}
	_, afterPause, _ := client.ListContainers(ctx)
	if !afterPause[0].Paused {
		t.Fatal("expected container Paused=true after pause")
	}
	if err := client.PerformAction(ctx, ep, ctr, "unpause"); err != nil {
		t.Fatalf("unpause failed: %v", err)
	}
	if err := client.RenameContainer(ctx, ep, ctr, "podman-renamed-gw"); err != nil {
		t.Fatalf("rename failed: %v", err)
	}
	imgRef, err := client.CommitContainer(ctx, ep, afterPause[0], "local/afdx-snap:v1")
	if err != nil || imgRef != "local/afdx-snap:v1" || committedImage != "local/afdx-snap:v1" {
		t.Fatalf("commit failed: img=%q err=%v", imgRef, err)
	}
	logs, err := client.FetchLogs(ctx, ep, ctr, 50)
	if err != nil || logs != "Podman container ready on :8080\n" {
		t.Fatalf("expected demuxed stdcopy log, got %q (err=%v)", logs, err)
	}
	insp, err := client.InspectContainer(ctx, ep, ctr)
	if err != nil || !strings.Contains(insp, "PODMAN_POD=afdx-pod") || !strings.Contains(insp, "/data -> /var/lib/data") {
		t.Fatalf("unexpected inspect output: %s (err=%v)", insp, err)
	}
	stats, err := client.FetchStats(ctx, ep, ctr)
	if err != nil || stats.PIDs != 12 || stats.MemUsed != 67108864 {
		t.Fatalf("unexpected stats output: %+v (err=%v)", stats, err)
	}

	// 4. Test Direct Export Container to Local `.tar` & Direct Import from Local `.tar`!
	exportPath := filepath.Join(tmpDir, "exported_container.tar")
	nOut, err := client.ExportContainerToLocalTar(ctx, ep, ctr, exportPath, nil)
	if err != nil || int(nOut) != len(expectedExportTar) {
		t.Fatalf("ExportContainerToLocalTar failed: bytes=%d want=%d err=%v", nOut, len(expectedExportTar), err)
	}
	gotDiskTar, _ := os.ReadFile(exportPath)
	if !bytes.Equal(gotDiskTar, expectedExportTar) {
		t.Fatal("exported container tar mismatch")
	}

	impSummary, err := client.ImportFromLocalTar(ctx, ep, exportPath, "import", "imported/afdx-edge:v2", nil)
	if err != nil {
		t.Fatalf("ImportFromLocalTar failed: %v", err)
	}
	mu.Lock()
	gotImpRepo := importedRepo
	gotImpBytes := append([]byte(nil), importedBytes...)
	mu.Unlock()
	if gotImpRepo != "imported/afdx-edge:v2" || !bytes.Equal(gotImpBytes, expectedExportTar) {
		t.Fatalf("imported tar mismatch: repo=%q summary=%q len=%d", gotImpRepo, impSummary, len(gotImpBytes))
	}
}
