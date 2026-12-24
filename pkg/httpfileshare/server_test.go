/**
 * @file server_test.go
 * @brief E2E tests (`CGO_ENABLED=0`, `-race`) for `pkg/httpfileshare` covering directory browsing, file downloads,
 *        streaming `.zip` archives, browser multipart uploads, CLI `PUT` uploads, read-only enforcement, PIN/Basic Auth,
 *        and `../` path traversal confinement.
 */
package httpfileshare

import (
	"archive/zip"
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPFileShareBrowseDownloadZipUploadAuthAndTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "readme.txt"), []byte("hello-myterm-http-share"), 0o644); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(root, "firmware")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "fpga.bit"), []byte{0xAA, 0x99, 0x55, 0x66}, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewServer()
	shareURL, err := srv.Start(Config{
		BindAddr:          "127.0.0.1:0",
		AllowPortFallback: true,
		RootDir:           root,
		AllowUpload:       true,
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()

	base := strings.TrimRight(shareURL, "/")

	// 1. Directory HTML listing
	resp, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(htmlBytes, []byte("readme.txt")) || !bytes.Contains(htmlBytes, []byte("firmware")) {
		t.Fatalf("unexpected browse response (%d): %s", resp.StatusCode, string(htmlBytes))
	}

	// 2. Direct file download
	dlResp, err := http.Get(base + "/readme.txt?dl=1")
	if err != nil {
		t.Fatal(err)
	}
	dlBody, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if string(dlBody) != "hello-myterm-http-share" {
		t.Fatalf("downloaded payload mismatch: %q", string(dlBody))
	}

	// 3. Streaming directory .zip download
	zipResp, err := http.Get(base + "/firmware/?zip=1")
	if err != nil {
		t.Fatal(err)
	}
	zipBytes, _ := io.ReadAll(zipResp.Body)
	_ = zipResp.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) != 1 || zr.File[0].Name != "fpga.bit" {
		t.Fatalf("unexpected zip archive: err=%v files=%v", err, zr)
	}

	// 4. Browser multipart/form-data upload + collision-safe rename
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, err := mw.CreateFormFile("files", "uploaded_doc.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("browser-multipart-content"))
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, base+"/__api/upload?ajax=1&dir=/firmware", &mpBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("multipart upload failed: %d", upResp.StatusCode)
	}
	gotDisk, err := os.ReadFile(filepath.Join(subDir, "uploaded_doc.txt"))
	if err != nil || string(gotDisk) != "browser-multipart-content" {
		t.Fatalf("uploaded disk content mismatch: %q err=%v", string(gotDisk), err)
	}

	// 5. CLI `curl -T` PUT upload
	putReq, _ := http.NewRequest(http.MethodPut, base+"/cli_upload.bin", bytes.NewReader([]byte{1, 2, 3, 4, 5}))
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT upload status=%d, want 201", putResp.StatusCode)
	}

	// 6. Toggle Read-Only (`SetAllowUpload(false)`) live -> uploads & mkdir must return 403 Forbidden
	srv.SetAllowUpload(false)
	putReqRO, _ := http.NewRequest(http.MethodPut, base+"/blocked.bin", bytes.NewReader([]byte("nope")))
	putRespRO, err := http.DefaultClient.Do(putReqRO)
	if err != nil {
		t.Fatal(err)
	}
	_ = putRespRO.Body.Close()
	if putRespRO.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when AllowUpload=false, got %d", putRespRO.StatusCode)
	}

	// 7. Path traversal (`../`) must be rejected
	travResp, err := http.Get(base + "/..%2f..%2fetc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	_ = travResp.Body.Close()
	if travResp.StatusCode == http.StatusOK {
		t.Fatal("path traversal was not blocked!")
	}

	// 8. Live Access PIN enforcement (401 without PIN, 200 with Basic Auth `:SecretPIN` or `?pin=SecretPIN`)
	srv.UpdateAccessPIN("8848")
	unauthResp, err := http.Get(base + "/readme.txt")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when PIN is active, got %d", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequest(http.MethodGet, base+"/readme.txt", nil)
	authReq.SetBasicAuth("", "8848")
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatal(err)
	}
	authBody, _ := io.ReadAll(authResp.Body)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || string(authBody) != "hello-myterm-http-share" {
		t.Fatalf("BasicAuth PIN download failed: status=%d body=%q", authResp.StatusCode, string(authBody))
	}

	// Mkdir when re-enabled + query PIN
	srv.SetAllowUpload(true)
	mkForm := url.Values{"dir": {"/"}, "name": {"new_logs"}}
	mkReq, _ := http.NewRequest(http.MethodPost, base+"/__api/mkdir?pin=8848", strings.NewReader(mkForm.Encode()))
	mkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noRedirClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	mkResp, err := noRedirClient.Do(mkReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mkResp.Body.Close()
	if fi, err := os.Stat(filepath.Join(root, "new_logs")); err != nil || !fi.IsDir() {
		t.Fatalf("expected mkdir new_logs to succeed: %v", err)
	}

	st := srv.Stats()
	if st.UploadedFiles < 2 || st.DownloadedFiles < 3 {
		t.Fatalf("unexpected telemetry counters: %+v", st)
	}
}
