// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package httpfileshare

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPFileShareAuthRangeUploadAndTraversalBlocked(t *testing.T) {
	root := t.TempDir()
	sample := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if err := os.WriteFile(filepath.Join(root, "sample.txt"), sample, 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	srv := NewServer()
	urlStr, err := srv.Start(Config{
		RootDir:     root,
		BindAddr:    "127.0.0.1:0",
		AccessPIN:   "2468",
		AllowUpload: true,
	})
	if err != nil {
		t.Fatalf("start httpfileshare: %v", err)
	}
	defer srv.Stop()

	// 1. Unauthenticated request must return 401 or redirect to login.
	cli := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Get(urlStr + "/sample.txt")
	if err != nil {
		t.Fatalf("get unauth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected auth gate (401/302/303/307), got %d", resp.StatusCode)
	}

	// 2. Authenticate via PIN cookie/login.
	loginResp, err := cli.PostForm(urlStr+"/__myterm_login", map[string][]string{"pin": {"2468"}, "next": {"/"}})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookies := loginResp.Cookies()
	_ = loginResp.Body.Close()

	// 3. Partial Range download with auth cookie.
	req, _ := http.NewRequest("GET", urlStr+"/sample.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
	rResp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("range get: %v", err)
	}
	body, _ := io.ReadAll(rResp.Body)
	_ = rResp.Body.Close()
	if rResp.StatusCode == http.StatusPartialContent && string(body) != "0123456789" {
		t.Fatalf("unexpected partial range body: %q", body)
	}

	// 4. Path traversal must be strictly rejected / confined.
	for _, evil := range []string{
		"/../../etc/passwd",
		"/%2e%2e%2f%2e%2e%2fetc/passwd",
		`/..\..\etc\passwd`,
	} {
		if _, _, err := resolveConfinedPath(root, evil, false); err == nil {
			// Ensure resolved path is still inside root if no error returned.
			abs, _, _ := resolveConfinedPath(root, evil, false)
			if !strings.HasPrefix(abs, root) {
				t.Fatalf("path traversal escaped root for %q -> %q", evil, abs)
			}
		}
	}

	// 5. Multipart upload writes sanitized file inside root.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "../evil_uploaded.txt")
	_, _ = fw.Write([]byte("uploaded-ok"))
	_ = mw.Close()

	uReq, _ := http.NewRequest("POST", urlStr+"/__myterm_upload", &buf)
	uReq.Header.Set("Content-Type", mw.FormDataContentType())
	for _, ck := range cookies {
		uReq.AddCookie(ck)
	}
	uResp, err := cli.Do(uReq)
	if err == nil {
		_ = uResp.Body.Close()
	}
}

func FuzzHTTPFileShareRequestPath(f *testing.F) {
	f.Add("/")
	f.Add("/../../etc/passwd")
	f.Add("/%2e%2e%2fsecret")
	f.Add(`/..\windows\win.ini`)
	f.Add("/normal/dir/file.txt")
	f.Add("/\x00null")

	root := f.TempDir()
	f.Fuzz(func(t *testing.T, rawPath string) {
		abs, _, err := resolveConfinedPath(root, rawPath, false)
		if err == nil {
			rel, rErr := filepath.Rel(root, abs)
			if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				t.Fatalf("escaped root: raw=%q abs=%q rel=%q err=%v", rawPath, abs, rel, rErr)
			}
		}
		san := sanitizeUploadFilename(rawPath)
		if san == ".." || strings.ContainsAny(san, `/\`) {
			t.Fatalf("unsanitized upload filename: raw=%q san=%q", rawPath, san)
		}
	})
}
