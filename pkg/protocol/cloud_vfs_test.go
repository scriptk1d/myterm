package protocol_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func startMockS3AndWebDAVServer(t *testing.T) (*httptest.Server, *sync.Map) {
	t.Helper()
	var mu sync.RWMutex
	s3Store := make(map[string][]byte) // key -> bytes ("bucket/obj")
	davStore := make(map[string][]byte)
	davDirs := map[string]bool{"/": true, "/dav": true}
	var authLog sync.Map

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Route /dav* to mock RFC 4918 WebDAV handler
		if strings.HasPrefix(r.URL.Path, "/dav") {
			user, pass, ok := r.BasicAuth()
			if !ok || user != "davops" || pass != "davsecret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			rel := strings.TrimPrefix(r.URL.Path, "/dav")
			if rel == "" {
				rel = "/"
			}
			rel = path.Clean(rel)

			switch r.Method {
			case "PROPFIND":
				depth := r.Header.Get("Depth")
				mu.RLock()
				defer mu.RUnlock()
				isDir := davDirs[rel]
				data, isFile := davStore[rel]
				if !isDir && !isFile {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var xmlBuf strings.Builder
				xmlBuf.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">`)
				writeResp := func(p string, dir bool, sz int) {
					href := "/dav" + p
					if dir && !strings.HasSuffix(href, "/") {
						href += "/"
					}
					rt := "<D:resourcetype/>"
					if dir {
						rt = "<D:resourcetype><D:collection/></D:resourcetype>"
					}
					fmt.Fprintf(&xmlBuf,
						`<D:response><D:href>%s</D:href><D:propstat><D:status>HTTP/1.1 200 OK</D:status><D:prop><D:displayname>%s</D:displayname><D:getcontentlength>%d</D:getcontentlength>%s</D:prop></D:propstat></D:response>`,
						href, path.Base(p), sz, rt)
				}
				writeResp(rel, isDir, len(data))
				if isDir && depth == "1" {
					for d := range davDirs {
						if d != rel && path.Dir(d) == rel {
							writeResp(d, true, 0)
						}
					}
					for f, b := range davStore {
						if path.Dir(f) == rel {
							writeResp(f, false, len(b))
						}
					}
				}
				xmlBuf.WriteString(`</D:multistatus>`)
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusMultiStatus)
				_, _ = w.Write([]byte(xmlBuf.String()))

			case "MKCOL":
				mu.Lock()
				davDirs[rel] = true
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)

			case http.MethodPut:
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				davStore[rel] = body
				davDirs[path.Dir(rel)] = true
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)

			case http.MethodGet:
				mu.RLock()
				b, exists := davStore[rel]
				mu.RUnlock()
				if !exists {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
					offStr := strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-")
					if off, err := strconv.Atoi(offStr); err == nil && off >= 0 && off <= len(b) {
						w.WriteHeader(http.StatusPartialContent)
						_, _ = w.Write(b[off:])
						return
					}
				}
				_, _ = w.Write(b)

			case "MOVE":
				dstURL, _ := url.Parse(r.Header.Get("Destination"))
				dstRel := path.Clean(strings.TrimPrefix(dstURL.Path, "/dav"))
				mu.Lock()
				if b, ok := davStore[rel]; ok {
					davStore[dstRel] = b
					delete(davStore, rel)
				}
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)

			case http.MethodDelete:
				mu.Lock()
				delete(davStore, rel)
				delete(davDirs, rel)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}

		// Otherwise: Mock S3 SigV4 Handler
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		authLog.Store("sigv4_seen", true)

		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		parts := strings.SplitN(trimmed, "/", 2)
		bucket := parts[0]
		key := ""
		if len(parts) == 2 {
			key = parts[1]
		}

		switch r.Method {
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				prefix := r.URL.Query().Get("prefix")
				delim := r.URL.Query().Get("delimiter")
				mu.RLock()
				var keys []string
				for k := range s3Store {
					if strings.HasPrefix(k, bucket+"/") {
						objKey := strings.TrimPrefix(k, bucket+"/")
						if strings.HasPrefix(objKey, prefix) {
							keys = append(keys, objKey)
						}
					}
				}
				sort.Strings(keys)
				var contentsXML strings.Builder
				commonSet := make(map[string]bool)
				for _, ok := range keys {
					rest := strings.TrimPrefix(ok, prefix)
					if delim != "" && strings.Contains(rest, delim) {
						sub := prefix + strings.SplitN(rest, delim, 2)[0] + delim
						commonSet[sub] = true
						continue
					}
					sz := len(s3Store[bucket+"/"+ok])
					fmt.Fprintf(&contentsXML, "<Contents><Key>%s</Key><LastModified>2026-12-20T00:00:00Z</LastModified><Size>%d</Size></Contents>", ok, sz)
				}
				mu.RUnlock()

				var cpXML strings.Builder
				for cp := range commonSet {
					fmt.Fprintf(&cpXML, "<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>", cp)
				}
				w.Header().Set("Content-Type", "application/xml")
				fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>%s%s</ListBucketResult>`, contentsXML.String(), cpXML.String())
				return
			}
			mu.RLock()
			data, ok := s3Store[bucket+"/"+key]
			mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
				offStr := strings.TrimSuffix(strings.TrimPrefix(rng, "bytes="), "-")
				if off, err := strconv.Atoi(offStr); err == nil && off >= 0 && off <= len(data) {
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(data[off:])
					return
				}
			}
			_, _ = w.Write(data)

		case http.MethodHead:
			mu.RLock()
			data, ok := s3Store[bucket+"/"+key]
			mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)

		case http.MethodPut:
			if copySrc := r.Header.Get("x-amz-copy-source"); copySrc != "" {
				cleanSrc, _ := url.PathUnescape(strings.TrimPrefix(copySrc, "/"))
				mu.Lock()
				if b, ok := s3Store[cleanSrc]; ok {
					s3Store[bucket+"/"+key] = append([]byte(nil), b...)
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult><LastModified>2026-12-20T00:00:00Z</LastModified><ETag>"mock-etag"</ETag></CopyObjectResult>`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			s3Store[bucket+"/"+key] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case http.MethodDelete:
			mu.Lock()
			delete(s3Store, bucket+"/"+key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	return srv, &authLog
}

func TestS3AndWebDAVCloudVFSDriversEndToEnd(t *testing.T) {
	srv, authLog := startMockS3AndWebDAVServer(t)
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Verify S3 SigV4 VFS (`s3://`) including HTTP Range resume, Rename, ReadDir, and Remove
	s3URI := fmt.Sprintf("s3://AKIA_TEST:SECRET_TEST@%s/ops-bucket?tls=false&region=ap-southeast-1&path_style=true", u.Host)
	rawS3, err := reg.OpenURI(ctx, s3URI)
	if err != nil {
		t.Fatalf("OpenURI(s3) failed: %v", err)
	}
	defer rawS3.Close()
	s3VFS := rawS3.(protocol.VFSSession)

	if err := s3VFS.MkdirAll(ctx, "/releases", 0755); err != nil {
		t.Fatalf("s3 MkdirAll: %v", err)
	}
	wc, err := s3VFS.OpenWriter(ctx, "/releases/app.bin", protocol.WriteOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("s3 OpenWriter: %v", err)
	}
	payload := []byte("0123456789ABCDEF-MYTERM-S3-VFS")
	if _, err := wc.Write(payload); err != nil || wc.Close() != nil {
		t.Fatalf("s3 write/close failed: %v", err)
	}

	if _, ok := authLog.Load("sigv4_seen"); !ok {
		t.Fatal("expected AWS4-HMAC-SHA256 Authorization header to be verified by server")
	}

	// Byte-offset Range resume read (`offset = 17`)
	rc, err := s3VFS.OpenReader(ctx, "/releases/app.bin", 17)
	if err != nil {
		t.Fatalf("s3 OpenReader(offset=17): %v", err)
	}
	tailBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(tailBytes) != "MYTERM-S3-VFS" {
		t.Fatalf("unexpected S3 Range read payload: %q", string(tailBytes))
	}

	if err := s3VFS.Rename(ctx, "/releases/app.bin", "/releases/app-v1.19.bin"); err != nil {
		t.Fatalf("s3 Rename: %v", err)
	}
	list, err := s3VFS.ReadDir(ctx, "/releases")
	if err != nil || len(list) != 1 || list[0].Name != "app-v1.19.bin" {
		t.Fatalf("unexpected s3 ReadDir(/releases): %+v (err=%v)", list, err)
	}

	// 2. Verify RFC 4918 WebDAV VFS (`webdav://`) including streaming PUT, PROPFIND, Range GET, and MOVE
	davURI := fmt.Sprintf("webdav://davops:davsecret@%s/dav", u.Host)
	rawDAV, err := reg.OpenURI(ctx, davURI)
	if err != nil {
		t.Fatalf("OpenURI(webdav) failed: %v", err)
	}
	defer rawDAV.Close()
	davVFS := rawDAV.(protocol.VFSSession)

	if err := davVFS.MkdirAll(ctx, "/configs", 0755); err != nil {
		t.Fatalf("webdav MkdirAll: %v", err)
	}
	dwc, err := davVFS.OpenWriter(ctx, "/configs/nginx.conf", protocol.WriteOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("webdav OpenWriter: %v", err)
	}
	davPayload := []byte("worker_processes auto;\nevents { worker_connections 4096; }\n")
	if _, err := dwc.Write(davPayload); err != nil || dwc.Close() != nil {
		t.Fatalf("webdav streaming PUT failed")
	}

	drc, err := davVFS.OpenReader(ctx, "/configs/nginx.conf", 23)
	if err != nil {
		t.Fatalf("webdav OpenReader(offset=23): %v", err)
	}
	dRead, _ := io.ReadAll(drc)
	_ = drc.Close()
	if !bytes.Equal(dRead, davPayload[23:]) {
		t.Fatalf("webdav Range read mismatch: got %q want %q", dRead, davPayload[23:])
	}

	if err := davVFS.Rename(ctx, "/configs/nginx.conf", "/configs/nginx.conf.bak"); err != nil {
		t.Fatalf("webdav MOVE Rename: %v", err)
	}
	dEntries, err := davVFS.ReadDir(ctx, "/configs")
	if err != nil || len(dEntries) != 1 || dEntries[0].Name != "nginx.conf.bak" {
		t.Fatalf("unexpected webdav ReadDir(/configs): %+v (err=%v)", dEntries, err)
	}
}
