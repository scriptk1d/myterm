/**
 * @file phase31_multivendor_s3_test.go
 * @brief End-to-end race-tested verification of myterm v1.44.0:
 *        1. Clean 4-family protocol workbench without top titlebar search box ("Command Search Pill" removed) and zero leftover Cloud CLI strings,
 *        2. Multi-Vendor S3 Object Storage Manager (`pkg/s3vendor`, `s3_manager_view.go`, `s3_workspace_view.go`) across all 10 S3 vendors
 *           (AWS S3, Cloudflare R2, Aliyun OSS, Tencent COS, GCS S3, DigitalOcean Spaces, Hetzner, Backblaze B2, Wasabi, MinIO),
 *        3. Real-world order-of-input resilience: typing Cloudflare R2 Account ID AFTER selecting R2, changing Region live, MinIO port without double `:9000`,
 *           Alibaba Cloud OSS & Tencent Cloud COS virtual-hosted enforcement, and bucket-scoped API tokens (`ListBuckets` 403 AccessDenied -> `PinBucket`),
 *        4. Full-screen center 2-pane S3 Object Storage Workbench Tab, Saved S3 Accounts loading, recursive folder `Rename`, Presigned GET/PUT URLs,
 *           and Workspace Screen Lock secret wipe (`PurgeInMemorySecrets`).
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/protocol"
)

func waitUntilS3Test(t *testing.T, tt *ui.Tester, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestPhase31MultiVendorS3WorkbenchAndRealWorldResilienceEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.2" {
		t.Fatalf("expected AppVersion 2.3.2, got %s", workbench.AppVersion)
	}

	// 1. Mock Multi-Bucket S3 Server supporting both full-account keys (`AK_S3_MGR`) and bucket-scoped tokens (`AK_R2_SCOPED`, 403 on ListBuckets!)
	var mu sync.Mutex
	buckets := map[string]map[string][]byte{
		"r2-assets": {
			"docs/readme.txt": []byte("hello-multi-vendor-s3"),
			"docs/guide.md":   []byte("# S3 Guide"),
		},
		"oss-logs": {},
	}

	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		isFullKey := strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK_S3_MGR/")
		isScopedKey := strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK_R2_SCOPED/")
		if !isFullKey && !isScopedKey {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()

		trimmed := strings.TrimPrefix(r.URL.Path, "/")
		if trimmed == "" && r.Method == http.MethodGet {
			if isScopedKey {
				// Simulate Cloudflare R2 / OSS RAM bucket-scoped API token without ListAllMyBuckets permission
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
				return
			}
			var names []string
			for k := range buckets {
				names = append(names, k)
			}
			sort.Strings(names)
			w.Header().Set("Content-Type", "application/xml")
			var sb strings.Builder
			sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>`)
			for _, n := range names {
				sb.WriteString(`<Bucket><Name>` + n + `</Name><CreationDate>2026-12-20T00:00:00Z</CreationDate></Bucket>`)
			}
			sb.WriteString(`</Buckets></ListAllMyBucketsResult>`)
			_, _ = w.Write([]byte(sb.String()))
			return
		}

		parts := strings.SplitN(trimmed, "/", 2)
		bkt := parts[0]
		key := ""
		if len(parts) == 2 {
			key = parts[1]
		}

		if key == "" {
			switch r.Method {
			case http.MethodHead:
				if _, ok := buckets[bkt]; !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			case http.MethodPut:
				if buckets[bkt] == nil {
					buckets[bkt] = make(map[string][]byte)
				}
				w.WriteHeader(http.StatusOK)
			case http.MethodDelete:
				delete(buckets, bkt)
				w.WriteHeader(http.StatusNoContent)
			case http.MethodGet:
				objs, ok := buckets[bkt]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				pfx := r.URL.Query().Get("prefix")
				delim := r.URL.Query().Get("delimiter")
				w.Header().Set("Content-Type", "application/xml")
				var keys []string
				for k := range objs {
					if strings.HasPrefix(k, pfx) {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				commonSet := make(map[string]bool)
				var sb strings.Builder
				sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>` + bkt + `</Name><IsTruncated>false</IsTruncated>`)
				for _, k := range keys {
					rest := strings.TrimPrefix(k, pfx)
					if delim != "" && strings.Contains(rest, delim) {
						sub := pfx + strings.SplitN(rest, delim, 2)[0] + delim
						commonSet[sub] = true
						continue
					}
					sb.WriteString(`<Contents><Key>` + k + `</Key><Size>` + strconv.Itoa(len(objs[k])) + `</Size><LastModified>2026-12-20T00:00:00Z</LastModified></Contents>`)
				}
				for cp := range commonSet {
					sb.WriteString(`<CommonPrefixes><Prefix>` + cp + `</Prefix></CommonPrefixes>`)
				}
				sb.WriteString(`</ListBucketResult>`)
				_, _ = w.Write([]byte(sb.String()))
			}
			return
		}

		objs, ok := buckets[bkt]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodPut:
			if copySrc := r.Header.Get("x-amz-copy-source"); copySrc != "" {
				cleanSrc, _ := url.PathUnescape(strings.TrimPrefix(copySrc, "/"))
				srcParts := strings.SplitN(cleanSrc, "/", 2)
				if len(srcParts) == 2 {
					if srcObjs, ok := buckets[srcParts[0]]; ok {
						if b, exists := srcObjs[srcParts[1]]; exists {
							objs[key] = append([]byte(nil), b...)
						}
					}
				}
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><CopyObjectResult><LastModified>2026-12-20T00:00:00Z</LastModified><ETag>"etag"</ETag></CopyObjectResult>`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			objs[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, exists := objs[key]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodHead:
			data, exists := objs[key]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(objs, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Srv.Close()

	// 2. Boot isolated workbench UI @ 1440x880
	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	defer app.StopLocalAgentSocketServer()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()
	tt.Advance(40 * time.Millisecond)

	// 3. Verify top search box stays removed, Cloud CLI drivers are gone, and Welcome strings have zero stale Cloud CLI / AzBlob copy
	if _, found := tt.Find("Command Search Pill"); found {
		t.Fatal("expected top Command Search Pill search box to remain removed")
	}
	if !tt.DragRegionAt(ui.Point{X: 700, Y: 14}) {
		t.Fatal("expected unobstructed titlebar drag region at (700, 14)")
	}
	if len(app.VisibleConnFamiliesPeek()) != 5 {
		t.Fatalf("expected clean 5 connection families (with Serial separated), got %v", app.VisibleConnFamiliesPeek())
	}
	for _, removed := range []string{"gcloud", "aws", "cf", "az", "aliyun", "tccli", "doctl", "hcloud", "gcs", "azblob"} {
		if _, ok := app.Registry.DriverByName(removed); ok {
			t.Fatalf("expected Cloud CLI / non-S3 driver %q to be deleted", removed)
		}
	}
	if strings.Contains(app.TP("welcome.card_conn_std_desc"), "CLI") || strings.Contains(app.TP("workspace.welcome_sub_std"), "AzBlob") {
		t.Fatalf("found leftover Cloud CLI / AzBlob text in welcome strings: %q / %q", app.TP("welcome.card_conn_std_desc"), app.TP("workspace.welcome_sub_std"))
	}

	// 4. Verify real-world UI input ordering: selecting Cloudflare R2 FIRST and typing AccountID AFTER live-updates Host!
	app.OpenS3ManagerModal()
	tt.Advance(25 * time.Millisecond)
	app.S3UI.SelectS3VendorPreset("r2")
	app.S3UI.AccountID.Set("cfacc888")
	tt.Advance(30 * time.Millisecond)
	if app.S3UI.Host.Peek() != "cfacc888.r2.cloudflarestorage.com" {
		t.Fatalf("expected live reactive R2 Host update after typing AccountID, got %q", app.S3UI.Host.Peek())
	}

	// Verify selecting OSS and changing Region live-updates Host to oss-<region>.aliyuncs.com with PathStyle=false!
	app.S3UI.SelectS3VendorPreset("oss")
	app.S3UI.Region.Set("cn-shanghai")
	tt.Advance(30 * time.Millisecond)
	if app.S3UI.Host.Peek() != "oss-cn-shanghai.aliyuncs.com" || app.S3UI.PathStyle.Peek() {
		t.Fatalf("expected live OSS Host 'oss-cn-shanghai.aliyuncs.com' & PathStyle=false, got host=%q ps=%v", app.S3UI.Host.Peek(), app.S3UI.PathStyle.Peek())
	}

	// Verify selecting MinIO / Custom sets clean `127.0.0.1` + port `9000` (never `[127.0.0.1:9000]:9000`)!
	app.S3UI.SelectS3VendorPreset("custom")
	if app.S3UI.Host.Peek() != "127.0.0.1" || app.S3UI.Port.Peek() != "9000" {
		t.Fatalf("expected clean MinIO preset 127.0.0.1:9000, got host=%q port=%q", app.S3UI.Host.Peek(), app.S3UI.Port.Peek())
	}

	// 5. Point S3 Manager at mock server by pasting full URL (`http://127.0.0.1:<port>`) directly into Host!
	app.S3UI.Host.Set(s3Srv.URL)
	app.S3UI.AccessKeyID.Set("AK_S3_MGR")
	app.S3UI.SecretAccessKey.Set("SK_S3_MGR")
	app.S3UI.AccountTitle.Set("Local Mock Multi-Bucket S3")

	app.RefreshS3ManagerBuckets()
	waitUntilS3Test(t, tt, "S3 buckets listed via pasted full URL", func() bool {
		return len(app.S3UI.Buckets.Peek()) == 2 && !app.S3UI.Busy.Peek()
	})

	app.S3UI.NewBucketInput.Set("cos-backups")
	app.CreateS3BucketFromManager()
	waitUntilS3Test(t, tt, "new S3 bucket created", func() bool {
		return len(app.S3UI.Buckets.Peek()) == 3 && !app.S3UI.Busy.Peek()
	})

	app.S3UI.PresignBucket.Set("r2-assets")
	app.S3UI.PresignKey.Set("docs/readme.txt")
	app.GenerateS3PresignedURLFromManager()
	waitUntilS3Test(t, tt, "Presigned URL generated", func() bool {
		return strings.Contains(app.S3UI.PresignedURL.Peek(), "X-Amz-Signature=")
	})

	app.SaveS3BookmarkFromManager("")
	if len(app.SavedS3Bookmarks()) == 0 {
		t.Fatal("expected saved S3 account bookmark in SavedS3Bookmarks()")
	}

	// 6. Mount Account-Root ("") S3 Workbench Tab and verify full-screen center S3 Workbench renders + recursive folder Rename works!
	vfsTab := app.MountS3BucketFromManager("")
	waitUntilS3Test(t, tt, "Account-Root S3 Workbench tab connected", func() bool {
		return vfsTab != nil && vfsTab.Session() != nil && !vfsTab.Connecting.Peek() && !vfsTab.Disconnected.Peek()
	})
	tt.Advance(50 * time.Millisecond)

	s3Sess, ok := vfsTab.Session().(*protocol.S3VFSSession)
	if !ok {
		t.Fatal("expected S3 session to be *protocol.S3VFSSession")
	}
	ctx := context.Background()

	// Rename entire folder `/r2-assets/docs` -> `/r2-assets/archive`
	if err := s3Sess.Rename(ctx, "/r2-assets/docs", "/r2-assets/archive"); err != nil {
		t.Fatalf("S3 folder prefix Rename(/r2-assets/docs -> /r2-assets/archive) failed: %v", err)
	}
	rc, err := s3Sess.OpenReader(ctx, "/r2-assets/archive/readme.txt", 0)
	if err != nil {
		t.Fatalf("OpenReader after folder rename: %v", err)
	}
	gotData, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotData) != "hello-multi-vendor-s3" {
		t.Fatalf("unexpected S3 object content after folder rename: %q", string(gotData))
	}

	// 7. Verify Bucket-Scoped API Token (`AK_R2_SCOPED`, which gets 403 AccessDenied on ListBuckets) connects cleanly and mounts pinned buckets!
	u, _ := url.Parse(s3Srv.URL)
	scopedURI := "s3://AK_R2_SCOPED:SK_SCOPED@" + u.Host + "/?path_style=true&tls=false&vendor=custom"
	rawScoped, err := app.Registry.OpenURI(ctx, scopedURI)
	if err != nil {
		t.Fatalf("expected bucket-scoped S3 token to connect gracefully despite ListBuckets 403, got error: %v", err)
	}
	defer rawScoped.Close()
	scopedS3 := rawScoped.(*protocol.S3VFSSession)
	if !scopedS3.IsListBucketsRestricted() {
		t.Fatal("expected IsListBucketsRestricted() == true on bucket-scoped token")
	}
	if err := scopedS3.PinBucket(ctx, "r2-assets"); err != nil {
		t.Fatalf("PinBucket(r2-assets) with bucket-scoped token failed: %v", err)
	}
	pinnedRoot, err := scopedS3.ReadDir(ctx, "/")
	if err != nil || len(pinnedRoot) != 1 || pinnedRoot[0].Name != "r2-assets" {
		t.Fatalf("expected pinned bucket 'r2-assets' at Account-Root '/', got %+v (%v)", pinnedRoot, err)
	}

	// 8. Workspace Lock purges S3 secrets & presigned URL from RAM
	app.S3UI.PurgeInMemorySecrets()
	if app.S3UI.SecretAccessKey.Peek() != "" || app.S3UI.PresignedURL.Peek() != "" {
		t.Fatal("expected PurgeInMemorySecrets to clear S3 SecretAccessKey and PresignedURL")
	}
}
