/**
 * @file datasync_test.go
 * @brief Unit tests for Peer IP sync server/client, Aliyun OSS HMAC-SHA1, and AWS S3 SigV4 encrypted backup round-trips.
 * @ingroup datasync
 */
package datasync_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/datasync"
	"myterm/pkg/vault"
)

func TestPeerIPSyncServerAndOSSCloudBackupRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Verify bare IP normalization ("192.168.50.10" -> "http://192.168.50.10:9760/api/v1/myterm/sync")
	norm, err := datasync.NormalizePeerSyncURL("192.168.50.10")
	if err != nil || norm != "http://192.168.50.10:9760/api/v1/myterm/sync" {
		t.Fatalf("unexpected normalized peer sync URL: %q (err=%v)", norm, err)
	}

	origPayload := vault.Payload{
		Bookmarks: []vault.StoredBookmark{
			{ID: "bm-1", Name: "Singapore Gateway", Folder: "亚太生产/核心跳板", URI: "ssh://ops:Secret123@10.88.1.5:22"},
		},
		BookmarkFolders: []string{"亚太生产/核心跳板"},
		ThemeName:       "Catppuccin Mocha",
		Language:        "zh-CN",
	}

	// 2. Start embedded PeerSyncServer with shared token & AES-256-GCM passphrase
	var (
		mu         sync.Mutex
		storedBlob []byte
	)
	srv := datasync.NewPeerSyncServer(
		func() ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]byte(nil), storedBlob...), nil
		},
		func(b []byte) error {
			mu.Lock()
			storedBlob = append([]byte(nil), b...)
			mu.Unlock()
			return nil
		},
	)
	boundAddr, err := srv.Start("127.0.0.1:0", "lan-token-2026")
	if err != nil {
		t.Fatalf("PeerSyncServer.Start failed: %v", err)
	}
	defer srv.Stop()

	// Push using bare IP:Port (no http:// prefix required!)
	peerCfg := datasync.PeerSyncConfig{
		Endpoint:   boundAddr,
		Token:      "lan-token-2026",
		Passphrase: "SyncEnvelopeKey#2026",
	}
	pushRes, err := datasync.PushToPeer(ctx, peerCfg, origPayload, nil)
	if err != nil || !pushRes.Encrypted {
		t.Fatalf("PushToPeer failed: res=%+v err=%v", pushRes, err)
	}

	// Pull with wrong token MUST fail 401
	if _, _, err := datasync.PullFromPeer(ctx, datasync.PeerSyncConfig{
		Endpoint:   boundAddr,
		Token:      "wrong-token",
		Passphrase: "SyncEnvelopeKey#2026",
	}, nil); err == nil {
		t.Fatal("expected unauthorized error when pulling with wrong token")
	}

	// Pull with correct token & passphrase restores exact bookmarks & folders!
	pulled, _, err := datasync.PullFromPeer(ctx, peerCfg, nil)
	if err != nil {
		t.Fatalf("PullFromPeer failed: %v", err)
	}
	if len(pulled.Bookmarks) != 1 || pulled.Bookmarks[0].Name != "Singapore Gateway" || pulled.Bookmarks[0].Folder != "亚太生产/核心跳板" {
		t.Fatalf("pulled payload mismatch: %+v", pulled)
	}

	// 3. Test Zero-CGO OSS Object Storage Backup & Restore (both S3 SigV4 & Aliyun OSS HMAC-SHA1!)
	var (
		ossMu      sync.Mutex
		ossObjects = map[string][]byte{}
		seenAuths  []string
	)
	ossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		ossMu.Lock()
		seenAuths = append(seenAuths, auth)
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			ossObjects[r.URL.Path] = data
			ossMu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := ossObjects[r.URL.Path]
			ossMu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		default:
			ossMu.Unlock()
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer ossSrv.Close()

	for _, style := range []string{"s3v4", "aliyun"} {
		ossCfg := datasync.OSSConfig{
			Endpoint:   ossSrv.URL,
			Region:     "ap-southeast-1",
			Bucket:     "myterm-cloud-vault",
			ObjectKey:  "team/" + style + ".mytermvault",
			AccessKey:  "LTAI5tMockAccessKey",
			SecretKey:  "MockSecretKeyForOSSAndS3Signing",
			AuthStyle:  style,
			PathStyle:  true,
			Passphrase: "OSSMasterKey#99",
		}
		if _, err := datasync.PushToOSS(ctx, ossCfg, origPayload, nil); err != nil {
			t.Fatalf("PushToOSS (%s) failed: %v", style, err)
		}
		gotOSS, _, err := datasync.PullFromOSS(ctx, ossCfg, nil)
		if err != nil {
			t.Fatalf("PullFromOSS (%s) failed: %v", style, err)
		}
		if len(gotOSS.Bookmarks) != 1 || gotOSS.Bookmarks[0].URI != origPayload.Bookmarks[0].URI {
			t.Fatalf("OSS round-trip (%s) mismatch: %+v", style, gotOSS)
		}
	}

	ossMu.Lock()
	defer ossMu.Unlock()
	sawS3, sawAliyun := false, false
	for _, a := range seenAuths {
		if strings.HasPrefix(a, "AWS4-HMAC-SHA256 ") {
			sawS3 = true
		}
		if strings.HasPrefix(a, "OSS LTAI5tMockAccessKey:") {
			sawAliyun = true
		}
	}
	if !sawS3 || !sawAliyun {
		t.Fatalf("expected both AWS4-HMAC-SHA256 and Aliyun OSS Authorization signatures, got %v", seenAuths)
	}
}
