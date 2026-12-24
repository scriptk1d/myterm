/**
 * @file cloud_vfs_drivers.go
 * @brief Zero-CGO Multi-Vendor S3 Object Storage (`s3s://`, `s3://`) VFS driver powered by
 *        `github.com/aws/aws-sdk-go-v2/service/s3` (AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS,
 *        Google Cloud Storage S3 HMAC, DigitalOcean Spaces, Hetzner, Backblaze B2, Wasabi, and MinIO / Custom S3),
 *        plus RFC 4918 WebDAV (`webdav://`, `webdavs://`) VFS driver.
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"

	"myterm/pkg/s3vendor"
)

// ============================================================================
// 1. Multi-Vendor S3 Object Storage VFS (`s3s://`, `s3://`)
// ============================================================================

// S3Driver mounts AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage (S3 Interop),
// DigitalOcean Spaces, Hetzner Object Storage, Backblaze B2, Wasabi, and MinIO/Ceph buckets (or Account-Root multi-bucket trees)
// into myterm's S3 Object Storage Workbench, Dual-Pane Filer, Resumable Transfer Queue (`pkg/xferqueue`), Directory Sync (`pkg/vfsops`), and Built-in Editor.
type S3Driver struct{}

// NewS3Driver constructs a pure-Go multi-vendor S3 VFS driver backed by `aws-sdk-go-v2/service/s3`.
func NewS3Driver() *S3Driver { return &S3Driver{} }

func (d *S3Driver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "s3",
		DisplayName:  "S3 Object Storage (AWS / Cloudflare R2 / OSS / COS / GCS / Spaces / MinIO)",
		Category:     "File System",
		Description:  "Zero-CGO multi-vendor S3 VFS supporting 10 cloud S3 presets, Account-Root & bucket-scoped browsing, multi-region routing, streaming uploads, and Presigned URLs.",
		Schemes:      []string{"s3s", "s3"},
		Capabilities: CapVFS,
	}
}

func (d *S3Driver) Schema() ConfigSchema {
	vendorOpts := make([]SelectOption, 0, len(s3vendor.Vendors()))
	for _, v := range s3vendor.Vendors() {
		vendorOpts = append(vendorOpts, SelectOption{Value: v.ID, Label: v.DisplayName})
	}

	fields := append([]FieldSpec(nil), []FieldSpec{
		{
			Key:     "vendor",
			Label:   "S3 Cloud Provider",
			Group:   "Basic",
			Type:    FieldSelect,
			Default: "aws",
			Options: vendorOpts,
		},
		{
			Key:         "host",
			Label:       "S3 Endpoint Host",
			Group:       "Basic",
			Placeholder: "s3.ap-southeast-1.amazonaws.com, <account>.r2.cloudflarestorage.com, oss-cn-hangzhou.aliyuncs.com",
			Type:        FieldString,
			Default:     "s3.ap-southeast-1.amazonaws.com",
			Required:    true,
		},
		{
			Key:      "port",
			Label:    "Port",
			Group:    "Basic",
			Type:     FieldInt,
			Default:  443,
			Required: true,
			Min:      Float64Ptr(1),
			Max:      Float64Ptr(65535),
		},
		{
			Key:         "bucket",
			Label:       "Bucket Name (Optional — leave empty for all buckets; fill for bucket-scoped keys)",
			Group:       "Basic",
			Placeholder: "Leave empty for all buckets, or e.g. prod-artifacts",
			Type:        FieldString,
		},
		{
			Key:         "region",
			Label:       "Region",
			Group:       "Basic",
			Placeholder: "ap-southeast-1, cn-hangzhou, ap-guangzhou, auto (R2/GCS), sgp1",
			Type:        FieldString,
			Default:     "ap-southeast-1",
		},
		{
			Key:         "account_id",
			Label:       "Cloudflare Account ID (For Cloudflare R2)",
			Group:       "Basic",
			Placeholder: "023e105f4ecef8ad9ca31a8372d0c353",
			Type:        FieldString,
		},
		{
			Key:         "path",
			Label:       "Initial Prefix / Folder",
			Group:       "Basic",
			Placeholder: "/ or /backups",
			Type:        FieldString,
			Default:     "/",
		},
		{
			Key:         "profile",
			Label:       "Shared S3 Profile (~/.aws, Optional)",
			Group:       "Authentication",
			Placeholder: "default",
			Type:        FieldString,
		},
		{
			Key:         "user",
			Label:       "Access Key ID (or HMAC Key / SecretId)",
			Group:       "Authentication",
			Placeholder: "AKIA... / LTAI... / AKID...",
			Type:        FieldString,
		},
		{
			Key:   "password",
			Label: "Secret Access Key",
			Group: "Authentication",
			Type:  FieldSecret,
		},
		{
			Key:   "session_token",
			Label: "STS Session Token (Optional)",
			Group: "Authentication",
			Type:  FieldSecret,
		},
		{
			Key:     "tls",
			Label:   "Use HTTPS / TLS",
			Group:   "Security",
			Type:    FieldBool,
			Default: true,
		},
		{
			Key:     "path_style",
			Label:   "Path-Style Addressing (Auto: ON for R2/MinIO/B2/Wasabi/GCS, OFF for AWS/OSS/COS)",
			Group:   "Security",
			Type:    FieldBool,
			Default: false,
		},
		{
			Key:     "insecure_skip_verify",
			Label:   "Skip TLS Certificate Verification",
			Group:   "Security",
			Type:    FieldBool,
			Default: false,
		},
	}...)
	return ConfigSchema{
		Title:  "Multi-Vendor S3 Object Storage VFS",
		Fields: append(fields, CommonNetworkPreConnectFields()...),
	}
}

func (d *S3Driver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	useTLS := req.Scheme == "s3s" || req.Config.Bool("tls")
	hasExplicitTLS := false
	if rawTLS, exists := req.Config["tls"]; exists && rawTLS != nil {
		useTLS = req.Config.Bool("tls")
		hasExplicitTLS = true
	}
	hasExplicitPathStyle := req.Config.String("_auto_path_style") == ""
	normEP := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:          req.Config.String("vendor"),
		Host:            req.Config.String("host"),
		Port:            req.Config.Int("port"),
		Region:          req.Config.String("region"),
		AccountID:       req.Config.String("account_id"),
		Bucket:          req.Config.String("bucket"),
		UseTLS:          useTLS,
		HasExplicitTLS:  hasExplicitTLS,
		PathStyle:       req.Config.Bool("path_style"),
		HasExplicitPath: hasExplicitPathStyle,
	})

	if normEP.Vendor == "r2" && (normEP.Host == "" || strings.EqualFold(normEP.Host, "r2.cloudflarestorage.com") || strings.HasPrefix(normEP.Host, "<")) {
		return nil, errors.New("cloudflare R2 requires your Cloudflare Account ID (or full <account_id>.r2.cloudflarestorage.com endpoint host)")
	}

	httpCli := newTransportHTTPClient(req.Transport, req.Config.Bool("insecure_skip_verify"))
	initDir := normalizeCloudVFSPath(req.Config.String("path"))

	baseOpts := s3vendor.ClientOptions{
		Profile:         req.Config.String("profile"),
		Region:          normEP.Region,
		AccessKeyID:     req.Config.String("user"),
		SecretAccessKey: req.Config.String("password"),
		SessionToken:    req.Config.String("session_token"),
		BaseEndpoint:    normEP.BaseEndpoint,
		UsePathStyle:    normEP.UsePathStyle,
		HTTPClient:      httpCli,
	}
	s3Cli, err := s3vendor.NewS3Client(ctx, baseOpts)
	if err != nil {
		return nil, err
	}

	dispHost := normEP.Host
	defPort := 80
	if normEP.UseTLS {
		defPort = 443
	}
	if normEP.Port > 0 && normEP.Port != defPort {
		dispHost = net.JoinHostPort(normEP.Host, strconv.Itoa(normEP.Port))
	}

	sess := &S3VFSSession{
		core:          newSessionCore(req.SessionID, req.Scheme, req.URI, 128),
		httpCli:       httpCli,
		s3Cli:         s3Cli,
		baseOpts:      baseOpts,
		vendorID:      normEP.Vendor,
		endpointLabel: dispHost,
		bucket:        normEP.Bucket,
		region:        normEP.Region,
		isStandardAWS: normEP.Vendor == "aws" && normEP.BaseEndpoint == "",
		cwd:           initDir,
		regionClients: make(map[string]*s3.Client),
		bucketRegions: make(map[string]string),
	}
	sess.regionClients[normEP.Region] = s3Cli

	if normEP.Bucket != "" {
		bCli := sess.clientForBucket(ctx, normEP.Bucket)
		pfx := strings.TrimPrefix(initDir, "/")
		if err := probeBucketReadable(ctx, bCli, normEP.Bucket, pfx); err != nil {
			return nil, fmt.Errorf("s3 connect bucket %q on %s: %w", normEP.Bucket, dispHost, err)
		}
	} else {
		if _, err := s3vendor.ListBuckets(ctx, s3Cli); err != nil {
			if s3vendor.IsAccessDeniedError(err) {
				// Valid SigV4 authentication with a bucket-scoped API token (e.g. Cloudflare R2 / OSS RAM / COS CAM / B2)
				// lacking account-wide ListAllMyBuckets permission: connect in bucket-scoped mode so user can enter/pin buckets in UI!
				sess.mu.Lock()
				sess.listBucketsRestricted = true
				sess.mu.Unlock()
			} else {
				return nil, fmt.Errorf("s3 list buckets on %s: %w", dispHost, err)
			}
		}
	}
	sess.core.setState(StateConnected, nil)
	return sess, nil
}

func isS3NotImplemented(err error) bool {
	if err == nil {
		return false
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NotImplemented", "501":
			return true
		}
	}
	return strings.Contains(err.Error(), "NotImplemented") || strings.Contains(err.Error(), "StatusCode: 501")
}

func probeBucketReadable(ctx context.Context, cli *s3.Client, bucket, prefix string) error {
	delim := "/"
	maxKeys := int32(1)
	_, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String(bucket),
		Prefix:    aws.String(prefix),
		Delimiter: aws.String(delim),
		MaxKeys:   &maxKeys,
	})
	if err != nil && isS3NotImplemented(err) {
		_, err = cli.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket:    aws.String(bucket),
			Prefix:    aws.String(prefix),
			Delimiter: aws.String(delim),
			MaxKeys:   &maxKeys,
		})
	}
	return err
}

// S3VFSSession implements VFSSession over `github.com/aws/aws-sdk-go-v2/service/s3`, supporting
// single-bucket scoped roots (`s.bucket != ""`), Account-Root multi-bucket trees (`s.bucket == ""`),
// bucket-scoped API tokens (`PinBucket`), and automatic AWS multi-region per-bucket client routing.
type S3VFSSession struct {
	core                  *sessionCore
	httpCli               *http.Client
	s3Cli                 *s3.Client
	baseOpts              s3vendor.ClientOptions
	vendorID              string
	endpointLabel         string
	bucket                string
	region                string
	isStandardAWS         bool
	cwd                   string
	closeOnce             sync.Once
	mu                    sync.RWMutex
	listBucketsRestricted bool
	pinnedBuckets         []string
	regionClients         map[string]*s3.Client
	bucketRegions         map[string]string
}

var _ VFSSession = (*S3VFSSession)(nil)

func (s *S3VFSSession) ID() string                                        { return s.core.ID() }
func (s *S3VFSSession) Protocol() string                                  { return s.core.Protocol() }
func (s *S3VFSSession) URI() string                                       { return s.core.URI() }
func (s *S3VFSSession) State() SessionState                               { return s.core.State() }
func (s *S3VFSSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *S3VFSSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *S3VFSSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }
func (s *S3VFSSession) Pwd(_ context.Context) (string, error)             { return s.cwd, nil }
func (s *S3VFSSession) Chmod(_ context.Context, _ string, _ fs.FileMode) error {
	return nil
}

// S3Client exposes the primary `*s3.Client`.
func (s *S3VFSSession) S3Client() *s3.Client { return s.s3Cli }

// VendorID returns the normalized S3 provider ID (`aws`, `r2`, `oss`, `cos`, `gcs`, `spaces`, `hetzner`, `b2`, `wasabi`, `custom`).
func (s *S3VFSSession) VendorID() string { return s.vendorID }

// EndpointHost returns the clean display endpoint (`host` or `host:port`) for UI badges.
func (s *S3VFSSession) EndpointHost() string { return s.endpointLabel }

// Region returns the primary configured signing region.
func (s *S3VFSSession) Region() string { return s.region }

// ScopedBucket returns the fixed bucket name if scoped to a single bucket, or `""` in Account-Root multi-bucket mode.
func (s *S3VFSSession) ScopedBucket() string { return s.bucket }

// IsListBucketsRestricted reports whether the active credentials lack account-wide `ListBuckets` permission (bucket-scoped API token).
func (s *S3VFSSession) IsListBucketsRestricted() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listBucketsRestricted
}

// PinBucket verifies access to `bucketName` and adds it to the session's visible buckets (enabling bucket-scoped tokens to mount buckets at `/`).
func (s *S3VFSSession) PinBucket(ctx context.Context, bucketName string) error {
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		return errors.New("s3: bucket name is required")
	}
	cli := s.clientForBucket(ctx, bkt)
	if err := probeBucketReadable(ctx, cli, bkt, ""); err != nil {
		return err
	}
	s.mu.Lock()
	found := false
	for _, existing := range s.pinnedBuckets {
		if existing == bkt {
			found = true
			break
		}
	}
	if !found {
		s.pinnedBuckets = append(s.pinnedBuckets, bkt)
		sort.Strings(s.pinnedBuckets)
	}
	s.mu.Unlock()
	return nil
}

// ListAccessibleBuckets returns all discovered buckets (merging `ListBuckets` and any pinned bucket-scoped buckets).
func (s *S3VFSSession) ListAccessibleBuckets(ctx context.Context) ([]s3vendor.BucketItem, error) {
	if s.bucket != "" {
		return []s3vendor.BucketItem{{Name: s.bucket}}, nil
	}
	byName := make(map[string]s3vendor.BucketItem)
	bkts, err := s3vendor.ListBuckets(ctx, s.s3Cli)
	if err != nil {
		if !s3vendor.IsAccessDeniedError(err) {
			return nil, err
		}
		s.mu.Lock()
		s.listBucketsRestricted = true
		s.mu.Unlock()
	} else {
		s.mu.Lock()
		s.listBucketsRestricted = false
		s.mu.Unlock()
		for _, b := range bkts {
			byName[b.Name] = b
		}
	}
	s.mu.RLock()
	for _, pb := range s.pinnedBuckets {
		if _, ok := byName[pb]; !ok {
			byName[pb] = s3vendor.BucketItem{Name: pb}
		}
	}
	s.mu.RUnlock()

	out := make([]s3vendor.BucketItem, 0, len(byName))
	for _, b := range byName {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// CreateBucket creates a new bucket using vendor-compliant parameters and pins it immediately.
func (s *S3VFSSession) CreateBucket(ctx context.Context, bucketName string) error {
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		return errors.New("s3: bucket name is required")
	}
	if err := s3vendor.CreateBucketForVendor(ctx, s.s3Cli, s.vendorID, bkt, s.region); err != nil {
		return err
	}
	s.mu.Lock()
	found := false
	for _, p := range s.pinnedBuckets {
		if p == bkt {
			found = true
			break
		}
	}
	if !found {
		s.pinnedBuckets = append(s.pinnedBuckets, bkt)
		sort.Strings(s.pinnedBuckets)
	}
	s.mu.Unlock()
	return nil
}

// DeleteBucket deletes an empty bucket (or empties & deletes when `forceEmpty` is true).
func (s *S3VFSSession) DeleteBucket(ctx context.Context, bucketName string, forceEmpty bool) error {
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		return errors.New("s3: bucket name is required")
	}
	cli := s.clientForBucket(ctx, bkt)
	if err := s3vendor.DeleteBucketWithOptions(ctx, cli, bkt, forceEmpty); err != nil {
		return err
	}
	s.mu.Lock()
	filtered := s.pinnedBuckets[:0]
	for _, p := range s.pinnedBuckets {
		if p != bkt {
			filtered = append(filtered, p)
		}
	}
	s.pinnedBuckets = filtered
	delete(s.bucketRegions, bkt)
	s.mu.Unlock()
	return nil
}

func (s *S3VFSSession) clientForBucket(ctx context.Context, bucketName string) *s3.Client {
	if !s.isStandardAWS || strings.TrimSpace(bucketName) == "" {
		return s.s3Cli
	}
	s.mu.RLock()
	cachedReg, hasReg := s.bucketRegions[bucketName]
	if hasReg {
		if cli, ok := s.regionClients[cachedReg]; ok && cli != nil {
			s.mu.RUnlock()
			return cli
		}
	}
	s.mu.RUnlock()

	probedReg := s3vendor.ProbeBucketRegion(ctx, s.s3Cli, bucketName, s.region)
	if probedReg == "" {
		probedReg = s.region
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.bucketRegions[bucketName] = probedReg
	if cli, ok := s.regionClients[probedReg]; ok && cli != nil {
		return cli
	}
	opts := s.baseOpts
	opts.Region = probedReg
	cli, err := s3vendor.NewS3Client(ctx, opts)
	if err != nil || cli == nil {
		return s.s3Cli
	}
	s.regionClients[probedReg] = cli
	return cli
}

// PresignDownloadURL generates a time-limited HTTPS/HTTP GET download link for `vfsPath`.
func (s *S3VFSSession) PresignDownloadURL(ctx context.Context, vfsPath string, expiry time.Duration) (string, error) {
	bkt, key, err := s.resolveBucketAndKey(vfsPath)
	if err != nil {
		return "", err
	}
	if bkt == "" || key == "" {
		return "", errors.New("s3 presign: select a file inside a bucket")
	}
	return s3vendor.PresignDownloadURL(ctx, s.clientForBucket(ctx, bkt), bkt, key, expiry)
}

// PresignUploadURL generates a time-limited HTTPS/HTTP PUT upload link for `vfsPath`.
func (s *S3VFSSession) PresignUploadURL(ctx context.Context, vfsPath string, expiry time.Duration) (string, error) {
	bkt, key, err := s.resolveBucketAndKey(vfsPath)
	if err != nil {
		return "", err
	}
	if bkt == "" || key == "" {
		return "", errors.New("s3 presign upload: target bucket and object key are required")
	}
	return s3vendor.PresignUploadURL(ctx, s.clientForBucket(ctx, bkt), bkt, key, expiry)
}

func (s *S3VFSSession) resolveBucketAndKey(vfsPath string) (bucket string, key string, err error) {
	norm := normalizeCloudVFSPath(vfsPath)
	if s.bucket != "" {
		return s.bucket, strings.TrimPrefix(norm, "/"), nil
	}
	trimmed := strings.TrimPrefix(norm, "/")
	if trimmed == "" {
		return "", "", nil
	}
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 1 {
		return parts[0], "", nil
	}
	return parts[0], parts[1], nil
}

func (s *S3VFSSession) formatVFSPath(bucket, objKey string) string {
	cleanKey := strings.TrimSuffix(objKey, "/")
	if s.bucket != "" {
		return normalizeCloudVFSPath("/" + cleanKey)
	}
	if cleanKey == "" {
		return normalizeCloudVFSPath("/" + bucket)
	}
	return normalizeCloudVFSPath("/" + bucket + "/" + cleanKey)
}

func isS3NotFound(err error) bool {
	if err == nil {
		return false
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NotFound", "NoSuchKey", "NoSuchBucket", "404":
			return true
		}
	}
	return strings.Contains(err.Error(), "StatusCode: 404") || strings.Contains(err.Error(), "NoSuchKey")
}

func (s *S3VFSSession) ReadDir(ctx context.Context, dirPath string) ([]FileEntry, error) {
	norm := normalizeCloudVFSPath(dirPath)
	bkt, key, err := s.resolveBucketAndKey(norm)
	if err != nil {
		return nil, err
	}
	// Account-Root mode at "/": list all accessible & pinned S3 buckets as top-level directories
	if bkt == "" {
		bkts, lErr := s.ListAccessibleBuckets(ctx)
		if lErr != nil {
			return nil, lErr
		}
		entries := make([]FileEntry, 0, len(bkts))
		for _, b := range bkts {
			entries = append(entries, FileEntry{
				Name:    b.Name,
				Path:    "/" + b.Name,
				Mode:    fs.ModeDir | 0755,
				ModTime: b.CreationDate,
				IsDir:   true,
			})
		}
		return entries, nil
	}

	cli := s.clientForBucket(ctx, bkt)
	prefix := key
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	var entries []FileEntry
	seenDirs := make(map[string]bool)
	delim := "/"

	appendPage := func(commonPrefixes []string, objs []struct {
		key  string
		size int64
		mod  time.Time
	}) {
		for _, rawPfx := range commonPrefixes {
			rel := strings.TrimSuffix(strings.TrimPrefix(rawPfx, prefix), "/")
			if rel == "" || seenDirs[rel] {
				continue
			}
			seenDirs[rel] = true
			entries = append(entries, FileEntry{
				Name:  rel,
				Path:  s.formatVFSPath(bkt, rawPfx),
				IsDir: true,
				Mode:  fs.ModeDir | 0755,
			})
		}
		for _, obj := range objs {
			if obj.key == prefix {
				continue
			}
			rel := strings.TrimPrefix(obj.key, prefix)
			if rel == "" {
				continue
			}
			isDir := strings.HasSuffix(rel, "/")
			cleanName := strings.TrimSuffix(rel, "/")
			if strings.Contains(cleanName, "/") {
				top := strings.SplitN(cleanName, "/", 2)[0]
				if !seenDirs[top] {
					seenDirs[top] = true
					entries = append(entries, FileEntry{
						Name:  top,
						Path:  path.Join(norm, top),
						IsDir: true,
						Mode:  fs.ModeDir | 0755,
					})
				}
				continue
			}
			mode := fs.FileMode(0644)
			if isDir {
				if seenDirs[cleanName] {
					continue
				}
				seenDirs[cleanName] = true
				mode = fs.ModeDir | 0755
			}
			entries = append(entries, FileEntry{
				Name:    cleanName,
				Path:    s.formatVFSPath(bkt, obj.key),
				Size:    obj.size,
				Mode:    mode,
				ModTime: obj.mod,
				IsDir:   isDir,
			})
		}
	}

	var contToken *string
	useV1Fallback := false
	for {
		page, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(bkt),
			Prefix:            aws.String(prefix),
			Delimiter:         aws.String(delim),
			ContinuationToken: contToken,
		})
		if err != nil {
			if contToken == nil && isS3NotImplemented(err) {
				useV1Fallback = true
				break
			}
			return nil, err
		}
		cps := make([]string, 0, len(page.CommonPrefixes))
		for _, cp := range page.CommonPrefixes {
			cps = append(cps, aws.ToString(cp.Prefix))
		}
		objs := make([]struct {
			key  string
			size int64
			mod  time.Time
		}, 0, len(page.Contents))
		for _, o := range page.Contents {
			var mt time.Time
			if o.LastModified != nil {
				mt = *o.LastModified
			}
			var sz int64
			if o.Size != nil {
				sz = *o.Size
			}
			objs = append(objs, struct {
				key  string
				size int64
				mod  time.Time
			}{key: aws.ToString(o.Key), size: sz, mod: mt})
		}
		appendPage(cps, objs)
		if page.IsTruncated == nil || !*page.IsTruncated || page.NextContinuationToken == nil || aws.ToString(page.NextContinuationToken) == "" {
			break
		}
		contToken = page.NextContinuationToken
	}

	if useV1Fallback {
		var marker *string
		for {
			page, err := cli.ListObjects(ctx, &s3.ListObjectsInput{
				Bucket:    aws.String(bkt),
				Prefix:    aws.String(prefix),
				Delimiter: aws.String(delim),
				Marker:    marker,
			})
			if err != nil {
				return nil, err
			}
			cps := make([]string, 0, len(page.CommonPrefixes))
			for _, cp := range page.CommonPrefixes {
				cps = append(cps, aws.ToString(cp.Prefix))
			}
			objs := make([]struct {
				key  string
				size int64
				mod  time.Time
			}, 0, len(page.Contents))
			var lastKey string
			for _, o := range page.Contents {
				var mt time.Time
				if o.LastModified != nil {
					mt = *o.LastModified
				}
				var sz int64
				if o.Size != nil {
					sz = *o.Size
				}
				lastKey = aws.ToString(o.Key)
				objs = append(objs, struct {
					key  string
					size int64
					mod  time.Time
				}{key: lastKey, size: sz, mod: mt})
			}
			appendPage(cps, objs)
			if page.IsTruncated == nil || !*page.IsTruncated {
				break
			}
			nextM := aws.ToString(page.NextMarker)
			if nextM == "" {
				nextM = lastKey
			}
			if nextM == "" {
				break
			}
			marker = aws.String(nextM)
		}
	}

	sortFileEntries(entries)
	return entries, nil
}

func (s *S3VFSSession) Stat(ctx context.Context, p string) (FileEntry, error) {
	norm := normalizeCloudVFSPath(p)
	if norm == "/" {
		return FileEntry{Name: "/", Path: "/", IsDir: true, Mode: fs.ModeDir | 0755}, nil
	}
	bkt, key, err := s.resolveBucketAndKey(norm)
	if err != nil {
		return FileEntry{}, err
	}
	cli := s.clientForBucket(ctx, bkt)
	if key == "" {
		if _, hErr := cli.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(bkt)}); hErr == nil {
			return FileEntry{Name: bkt, Path: "/" + bkt, IsDir: true, Mode: fs.ModeDir | 0755}, nil
		}
		if probeBucketReadable(ctx, cli, bkt, "") == nil {
			return FileEntry{Name: bkt, Path: "/" + bkt, IsDir: true, Mode: fs.ModeDir | 0755}, nil
		}
		return FileEntry{}, fs.ErrNotExist
	}
	head, err := cli.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bkt),
		Key:    aws.String(key),
	})
	if err == nil {
		var sz int64
		if head.ContentLength != nil {
			sz = *head.ContentLength
		}
		var mt time.Time
		if head.LastModified != nil {
			mt = *head.LastModified
		}
		return FileEntry{
			Name:    path.Base(norm),
			Path:    norm,
			Size:    sz,
			Mode:    0644,
			ModTime: mt,
			IsDir:   false,
		}, nil
	}

	dirMarker := strings.TrimSuffix(key, "/") + "/"
	if _, mErr := cli.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bkt),
		Key:    aws.String(dirMarker),
	}); mErr == nil {
		return FileEntry{
			Name:  path.Base(norm),
			Path:  norm,
			Mode:  fs.ModeDir | 0755,
			IsDir: true,
		}, nil
	}

	maxKeys := int32(1)
	delim := "/"
	page, lErr := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String(bkt),
		Prefix:    aws.String(dirMarker),
		Delimiter: aws.String(delim),
		MaxKeys:   &maxKeys,
	})
	if lErr != nil && isS3NotImplemented(lErr) {
		v1Page, v1Err := cli.ListObjects(ctx, &s3.ListObjectsInput{
			Bucket:    aws.String(bkt),
			Prefix:    aws.String(dirMarker),
			Delimiter: aws.String(delim),
			MaxKeys:   &maxKeys,
		})
		if v1Err == nil && (len(v1Page.Contents) > 0 || len(v1Page.CommonPrefixes) > 0) {
			return FileEntry{
				Name:  path.Base(norm),
				Path:  norm,
				Mode:  fs.ModeDir | 0755,
				IsDir: true,
			}, nil
		}
	} else if lErr == nil && (len(page.Contents) > 0 || len(page.CommonPrefixes) > 0) {
		return FileEntry{
			Name:  path.Base(norm),
			Path:  norm,
			Mode:  fs.ModeDir | 0755,
			IsDir: true,
		}, nil
	}
	return FileEntry{}, fs.ErrNotExist
}

func (s *S3VFSSession) MkdirAll(ctx context.Context, p string, _ fs.FileMode) error {
	norm := normalizeCloudVFSPath(p)
	if norm == "/" {
		return nil
	}
	bkt, key, err := s.resolveBucketAndKey(norm)
	if err != nil {
		return err
	}
	if key == "" {
		return s.CreateBucket(ctx, bkt)
	}
	cli := s.clientForBucket(ctx, bkt)
	markerKey := strings.TrimSuffix(key, "/") + "/"
	_, err = cli.PutObject(ctx, &s3.PutObjectInput{
		Bucket:        aws.String(bkt),
		Key:           aws.String(markerKey),
		Body:          bytes.NewReader(nil),
		ContentLength: aws.Int64(0),
	})
	return err
}

func (s *S3VFSSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	bkt, key, err := s.resolveBucketAndKey(p)
	if err != nil {
		return nil, err
	}
	if bkt == "" || key == "" {
		return nil, errors.New("s3: cannot open bucket root as file")
	}
	cli := s.clientForBucket(ctx, bkt)
	in := &s3.GetObjectInput{
		Bucket: aws.String(bkt),
		Key:    aws.String(key),
	}
	if offset > 0 {
		in.Range = aws.String(fmt.Sprintf("bytes=%d-", offset))
	}
	out, err := cli.GetObject(ctx, in)
	if err != nil {
		if isS3NotFound(err) {
			return nil, fs.ErrNotExist
		}
		return nil, err
	}
	return &meteredReadCloser{rc: out.Body, core: s.core}, nil
}

func (s *S3VFSSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	if opts.Append {
		return nil, errors.New("s3: append mode is not supported by object storage PutObject")
	}
	bkt, key, err := s.resolveBucketAndKey(p)
	if err != nil {
		return nil, err
	}
	if bkt == "" || key == "" {
		return nil, errors.New("s3: open or create a bucket first before uploading files")
	}
	tmpFile, tErr := os.CreateTemp("", "myterm-s3-put-*")
	if tErr != nil {
		return nil, fmt.Errorf("s3 upload temp spool: %w", tErr)
	}
	cli := s.clientForBucket(ctx, bkt)
	ctype := mime.TypeByExtension(strings.ToLower(path.Ext(key)))
	return &tempFileUploadWriter{
		tmp: tmpFile,
		commitFn: func(f *os.File, size int64) error {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			putIn := &s3.PutObjectInput{
				Bucket:        aws.String(bkt),
				Key:           aws.String(key),
				Body:          f,
				ContentLength: aws.Int64(size),
			}
			if ctype != "" {
				putIn.ContentType = aws.String(ctype)
			}
			if _, err := cli.PutObject(ctx, putIn); err != nil {
				return err
			}
			s.core.txBytes.Add(uint64(size))
			return nil
		},
	}, nil
}

func escapeS3KeyPath(key string) string {
	parts := strings.Split(key, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func escapeS3CopySourcePath(bucket, key string) string {
	parts := strings.Split(key, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return url.PathEscape(bucket) + "/" + strings.Join(parts, "/")
}

func (s *S3VFSSession) Rename(ctx context.Context, oldPath, newPath string) error {
	oldBkt, oldKey, err := s.resolveBucketAndKey(oldPath)
	if err != nil {
		return err
	}
	newBkt, newKey, err := s.resolveBucketAndKey(newPath)
	if err != nil {
		return err
	}
	if oldBkt == "" || newBkt == "" || oldKey == "" || newKey == "" {
		return errors.New("s3: bucket-level rename is not supported by S3 API")
	}
	if oldBkt == newBkt && oldKey == newKey {
		return nil
	}
	dstCli := s.clientForBucket(ctx, newBkt)
	srcCli := s.clientForBucket(ctx, oldBkt)

	// Check if oldKey exists directly as a single object
	if _, hErr := srcCli.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(oldBkt),
		Key:    aws.String(oldKey),
	}); hErr == nil {
		if _, cErr := dstCli.CopyObject(ctx, &s3.CopyObjectInput{
			Bucket:     aws.String(newBkt),
			Key:        aws.String(newKey),
			CopySource: aws.String(escapeS3CopySourcePath(oldBkt, oldKey)),
		}); cErr != nil {
			return cErr
		}
		return s.deleteSingleKey(ctx, srcCli, oldBkt, oldKey)
	}

	// Otherwise rename an entire folder/prefix tree (`oldKey/...` -> `newKey/...`)
	oldPrefix := strings.TrimSuffix(oldKey, "/") + "/"
	newPrefix := strings.TrimSuffix(newKey, "/") + "/"
	movedCount := 0
	var contToken *string
	for {
		page, lErr := srcCli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(oldBkt),
			Prefix:            aws.String(oldPrefix),
			ContinuationToken: contToken,
		})
		if lErr != nil {
			return lErr
		}
		for _, obj := range page.Contents {
			srcObjKey := aws.ToString(obj.Key)
			dstObjKey := newPrefix + strings.TrimPrefix(srcObjKey, oldPrefix)
			if _, cErr := dstCli.CopyObject(ctx, &s3.CopyObjectInput{
				Bucket:     aws.String(newBkt),
				Key:        aws.String(dstObjKey),
				CopySource: aws.String(escapeS3CopySourcePath(oldBkt, srcObjKey)),
			}); cErr != nil {
				return cErr
			}
			if dErr := s.deleteSingleKey(ctx, srcCli, oldBkt, srcObjKey); dErr != nil {
				return dErr
			}
			movedCount++
		}
		if page.IsTruncated == nil || !*page.IsTruncated || page.NextContinuationToken == nil || aws.ToString(page.NextContinuationToken) == "" {
			break
		}
		contToken = page.NextContinuationToken
	}
	if movedCount == 0 {
		return fs.ErrNotExist
	}
	return nil
}

func (s *S3VFSSession) Remove(ctx context.Context, p string, recursive bool) error {
	bkt, key, err := s.resolveBucketAndKey(p)
	if err != nil {
		return err
	}
	if bkt == "" {
		return errors.New("s3: refusing to delete account root")
	}
	if key == "" {
		if s.bucket != "" {
			return errors.New("s3: refusing to delete scoped bucket root")
		}
		return s.DeleteBucket(ctx, bkt, recursive)
	}
	cli := s.clientForBucket(ctx, bkt)
	if !recursive {
		return s.deleteSingleKey(ctx, cli, bkt, key)
	}
	_ = s.deleteSingleKey(ctx, cli, bkt, key)
	prefix := strings.TrimSuffix(key, "/") + "/"
	var contToken *string
	for {
		page, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(bkt),
			Prefix:            aws.String(prefix),
			ContinuationToken: contToken,
		})
		if err != nil {
			return err
		}
		for _, obj := range page.Contents {
			if dErr := s.deleteSingleKey(ctx, cli, bkt, aws.ToString(obj.Key)); dErr != nil {
				return dErr
			}
		}
		if page.IsTruncated == nil || !*page.IsTruncated || page.NextContinuationToken == nil || aws.ToString(page.NextContinuationToken) == "" {
			break
		}
		contToken = page.NextContinuationToken
	}
	return nil
}

func (s *S3VFSSession) deleteSingleKey(ctx context.Context, cli *s3.Client, bucket, key string) error {
	_, err := cli.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil && !isS3NotFound(err) {
		return err
	}
	return nil
}

func (s *S3VFSSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		s.httpCli.CloseIdleConnections()
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
	})
	return nil
}

// ============================================================================
// 2. Zero-CGO RFC 4918 WebDAV VFS Driver (`webdav://`, `webdavs://`)
// ============================================================================

// WebDAVDriver mounts RFC 4918 WebDAV endpoints (Nextcloud, ownCloud, Synology/QNAP NAS, Nginx/Apache DAV)
// into myterm's Dual-Pane Filer, Resumable Transfer Queue, Directory Diff/Sync, and Code Editor.
type WebDAVDriver struct{}

// NewWebDAVDriver constructs a pure-Go WebDAV VFS driver.
func NewWebDAVDriver() *WebDAVDriver { return &WebDAVDriver{} }

func (d *WebDAVDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "webdav",
		DisplayName:  "WebDAV / WebDAVS (RFC 4918 Cloud & NAS Drive)",
		Category:     "File System",
		Description:  "Zero-CGO RFC 4918 WebDAV client supporting PROPFIND, streaming PUT, HTTP Range resume, MKCOL, MOVE, and DELETE.",
		Schemes:      []string{"webdav", "webdavs"},
		Capabilities: CapVFS,
	}
}

func (d *WebDAVDriver) Schema() ConfigSchema {
	fields := append([]FieldSpec(nil), []FieldSpec{
		{
			Key:         "host",
			Label:       "WebDAV Server Host",
			Group:       "Basic",
			Placeholder: "cloud.example.com or 192.168.1.10",
			Type:        FieldString,
			Required:    true,
		},
		{
			Key:      "port",
			Label:    "Port",
			Group:    "Basic",
			Type:     FieldInt,
			Default:  443,
			Required: true,
			Min:      Float64Ptr(1),
			Max:      Float64Ptr(65535),
		},
		{
			Key:         "base_path",
			Label:       "WebDAV Endpoint Base Path",
			Group:       "Basic",
			Placeholder: "/dav or /remote.php/dav/files/user",
			Type:        FieldString,
			Default:     "/",
		},
		{
			Key:         "path",
			Label:       "Initial Remote Directory",
			Group:       "Basic",
			Placeholder: "/",
			Type:        FieldString,
			Default:     "/",
		},
		{
			Key:         "user",
			Label:       "Username",
			Group:       "Authentication",
			Placeholder: "ops",
			Type:        FieldString,
		},
		{
			Key:   "password",
			Label: "Password / App Token",
			Group: "Authentication",
			Type:  FieldSecret,
		},
		{
			Key:     "insecure_skip_verify",
			Label:   "Skip TLS Certificate Verification",
			Group:   "Security",
			Type:    FieldBool,
			Default: false,
		},
	}...)
	return ConfigSchema{
		Title:  "WebDAV / WebDAVS File System",
		Fields: append(fields, CommonNetworkPreConnectFields()...),
	}
}

func (d *WebDAVDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	useTLS := req.Scheme == "webdavs"
	if rawTLS, exists := req.Config["tls"]; exists && rawTLS != nil {
		useTLS = req.Config.Bool("tls")
	}
	host := strings.TrimSpace(req.Config.String("host"))
	port := req.Config.Int("port")
	if port <= 0 {
		if useTLS {
			port = 443
		} else {
			port = 80
		}
	}
	basePath := normalizeCloudVFSPath(req.Config.String("base_path"))
	initDir := normalizeCloudVFSPath(req.Config.String("path"))

	sess := &WebDAVSession{
		core:     newSessionCore(req.SessionID, req.Scheme, req.URI, 128),
		httpCli:  newTransportHTTPClient(req.Transport, req.Config.Bool("insecure_skip_verify")),
		useTLS:   useTLS,
		host:     host,
		port:     port,
		basePath: strings.TrimSuffix(basePath, "/"),
		user:     req.Config.String("user"),
		pass:     req.Config.String("password"),
		cwd:      initDir,
	}

	if _, err := sess.propfind(ctx, initDir, "0"); err != nil {
		return nil, fmt.Errorf("webdav connect %s: %w", host, err)
	}
	sess.core.setState(StateConnected, nil)
	return sess, nil
}

// WebDAVSession implements VFSSession over HTTP/HTTPS RFC 4918 WebDAV.
type WebDAVSession struct {
	core      *sessionCore
	httpCli   *http.Client
	useTLS    bool
	host      string
	port      int
	basePath  string
	user      string
	pass      string
	cwd       string
	closeOnce sync.Once
}

var _ VFSSession = (*WebDAVSession)(nil)

func (w *WebDAVSession) ID() string                                        { return w.core.ID() }
func (w *WebDAVSession) Protocol() string                                  { return w.core.Protocol() }
func (w *WebDAVSession) URI() string                                       { return w.core.URI() }
func (w *WebDAVSession) State() SessionState                               { return w.core.State() }
func (w *WebDAVSession) Stats() SessionStats                               { return w.core.statsSnapshot(1) }
func (w *WebDAVSession) OnStateChange(fn func(SessionState, error)) func() { return w.core.OnStateChange(fn) }
func (w *WebDAVSession) Tap(fn func(Frame)) func()                         { return w.core.Tap(fn) }

func (w *WebDAVSession) Pwd(_ context.Context) (string, error) {
	return w.cwd, nil
}

type davMultiStatus struct {
	Responses []davResponse `xml:"response"`
}

type davResponse struct {
	Href     string        `xml:"href"`
	PropStat []davPropStat `xml:"propstat"`
}

type davPropStat struct {
	Status string  `xml:"status"`
	Prop   davProp `xml:"prop"`
}

type davProp struct {
	DisplayName  string          `xml:"displayname"`
	ContentLen   string          `xml:"getcontentlength"`
	LastModified string          `xml:"getlastmodified"`
	ResourceType davResourceType `xml:"resourcetype"`
}

type davResourceType struct {
	Collection *struct{} `xml:"collection"`
}

func (w *WebDAVSession) ReadDir(ctx context.Context, dirPath string) ([]FileEntry, error) {
	norm := normalizeCloudVFSPath(dirPath)
	items, err := w.propfind(ctx, norm, "1")
	if err != nil {
		return nil, err
	}
	var out []FileEntry
	for _, ent := range items {
		if normalizeCloudVFSPath(ent.Path) == norm {
			continue
		}
		out = append(out, ent)
	}
	sortFileEntries(out)
	return out, nil
}

func (w *WebDAVSession) Stat(ctx context.Context, p string) (FileEntry, error) {
	norm := normalizeCloudVFSPath(p)
	items, err := w.propfind(ctx, norm, "0")
	if err != nil {
		return FileEntry{}, err
	}
	if len(items) == 0 {
		return FileEntry{}, fs.ErrNotExist
	}
	ent := items[0]
	ent.Path = norm
	if norm == "/" {
		ent.Name = "/"
	} else {
		ent.Name = path.Base(norm)
	}
	return ent, nil
}

func (w *WebDAVSession) MkdirAll(ctx context.Context, p string, _ fs.FileMode) error {
	norm := normalizeCloudVFSPath(p)
	if norm == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		req, err := w.newRequest(ctx, "MKCOL", cur, nil)
		if err != nil {
			return err
		}
		resp, err := w.httpCli.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode != http.StatusMethodNotAllowed {
			return fmt.Errorf("webdav MKCOL %q: HTTP %d", cur, resp.StatusCode)
		}
	}
	return nil
}

func (w *WebDAVSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	norm := normalizeCloudVFSPath(p)
	req, err := w.newRequest(ctx, http.MethodGet, norm, nil)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	resp, err := w.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, fs.ErrNotExist
	}
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("webdav GET %q: HTTP %d: %s", norm, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return &meteredReadCloser{rc: resp.Body, core: w.core}, nil
}

func (w *WebDAVSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	if opts.Append {
		return nil, errors.New("webdav: append mode is not supported by HTTP PUT")
	}
	norm := normalizeCloudVFSPath(p)
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)

	go func() {
		req, err := w.newRequest(ctx, http.MethodPut, norm, pr)
		if err != nil {
			_ = pr.CloseWithError(err)
			errCh <- err
			return
		}
		resp, err := w.httpCli.Do(req)
		if err != nil {
			_ = pr.CloseWithError(err)
			errCh <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			errCh <- fmt.Errorf("webdav PUT %q: HTTP %d: %s", norm, resp.StatusCode, strings.TrimSpace(string(b)))
			return
		}
		errCh <- nil
	}()

	return &streamingPipeUploadWriter{
		pw:    pw,
		errCh: errCh,
		core:  w.core,
	}, nil
}

func (w *WebDAVSession) Rename(ctx context.Context, oldPath, newPath string) error {
	req, err := w.newRequest(ctx, "MOVE", normalizeCloudVFSPath(oldPath), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Destination", w.resolveURL(normalizeCloudVFSPath(newPath)))
	req.Header.Set("Overwrite", "T")
	resp, err := w.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webdav MOVE %q -> %q: HTTP %d", oldPath, newPath, resp.StatusCode)
	}
	return nil
}

func (w *WebDAVSession) Remove(ctx context.Context, p string, _ bool) error {
	req, err := w.newRequest(ctx, http.MethodDelete, normalizeCloudVFSPath(p), nil)
	if err != nil {
		return err
	}
	resp, err := w.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fs.ErrNotExist
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webdav DELETE %q: HTTP %d", p, resp.StatusCode)
	}
	return nil
}

func (w *WebDAVSession) Chmod(_ context.Context, _ string, _ fs.FileMode) error {
	return nil
}

func (w *WebDAVSession) Close() error {
	w.closeOnce.Do(func() {
		w.core.setState(StateClosing, nil)
		w.httpCli.CloseIdleConnections()
		w.core.closeRing()
		w.core.setState(StateClosed, nil)
	})
	return nil
}

func (w *WebDAVSession) resolveURL(relPath string) string {
	scheme := "http"
	defaultPort := 80
	if w.useTLS {
		scheme = "https"
		defaultPort = 443
	}
	hostPort := w.host
	if w.port > 0 && w.port != defaultPort {
		hostPort = net.JoinHostPort(w.host, strconv.Itoa(w.port))
	}
	fullPath := w.basePath + normalizeCloudVFSPath(relPath)
	if fullPath == "" {
		fullPath = "/"
	}
	return scheme + "://" + hostPort + escapeS3KeyPath(fullPath)
}

func (w *WebDAVSession) newRequest(ctx context.Context, method, relPath string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, w.resolveURL(relPath), body)
	if err != nil {
		return nil, err
	}
	if w.user != "" || w.pass != "" {
		req.SetBasicAuth(w.user, w.pass)
	}
	return req, nil
}

const davPropfindBody = `<?xml version="1.0" encoding="utf-8"?>` +
	`<D:propfind xmlns:D="DAV:"><D:prop>` +
	`<D:displayname/><D:getcontentlength/><D:getlastmodified/><D:resourcetype/>` +
	`</D:prop></D:propfind>`

func (w *WebDAVSession) propfind(ctx context.Context, relPath, depth string) ([]FileEntry, error) {
	req, err := w.newRequest(ctx, "PROPFIND", relPath, strings.NewReader(davPropfindBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Depth", depth)
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")

	resp, err := w.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fs.ErrNotExist
	}
	rawXML, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("webdav PROPFIND %q: HTTP %d: %s", relPath, resp.StatusCode, strings.TrimSpace(string(rawXML)))
	}

	var ms davMultiStatus
	if err := xml.Unmarshal(rawXML, &ms); err != nil {
		return nil, fmt.Errorf("webdav xml parse: %w", err)
	}

	var entries []FileEntry
	for _, r := range ms.Responses {
		rawHref := strings.TrimSpace(r.Href)
		if u, uErr := url.Parse(rawHref); uErr == nil && u.Path != "" {
			rawHref = u.Path
		}
		if dec, dErr := url.PathUnescape(rawHref); dErr == nil {
			rawHref = dec
		}
		if w.basePath != "" && strings.HasPrefix(rawHref, w.basePath) {
			rawHref = strings.TrimPrefix(rawHref, w.basePath)
		}
		itemPath := normalizeCloudVFSPath(rawHref)

		var chosen davProp
		found200 := false
		for _, ps := range r.PropStat {
			if strings.Contains(ps.Status, "200") || ps.Status == "" {
				chosen = ps.Prop
				found200 = true
				break
			}
		}
		if !found200 && len(r.PropStat) > 0 {
			chosen = r.PropStat[0].Prop
		}

		isDir := chosen.ResourceType.Collection != nil || strings.HasSuffix(strings.TrimSpace(r.Href), "/")
		sz, _ := strconv.ParseInt(strings.TrimSpace(chosen.ContentLen), 10, 64)
		mt, _ := http.ParseTime(strings.TrimSpace(chosen.LastModified))
		if mt.IsZero() {
			mt, _ = time.Parse(time.RFC1123Z, strings.TrimSpace(chosen.LastModified))
		}
		mode := fs.FileMode(0644)
		if isDir {
			mode = fs.ModeDir | 0755
		}
		name := path.Base(itemPath)
		if itemPath == "/" {
			name = "/"
		}
		entries = append(entries, FileEntry{
			Name:    name,
			Path:    itemPath,
			Size:    sz,
			Mode:    mode,
			ModTime: mt,
			IsDir:   isDir,
		})
	}
	return entries, nil
}

// --- Shared Cloud VFS Helpers ---

func newTransportHTTPClient(transport TransportDialer, insecureTLS bool) *http.Client {
	if transport == nil {
		transport = NewDirectTransport(DirectOptions{Timeout: 15 * time.Second})
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return transport.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureTLS,
		},
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{Transport: tr}
}

func normalizeCloudVFSPath(p string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if clean == "" || clean == "." {
		return "/"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	clean = path.Clean(clean)
	if clean == "." {
		return "/"
	}
	return clean
}

func sortFileEntries(entries []FileEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}

type meteredReadCloser struct {
	rc   io.ReadCloser
	core *sessionCore
}

func (m *meteredReadCloser) Read(p []byte) (int, error) {
	n, err := m.rc.Read(p)
	if n > 0 && m.core != nil {
		m.core.rxBytes.Add(uint64(n))
	}
	return n, err
}

func (m *meteredReadCloser) Close() error { return m.rc.Close() }

type tempFileUploadWriter struct {
	tmp      *os.File
	size     int64
	commitFn func(*os.File, int64) error
	closed   bool
}

func (w *tempFileUploadWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, ErrSessionClosed
	}
	n, err := w.tmp.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *tempFileUploadWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	name := w.tmp.Name()
	defer func() {
		_ = w.tmp.Close()
		_ = os.Remove(name)
	}()
	if err := w.tmp.Sync(); err != nil {
		return err
	}
	return w.commitFn(w.tmp, w.size)
}

type streamingPipeUploadWriter struct {
	pw     *io.PipeWriter
	errCh  <-chan error
	core   *sessionCore
	closed bool
}

func (s *streamingPipeUploadWriter) Write(p []byte) (int, error) {
	n, err := s.pw.Write(p)
	if n > 0 && s.core != nil {
		s.core.txBytes.Add(uint64(n))
	}
	return n, err
}

func (s *streamingPipeUploadWriter) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	_ = s.pw.Close()
	return <-s.errCh
}
