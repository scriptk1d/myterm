package s3vendor_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/s3vendor"
)

func TestMultiVendorEndpointNormalizationAndQuirks(t *testing.T) {
	if len(s3vendor.Vendors()) != 10 {
		t.Fatalf("expected 10 S3 vendors, got %d", len(s3vendor.Vendors()))
	}

	// 1. MinIO / Custom MUST NOT embed `:9000` inside Host or double-join `[127.0.0.1:9000]:9000`
	host, _, ps := s3vendor.ResolveEndpoint("custom", "", "", "")
	if host != "127.0.0.1" || !ps {
		t.Fatalf("expected clean MinIO host '127.0.0.1' without port, got %q (ps=%v)", host, ps)
	}
	normMinIO := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor: "custom",
		Host:   "http://127.0.0.1:9000/my-local-bkt",
		Port:   9000,
	})
	if normMinIO.Host != "127.0.0.1" || normMinIO.Port != 9000 || normMinIO.UseTLS || !normMinIO.UsePathStyle || normMinIO.Bucket != "my-local-bkt" || normMinIO.BaseEndpoint != "http://127.0.0.1:9000" {
		t.Fatalf("unexpected MinIO normalization: %+v", normMinIO)
	}

	// 2. Cloudflare R2: typing AccountID after preset sets `r2.cloudflarestorage.com` MUST resolve `<account_id>.r2.cloudflarestorage.com`
	normR2 := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:         "r2",
		Host:           "r2.cloudflarestorage.com",
		AccountID:      "023e105f4ecef8ad9ca31a8372d0c353",
		UseTLS:         true,
		HasExplicitTLS: true,
	})
	if normR2.Host != "023e105f4ecef8ad9ca31a8372d0c353.r2.cloudflarestorage.com" || normR2.Region != "auto" || !normR2.UsePathStyle || normR2.BaseEndpoint != "https://023e105f4ecef8ad9ca31a8372d0c353.r2.cloudflarestorage.com" {
		t.Fatalf("unexpected Cloudflare R2 normalization: %+v", normR2)
	}

	// 3. Alibaba Cloud OSS: pasting `<bucket>.oss-cn-shanghai.aliyuncs.com` strips bucket, extracts `cn-shanghai`, and enforces `UsePathStyle=false` even if `PathStyle: true` was passed!
	normOSS := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:          "aws", // even if user forgot to switch dropdown from AWS!
		Host:            "https://prod-assets.oss-cn-shanghai.aliyuncs.com",
		PathStyle:       true,
		HasExplicitPath: true,
	})
	if normOSS.Vendor != "oss" || normOSS.Host != "oss-cn-shanghai.aliyuncs.com" || normOSS.Bucket != "prod-assets" || normOSS.Region != "cn-shanghai" || normOSS.UsePathStyle {
		t.Fatalf("unexpected Alibaba Cloud OSS normalization: %+v", normOSS)
	}

	// 4. Tencent Cloud COS: pasting `<bucket-appid>.cos.ap-guangzhou.myqcloud.com` strips bucket, extracts `ap-guangzhou`, and enforces `UsePathStyle=false`!
	normCOS := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:          "cos",
		Host:            "media-1251234567.cos.ap-guangzhou.myqcloud.com",
		PathStyle:       true,
		HasExplicitPath: true,
	})
	if normCOS.Vendor != "cos" || normCOS.Host != "cos.ap-guangzhou.myqcloud.com" || normCOS.Bucket != "media-1251234567" || normCOS.Region != "ap-guangzhou" || normCOS.UsePathStyle {
		t.Fatalf("unexpected Tencent Cloud COS normalization: %+v", normCOS)
	}

	// 5. Standard AWS S3 leaves BaseEndpoint == "" so native AWS multi-region resolution runs, with UsePathStyle == false
	normAWS := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor: "aws",
		Host:   "s3.ap-southeast-1.amazonaws.com",
		Region: "ap-southeast-1",
	})
	if normAWS.BaseEndpoint != "" || normAWS.UsePathStyle || !normAWS.UseTLS {
		t.Fatalf("expected standard AWS S3 to use native SDK endpoint resolution & virtual-host style, got %+v", normAWS)
	}
}

func TestCreateBucketVendorXMLRulesAndPresign(t *testing.T) {
	var sawBodyBytes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sawBodyBytes.Store(int64(len(b)))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx := context.Background()
	cli, err := s3vendor.NewS3Client(ctx, s3vendor.ClientOptions{
		Region:          "cn-hangzhou",
		AccessKeyID:     "LTAI_TEST",
		SecretAccessKey: "SK_TEST",
		BaseEndpoint:    srv.URL,
		UsePathStyle:    true,
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	// OSS / COS / R2 CreateBucket MUST send empty body (0 bytes, no AWS <LocationConstraint> XML)
	if err := s3vendor.CreateBucketForVendor(ctx, cli, "oss", "oss-demo", "cn-hangzhou"); err != nil {
		t.Fatalf("CreateBucketForVendor(oss): %v", err)
	}
	if sawBodyBytes.Load() != 0 {
		t.Fatalf("expected 0-byte body (no LocationConstraint XML) for OSS CreateBucket, got %d bytes", sawBodyBytes.Load())
	}

	// AWS non-us-east-1 CreateBucket MUST send <CreateBucketConfiguration> XML
	if err := s3vendor.CreateBucketForVendor(ctx, cli, "aws", "aws-demo", "ap-southeast-1"); err != nil {
		t.Fatalf("CreateBucketForVendor(aws): %v", err)
	}
	if sawBodyBytes.Load() == 0 {
		t.Fatal("expected LocationConstraint XML body for AWS ap-southeast-1 CreateBucket")
	}

	getURL, err := s3vendor.PresignDownloadURL(ctx, cli, "aws-demo", "logs/app.log", 30*time.Minute)
	if err != nil || !strings.Contains(getURL, "X-Amz-Signature=") {
		t.Fatalf("PresignDownloadURL failed: %q (%v)", getURL, err)
	}
	putURL, err := s3vendor.PresignUploadURL(ctx, cli, "aws-demo", "logs/upload.bin", 15*time.Minute)
	if err != nil || !strings.Contains(putURL, "X-Amz-Signature=") {
		t.Fatalf("PresignUploadURL failed: %q (%v)", putURL, err)
	}
}
