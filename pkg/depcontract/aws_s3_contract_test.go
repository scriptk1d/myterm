// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

func TestAWSS3Contract(t *testing.T) {
	var mu sync.Mutex
	objects := make(map[string][]byte)
	var sawSigV4 bool
	var sawPathStyle bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
			mu.Lock()
			sawSigV4 = true
			mu.Unlock()
		}
		if r.URL.Path == "/" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets><Bucket><Name>myterm-bucket</Name></Bucket></Buckets>
</ListAllMyBucketsResult>`)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/myterm-bucket") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchBucket</Code><Message>bucket not found</Message></Error>`)
			return
		}
		mu.Lock()
		sawPathStyle = true
		mu.Unlock()

		key := strings.TrimPrefix(r.URL.Path, "/myterm-bucket")
		key = strings.TrimPrefix(key, "/")

		if key == "" && r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			token := r.URL.Query().Get("continuation-token")
			w.Header().Set("Content-Type", "application/xml")
			if token == "" {
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>myterm-bucket</Name>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok-2</NextContinuationToken>
  <Contents><Key>a.txt</Key><Size>5</Size></Contents>
  <CommonPrefixes><Prefix>dir/</Prefix></CommonPrefixes>
</ListBucketResult>`)
			} else {
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>myterm-bucket</Name>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>b.txt</Key><Size>3</Size></Contents>
</ListBucketResult>`)
			}
			return
		}

		switch r.Method {
		case http.MethodPut:
			if copySrc := r.Header.Get("X-Amz-Copy-Source"); copySrc != "" {
				if unescaped, err := url.PathUnescape(copySrc); err == nil {
					copySrc = unescaped
				}
				srcKey := strings.TrimPrefix(strings.TrimPrefix(copySrc, "/"), "myterm-bucket/")
				mu.Lock()
				data, ok := objects[srcKey]
				if ok {
					objects[key] = append([]byte(nil), data...)
				}
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/xml")
				_, _ = io.WriteString(w, `<CopyObjectResult><ETag>"mock-etag"</ETag></CopyObjectResult>`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`)
				return
			}
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=0-3") && len(data) >= 4 {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-3/%d", len(data)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(data[:4])
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodHead:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", "SECRETEXAMPLE", "")),
	)
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(srv.URL)
		o.UsePathStyle = true
	})

	buckets, err := client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil || len(buckets.Buckets) != 1 || aws.ToString(buckets.Buckets[0].Name) != "myterm-bucket" {
		t.Fatalf("ListBuckets mismatch: %v %+v", err, buckets)
	}

	page1, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:    aws.String("myterm-bucket"),
		Delimiter: aws.String("/"),
	})
	if err != nil || !aws.ToBool(page1.IsTruncated) || len(page1.CommonPrefixes) != 1 {
		t.Fatalf("ListObjectsV2 page1 mismatch: %v %+v", err, page1)
	}
	page2, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:            aws.String("myterm-bucket"),
		ContinuationToken: page1.NextContinuationToken,
	})
	if err != nil || aws.ToBool(page2.IsTruncated) || len(page2.Contents) != 1 {
		t.Fatalf("ListObjectsV2 page2 mismatch: %v %+v", err, page2)
	}

	// Zero-byte folder marker.
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("folder/"),
		Body:   bytes.NewReader(nil),
	}); err != nil {
		t.Fatalf("PutObject folder marker: %v", err)
	}

	payload := []byte("myterm-s3-contract-bytes")
	if _, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("folder/item.txt"),
		Body:   bytes.NewReader(payload),
	}); err != nil {
		t.Fatalf("PutObject item: %v", err)
	}

	head, err := client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("folder/item.txt"),
	})
	if err != nil || aws.ToInt64(head.ContentLength) != int64(len(payload)) {
		t.Fatalf("HeadObject mismatch: %v %+v", err, head)
	}

	gotRng, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("folder/item.txt"),
		Range:  aws.String("bytes=0-3"),
	})
	if err != nil {
		t.Fatalf("GetObject range: %v", err)
	}
	rngBytes, _ := io.ReadAll(gotRng.Body)
	_ = gotRng.Body.Close()
	if string(rngBytes) != "myte" {
		t.Fatalf("GetObject range mismatch: got %q want myte", rngBytes)
	}

	if _, err := client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket:     aws.String("myterm-bucket"),
		CopySource: aws.String("myterm-bucket/folder/item.txt"),
		Key:        aws.String("folder/item-copy.txt"),
	}); err != nil {
		t.Fatalf("CopyObject: %v", err)
	}

	if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("folder/item-copy.txt"),
	}); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}

	_, missingErr := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String("myterm-bucket"),
		Key:    aws.String("does-not-exist"),
	})
	var apiErr smithy.APIError
	if !errors.As(missingErr, &apiErr) || apiErr.ErrorCode() != "NoSuchKey" {
		t.Fatalf("expected smithy.APIError NoSuchKey, got %v", missingErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawSigV4 {
		t.Fatal("expected AWS4-HMAC-SHA256 SigV4 Authorization header")
	}
	if !sawPathStyle {
		t.Fatal("expected path-style URL routing for S3-compatible endpoints")
	}
}
