/**
 * @file s3vendor.go
 * @brief Pure-Go Multi-Vendor S3 Object Storage endpoint normalizer, preset resolver, multi-region client loader,
 *        bucket lifecycle manager, and Presigned URL generator powered by `github.com/aws/aws-sdk-go-v2/service/s3`
 *        across AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage (S3 HMAC),
 *        DigitalOcean Spaces, Hetzner Object Storage, Backblaze B2, Wasabi, and MinIO / Custom S3.
 * @ingroup s3vendor
 */
package s3vendor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// VendorSpec describes endpoint formatting, default TLS/port, and addressing rules for an S3-compatible storage vendor.
type VendorSpec struct {
	ID                    string
	DisplayName           string
	ShortLabel            string
	DefaultRegion         string
	DefaultPort           int
	DefaultTLS            bool
	DefaultPathStyle      bool
	ForceVirtualHostOnly  bool // True for Alibaba Cloud OSS & Tencent Cloud COS which reject path-style with 403
	OmitCreateLocationXML bool // True for OSS, COS, R2, and GCS which reject AWS CreateBucketConfiguration XML
	NeedsAccountID        bool
	RegionHint            string
	HostExample           string
}

// Vendors returns all 10 built-in S3-compatible object storage vendor profiles.
func Vendors() []VendorSpec {
	return []VendorSpec{
		{
			ID:               "aws",
			DisplayName:      "Amazon S3 (AWS)",
			ShortLabel:       "AWS S3",
			DefaultRegion:    "ap-southeast-1",
			DefaultPort:      443,
			DefaultTLS:       true,
			DefaultPathStyle: false,
			RegionHint:       "us-east-1, ap-southeast-1, eu-central-1",
			HostExample:      "s3.ap-southeast-1.amazonaws.com",
		},
		{
			ID:                    "r2",
			DisplayName:           "Cloudflare R2",
			ShortLabel:            "Cloudflare R2",
			DefaultRegion:         "auto",
			DefaultPort:           443,
			DefaultTLS:            true,
			DefaultPathStyle:      true,
			OmitCreateLocationXML: true,
			NeedsAccountID:        true,
			RegionHint:            "auto",
			HostExample:           "<account_id>.r2.cloudflarestorage.com",
		},
		{
			ID:                    "oss",
			DisplayName:           "Alibaba Cloud OSS (S3 Compatible)",
			ShortLabel:            "Aliyun OSS",
			DefaultRegion:         "cn-hangzhou",
			DefaultPort:           443,
			DefaultTLS:            true,
			DefaultPathStyle:      false,
			ForceVirtualHostOnly:  true,
			OmitCreateLocationXML: true,
			RegionHint:            "cn-hangzhou, cn-shanghai, cn-beijing, ap-southeast-1",
			HostExample:           "oss-cn-hangzhou.aliyuncs.com",
		},
		{
			ID:                    "cos",
			DisplayName:           "Tencent Cloud COS (S3 Compatible)",
			ShortLabel:            "Tencent COS",
			DefaultRegion:         "ap-singapore",
			DefaultPort:           443,
			DefaultTLS:            true,
			DefaultPathStyle:      false,
			ForceVirtualHostOnly:  true,
			OmitCreateLocationXML: true,
			RegionHint:            "ap-guangzhou, ap-shanghai, ap-beijing, ap-singapore",
			HostExample:           "cos.ap-singapore.myqcloud.com",
		},
		{
			ID:                    "gcs",
			DisplayName:           "Google Cloud Storage (S3 Interop HMAC)",
			ShortLabel:            "GCS S3",
			DefaultRegion:         "auto",
			DefaultPort:           443,
			DefaultTLS:            true,
			DefaultPathStyle:      true,
			OmitCreateLocationXML: true,
			RegionHint:            "auto",
			HostExample:           "storage.googleapis.com",
		},
		{
			ID:               "spaces",
			DisplayName:      "DigitalOcean Spaces",
			ShortLabel:       "DO Spaces",
			DefaultRegion:    "sgp1",
			DefaultPort:      443,
			DefaultTLS:       true,
			DefaultPathStyle: false,
			RegionHint:       "nyc3, sfo3, ams3, sgp1, fra1",
			HostExample:      "sgp1.digitaloceanspaces.com",
		},
		{
			ID:               "hetzner",
			DisplayName:      "Hetzner Object Storage",
			ShortLabel:       "Hetzner S3",
			DefaultRegion:    "fsn1",
			DefaultPort:      443,
			DefaultTLS:       true,
			DefaultPathStyle: false,
			RegionHint:       "fsn1, nbg1, hel1",
			HostExample:      "fsn1.your-objectstorage.com",
		},
		{
			ID:               "b2",
			DisplayName:      "Backblaze B2 Cloud Storage",
			ShortLabel:       "Backblaze B2",
			DefaultRegion:    "us-west-004",
			DefaultPort:      443,
			DefaultTLS:       true,
			DefaultPathStyle: true,
			RegionHint:       "us-west-004, eu-central-003",
			HostExample:      "s3.us-west-004.backblazeb2.com",
		},
		{
			ID:               "wasabi",
			DisplayName:      "Wasabi Hot Cloud Storage",
			ShortLabel:       "Wasabi",
			DefaultRegion:    "ap-southeast-1",
			DefaultPort:      443,
			DefaultTLS:       true,
			DefaultPathStyle: true,
			RegionHint:       "us-east-1, eu-central-1, ap-southeast-1",
			HostExample:      "s3.ap-southeast-1.wasabisys.com",
		},
		{
			ID:               "custom",
			DisplayName:      "MinIO / RustFS / Ceph RGW / Custom S3",
			ShortLabel:       "MinIO / Custom",
			DefaultRegion:    "us-east-1",
			DefaultPort:      9000,
			DefaultTLS:       false,
			DefaultPathStyle: true,
			RegionHint:       "us-east-1",
			HostExample:      "127.0.0.1 or s3.internal.corp",
		},
	}
}

// LookupVendor returns the VendorSpec for id (defaulting to `"custom"` if unrecognized).
func LookupVendor(id string) VendorSpec {
	clean := strings.ToLower(strings.TrimSpace(id))
	for _, v := range Vendors() {
		if v.ID == clean {
			return v
		}
	}
	return Vendors()[len(Vendors())-1]
}

func isValidCloudDNSLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func asciiToLower(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// ResolveEndpoint derives the canonical S3 endpoint hostname (without inline `:port`), signing region, and path-style flag for a vendor.
func ResolveEndpoint(vendorID, region, accountID, customHost string) (host string, resolvedRegion string, pathStyle bool) {
	v := LookupVendor(vendorID)
	reg := strings.TrimSpace(region)
	if reg != "" && !isValidCloudDNSLabel(reg) {
		reg = ""
	}
	if reg == "" {
		reg = v.DefaultRegion
	}
	acc := strings.TrimSpace(accountID)
	if acc != "" && !isValidCloudDNSLabel(acc) {
		acc = ""
	}
	ch, _ := splitCleanHostAndPort(customHost)
	ps := v.DefaultPathStyle

	switch v.ID {
	case "aws":
		if ch != "" &&
			!strings.HasSuffix(ch, ".r2.cloudflarestorage.com") &&
			!strings.EqualFold(ch, "r2.cloudflarestorage.com") &&
			!strings.HasSuffix(ch, ".aliyuncs.com") &&
			!strings.HasSuffix(ch, ".myqcloud.com") &&
			!strings.HasSuffix(ch, ".digitaloceanspaces.com") &&
			!strings.HasSuffix(ch, ".your-objectstorage.com") &&
			!strings.HasSuffix(ch, ".backblazeb2.com") &&
			!strings.HasSuffix(ch, ".wasabisys.com") &&
			!strings.EqualFold(ch, "storage.googleapis.com") &&
			!strings.HasPrefix(ch, "s3.") &&
			!strings.EqualFold(ch, "s3.amazonaws.com") {
			host = ch
		} else if reg == "" || reg == "us-east-1" || reg == "auto" {
			host = "s3.amazonaws.com"
			if reg == "auto" || reg == "" {
				reg = "us-east-1"
			}
		} else if strings.HasPrefix(reg, "cn-") {
			host = fmt.Sprintf("s3.%s.amazonaws.com.cn", reg)
		} else {
			host = fmt.Sprintf("s3.%s.amazonaws.com", reg)
		}
	case "r2":
		reg = "auto"
		if acc != "" {
			host = fmt.Sprintf("%s.r2.cloudflarestorage.com", acc)
		} else if strings.HasSuffix(strings.ToLower(ch), ".r2.cloudflarestorage.com") && !strings.HasPrefix(ch, "<") {
			host = ch
		} else {
			host = "r2.cloudflarestorage.com"
		}
	case "oss":
		cleanReg := strings.TrimPrefix(reg, "oss-")
		if cleanReg == "" || cleanReg == "us-east-1" || cleanReg == "auto" {
			cleanReg = v.DefaultRegion
		}
		host = fmt.Sprintf("oss-%s.aliyuncs.com", cleanReg)
		reg = cleanReg
		ps = false
	case "cos":
		cleanReg := strings.TrimPrefix(reg, "cos.")
		if cleanReg == "" || cleanReg == "us-east-1" || cleanReg == "auto" {
			cleanReg = v.DefaultRegion
		}
		host = fmt.Sprintf("cos.%s.myqcloud.com", cleanReg)
		reg = cleanReg
		ps = false
	case "gcs":
		host = "storage.googleapis.com"
		if reg == "" || reg == "us-east-1" {
			reg = "auto"
		}
	case "spaces":
		if reg == "" || reg == "us-east-1" || reg == "auto" {
			reg = v.DefaultRegion
		}
		host = fmt.Sprintf("%s.digitaloceanspaces.com", reg)
	case "hetzner":
		if reg == "" || reg == "us-east-1" || reg == "auto" {
			reg = v.DefaultRegion
		}
		host = fmt.Sprintf("%s.your-objectstorage.com", reg)
	case "b2":
		if reg == "" || reg == "us-east-1" || reg == "auto" {
			reg = v.DefaultRegion
		}
		host = fmt.Sprintf("s3.%s.backblazeb2.com", reg)
	case "wasabi":
		if reg == "" || reg == "auto" {
			reg = v.DefaultRegion
		}
		if reg == "us-east-1" {
			host = "s3.wasabisys.com"
		} else {
			host = fmt.Sprintf("s3.%s.wasabisys.com", reg)
		}
	default:
		host = ch
		if host == "" {
			host = "127.0.0.1"
		}
	}
	return host, reg, ps
}

// InferVendorFromHost inspects an S3 hostname or URL and returns the matching vendor ID (`aws`, `r2`, `oss`, `cos`, etc.).
func InferVendorFromHost(host string) string {
	h, _ := splitCleanHostAndPort(host)
	h = strings.ToLower(strings.TrimSpace(h))
	switch {
	case strings.Contains(h, "r2.cloudflarestorage.com"):
		return "r2"
	case strings.Contains(h, ".aliyuncs.com"):
		return "oss"
	case strings.Contains(h, ".myqcloud.com"):
		return "cos"
	case strings.Contains(h, "storage.googleapis.com"):
		return "gcs"
	case strings.Contains(h, ".digitaloceanspaces.com"):
		return "spaces"
	case strings.Contains(h, ".your-objectstorage.com"):
		return "hetzner"
	case strings.Contains(h, ".backblazeb2.com"):
		return "b2"
	case strings.Contains(h, ".wasabisys.com"):
		return "wasabi"
	case h == "" || strings.Contains(h, "amazonaws.com"):
		return "aws"
	default:
		return "custom"
	}
}

// EndpointInput carries raw user-entered S3 connection fields from a dialog, URI, or bookmark.
type EndpointInput struct {
	Vendor          string
	Host            string
	Port            int
	Region          string
	AccountID       string
	Bucket          string
	UseTLS          bool
	HasExplicitTLS  bool
	PathStyle       bool
	HasExplicitPath bool
}

// NormalizedEndpoint holds the sanitized, vendor-verified S3 connection parameters ready for `NewS3Client` and URI formatting.
type NormalizedEndpoint struct {
	Vendor       string
	Host         string // Clean hostname or IP without scheme or `:port`
	Port         int
	Region       string
	AccountID    string
	Bucket       string
	UseTLS       bool
	UsePathStyle bool
	BaseEndpoint string // Full `http(s)://host[:port]`, or `""` when standard AWS SDK endpoint resolution should run
}

func splitCleanHostAndPort(raw string) (host string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	if h, pStr, err := net.SplitHostPort(s); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
			return strings.Trim(h, "[]"), p
		}
	}
	return strings.Trim(s, "[]"), 0
}

// NormalizeEndpointInput sanitizes full URLs (`https://...`), inline `:port`, Cloudflare R2 `account_id`,
// and console-copied bucket domains (`bucket.oss-region.aliyuncs.com`, `bucket-appid.cos.region.myqcloud.com`,
// `bucket.s3.region.amazonaws.com`, `bucket.region.digitaloceanspaces.com`) so users never suffer from
// double-port (`[127.0.0.1:9000]:9000`), double-bucket (`bkt.bkt.oss-...`), or OSS/COS `403 SecondLevelDomainForbidden` errors.
func NormalizeEndpointInput(in EndpointInput) NormalizedEndpoint {
	rawHost := strings.TrimSpace(in.Host)
	bucket := strings.Trim(strings.TrimSpace(in.Bucket), "/")
	accID := strings.TrimSpace(in.AccountID)
	region := strings.TrimSpace(in.Region)
	port := in.Port
	useTLS := in.UseTLS
	hasTLS := in.HasExplicitTLS

	// 1. Extract scheme, inline port, and trailing `/bucket` if user pasted a full URL into Host
	if strings.Contains(rawHost, "://") {
		if u, err := url.Parse(rawHost); err == nil && u.Host != "" {
			switch strings.ToLower(u.Scheme) {
			case "https", "s3s":
				useTLS = true
				hasTLS = true
			case "http":
				useTLS = false
				hasTLS = true
			}
			if bucket == "" {
				if p := strings.Trim(u.Path, "/"); p != "" {
					bucket = strings.SplitN(p, "/", 2)[0]
				}
			}
			rawHost = u.Host
		}
	} else if slash := strings.IndexByte(rawHost, '/'); slash > 0 {
		tail := strings.Trim(rawHost[slash+1:], "/")
		if bucket == "" && tail != "" {
			bucket = strings.SplitN(tail, "/", 2)[0]
		}
		rawHost = rawHost[:slash]
	}

	cleanHost, inlinePort := splitCleanHostAndPort(rawHost)
	if inlinePort > 0 {
		port = inlinePort
	}

	// 2. Reconcile vendor ID and cleanHost without EVER clobbering custom IPs/domains (e.g. 127.0.0.1, minio.local)
	vendorID := strings.ToLower(strings.TrimSpace(in.Vendor))
	hostVendor := InferVendorFromHost(cleanHost)
	switch {
	case cleanHost != "" && !strings.HasPrefix(cleanHost, "<") && hostVendor == "custom":
		// User entered a custom IP or custom S3 domain (e.g. 127.0.0.1, 192.168.1.10, minio.corp): keep cleanHost intact!
		if vendorID == "" || vendorID == "aws" {
			vendorID = "custom"
		}
	case vendorID == "":
		vendorID = hostVendor
	case cleanHost != "" && !strings.Contains(strings.ToLower(cleanHost), "amazonaws.com") && hostVendor != "custom" && hostVendor != vendorID:
		// User pasted a recognizable non-AWS cloud domain (e.g. *.aliyuncs.com, *.myqcloud.com, *.r2.cloudflarestorage.com) directly into Host
		vendorID = hostVendor
	}
	vSpec := LookupVendor(vendorID)
	vendorID = vSpec.ID

	if !hasTLS {
		useTLS = vSpec.DefaultTLS
	}

	// 3. Extract embedded bucket prefix, region, or R2 account_id using byte-length-preserving ASCII lowercasing
	lowerHost := asciiToLower(cleanHost)
	switch {
	case strings.HasSuffix(lowerHost, ".r2.cloudflarestorage.com"):
		prefix := strings.TrimSuffix(cleanHost, cleanHost[len(cleanHost)-len(".r2.cloudflarestorage.com"):])
		if prefix != "" && !strings.HasPrefix(prefix, "<") {
			parts := strings.Split(prefix, ".")
			if len(parts) == 1 {
				if accID == "" {
					accID = parts[0]
				}
			} else if len(parts) >= 2 {
				if bucket == "" {
					bucket = strings.Join(parts[:len(parts)-1], ".")
				}
				if accID == "" {
					accID = parts[len(parts)-1]
				}
				cleanHost = accID + ".r2.cloudflarestorage.com"
			}
		}
		region = "auto"

	case strings.HasSuffix(lowerHost, ".aliyuncs.com"):
		base := cleanHost[:len(cleanHost)-len(".aliyuncs.com")]
		lowerBase := asciiToLower(base)
		if idx := strings.Index(lowerBase, ".oss-"); idx > 0 {
			bktPart := base[:idx]
			ossPart := base[idx+1:]
			if bucket == "" {
				bucket = bktPart
			}
			cleanHost = ossPart + ".aliyuncs.com"
			lowerBase = asciiToLower(ossPart)
		}
		if strings.HasPrefix(lowerBase, "oss-") {
			extractedReg := strings.TrimSuffix(lowerBase[len("oss-"):], "-internal")
			if extractedReg != "" && (region == "" || region == "us-east-1" || region == "ap-southeast-1" || region == "auto") {
				region = extractedReg
			}
		}

	case strings.HasSuffix(lowerHost, ".myqcloud.com"):
		base := cleanHost[:len(cleanHost)-len(".myqcloud.com")]
		lowerBase := asciiToLower(base)
		if idx := strings.Index(lowerBase, ".cos."); idx > 0 {
			bktPart := base[:idx]
			cosPart := base[idx+1:]
			if bucket == "" {
				bucket = bktPart
			}
			cleanHost = cosPart + ".myqcloud.com"
			lowerBase = asciiToLower(cosPart)
		}
		if strings.HasPrefix(lowerBase, "cos.") {
			extractedReg := lowerBase[len("cos."):]
			if extractedReg != "" && (region == "" || region == "us-east-1" || region == "ap-southeast-1" || region == "auto") {
				region = extractedReg
			}
		}

	case strings.HasSuffix(lowerHost, ".digitaloceanspaces.com"):
		base := cleanHost[:len(cleanHost)-len(".digitaloceanspaces.com")]
		parts := strings.Split(base, ".")
		if len(parts) >= 2 {
			if bucket == "" {
				bucket = strings.Join(parts[:len(parts)-1], ".")
			}
			regPart := parts[len(parts)-1]
			cleanHost = regPart + ".digitaloceanspaces.com"
			if region == "" || region == "us-east-1" || region == "auto" {
				region = regPart
			}
		} else if len(parts) == 1 && parts[0] != "" && (region == "" || region == "us-east-1" || region == "auto") {
			region = parts[0]
		}

	case strings.HasSuffix(lowerHost, ".your-objectstorage.com"):
		base := cleanHost[:len(cleanHost)-len(".your-objectstorage.com")]
		parts := strings.Split(base, ".")
		if len(parts) >= 2 {
			if bucket == "" {
				bucket = strings.Join(parts[:len(parts)-1], ".")
			}
			regPart := parts[len(parts)-1]
			cleanHost = regPart + ".your-objectstorage.com"
			if region == "" || region == "us-east-1" || region == "auto" {
				region = regPart
			}
		} else if len(parts) == 1 && parts[0] != "" && (region == "" || region == "us-east-1" || region == "auto") {
			region = parts[0]
		}

	case strings.HasSuffix(lowerHost, ".backblazeb2.com"):
		base := asciiToLower(cleanHost[:len(cleanHost)-len(".backblazeb2.com")])
		if strings.HasPrefix(base, "s3.") {
			if extractedReg := base[3:]; extractedReg != "" && (region == "" || region == "us-east-1" || region == "auto") {
				region = extractedReg
			}
		}

	case strings.HasSuffix(lowerHost, ".amazonaws.com") || strings.HasSuffix(lowerHost, ".amazonaws.com.cn"):
		awsSuffix := ".amazonaws.com"
		if strings.HasSuffix(lowerHost, ".amazonaws.com.cn") {
			awsSuffix = ".amazonaws.com.cn"
		}
		base := cleanHost[:len(cleanHost)-len(awsSuffix)]
		lowerBase := asciiToLower(base)
		if idx := strings.Index(lowerBase, ".s3."); idx > 0 {
			if bucket == "" {
				bucket = base[:idx]
			}
			s3Part := base[idx+1:]
			cleanHost = s3Part + awsSuffix
			lowerBase = asciiToLower(s3Part)
		} else if strings.HasSuffix(lowerBase, ".s3") {
			if bucket == "" {
				bucket = base[:len(base)-3]
			}
			cleanHost = "s3" + awsSuffix
			lowerBase = "s3"
		}
		if strings.HasPrefix(lowerBase, "s3.") {
			extractedReg := lowerBase[3:]
			if extractedReg != "" && !strings.Contains(extractedReg, ".") && (region == "" || region == "us-east-1" || region == "auto") {
				region = extractedReg
			}
		}
	}

	// 4. Resolve canonical host & region ONLY when cleanHost is empty, placeholder (`<...>`), `r2.cloudflarestorage.com` missing account_id,
	// or a leftover default AWS host (`*.amazonaws.com`) when the user selected a non-AWS cloud vendor (`oss`, `cos`, `r2`, `gcs`, `spaces`, `hetzner`, `b2`, `wasabi`)
	needsVendorEndpoint := cleanHost == "" ||
		strings.HasPrefix(cleanHost, "<") ||
		(vendorID == "r2" && strings.EqualFold(cleanHost, "r2.cloudflarestorage.com")) ||
		(vendorID != "aws" && vendorID != "custom" && strings.Contains(strings.ToLower(cleanHost), "amazonaws.com"))
	if needsVendorEndpoint {
		resHost, resReg, _ := ResolveEndpoint(vendorID, region, accID, "")
		cleanHost = resHost
		region = resReg
	}
	if region == "" {
		region = vSpec.DefaultRegion
	}
	if vendorID == "r2" && isValidCloudDNSLabel(accID) && (cleanHost == "" || strings.EqualFold(cleanHost, "r2.cloudflarestorage.com") || strings.HasPrefix(cleanHost, "<")) {
		cleanHost = accID + ".r2.cloudflarestorage.com"
	}

	// 5. Resolve port
	defPort := 80
	if useTLS {
		defPort = 443
	}
	if port <= 0 {
		if vendorID == "custom" && !useTLS {
			port = vSpec.DefaultPort
		} else {
			port = defPort
		}
	}
	if vendorID != "custom" && useTLS && port == 9000 && inlinePort == 0 {
		port = 443
	}

	// 6. Resolve path-style addressing (strictly false on OSS/COS; default true on IP literals & R2/MinIO/B2/Wasabi/GCS)
	pathStyle := vSpec.DefaultPathStyle
	if in.HasExplicitPath {
		pathStyle = in.PathStyle
	}
	if vSpec.ForceVirtualHostOnly || strings.HasSuffix(strings.ToLower(cleanHost), ".aliyuncs.com") || strings.HasSuffix(strings.ToLower(cleanHost), ".myqcloud.com") {
		pathStyle = false
	} else if net.ParseIP(cleanHost) != nil || strings.EqualFold(cleanHost, "localhost") {
		pathStyle = true
	}

	// 7. Compute BaseEndpoint for `aws-sdk-go-v2/service/s3`
	schemeStr := "http"
	if useTLS {
		schemeStr = "https"
	}
	baseEndpoint := ""
	isStandardAWS := vendorID == "aws" &&
		useTLS &&
		port == 443 &&
		(cleanHost == "" ||
			strings.EqualFold(cleanHost, "s3.amazonaws.com") ||
			(strings.HasPrefix(strings.ToLower(cleanHost), "s3.") &&
				(strings.HasSuffix(strings.ToLower(cleanHost), ".amazonaws.com") || strings.HasSuffix(strings.ToLower(cleanHost), ".amazonaws.com.cn"))))
	if !isStandardAWS && cleanHost != "" {
		hp := cleanHost
		if port > 0 && port != defPort {
			hp = net.JoinHostPort(cleanHost, strconv.Itoa(port))
		} else if strings.Contains(cleanHost, ":") && !strings.HasPrefix(cleanHost, "[") {
			hp = "[" + cleanHost + "]"
		}
		baseEndpoint = schemeStr + "://" + hp
	}

	return NormalizedEndpoint{
		Vendor:       vendorID,
		Host:         cleanHost,
		Port:         port,
		Region:       region,
		AccountID:    accID,
		Bucket:       bucket,
		UseTLS:       useTLS,
		UsePathStyle: pathStyle,
		BaseEndpoint: baseEndpoint,
	}
}

// IsAccessDeniedError reports whether err is an HTTP 403 / `AccessDenied` response (typical for bucket-scoped R2/OSS/COS/B2 tokens calling `ListBuckets`).
func IsAccessDeniedError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		switch code {
		case "AccessDenied", "AllAccessDisabled", "UnauthorizedAccess":
			return true
		case "InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidToken":
			return false
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "InvalidAccessKeyId") || strings.Contains(msg, "SignatureDoesNotMatch") {
		return false
	}
	return strings.Contains(msg, "AccessDenied")
}

// DiscoverLocalAWSProfiles scans `~/.aws/config` and `~/.aws/credentials` for shared S3 credential profile names.
func DiscoverLocalAWSProfiles() []string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return []string{"default"}
	}
	seen := map[string]bool{"default": true}
	for _, fn := range []string{
		filepath.Join(home, ".aws", "config"),
		filepath.Join(home, ".aws", "credentials"),
	} {
		f, openErr := os.Open(fn)
		if openErr != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(ln, "[") && strings.HasSuffix(ln, "]") {
				sec := strings.TrimSpace(ln[1 : len(ln)-1])
				sec = strings.TrimSpace(strings.TrimPrefix(sec, "profile "))
				if sec != "" && !strings.Contains(sec, " ") {
					seen[sec] = true
				}
			}
		}
		_ = f.Close()
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ClientOptions configures an official `aws-sdk-go-v2/service/s3` client for any S3-compatible vendor.
type ClientOptions struct {
	Profile         string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	BaseEndpoint    string // e.g. "https://account.r2.cloudflarestorage.com" or "http://127.0.0.1:9000"
	UsePathStyle    bool
	HTTPClient      *http.Client
}

// BucketItem describes one S3 bucket returned by `ListBuckets`.
type BucketItem struct {
	Name         string
	CreationDate time.Time
}

// NewS3Client constructs an `*s3.Client` compatible with AWS S3 and third-party S3 object stores
// (disabling AWS-proprietary trailing CRC checksums unless required so R2, OSS, COS, GCS, Spaces, B2, Wasabi, and MinIO work cleanly).
func NewS3Client(ctx context.Context, opts ClientOptions) (*s3.Client, error) {
	reg := strings.TrimSpace(opts.Region)
	if reg == "" {
		reg = "us-east-1"
	}

	var loadOpts []func(*config.LoadOptions) error
	loadOpts = append(loadOpts, config.WithRegion(reg))
	if opts.HTTPClient != nil {
		loadOpts = append(loadOpts, config.WithHTTPClient(opts.HTTPClient))
	}
	if prof := strings.TrimSpace(opts.Profile); prof != "" && strings.TrimSpace(opts.AccessKeyID) == "" {
		loadOpts = append(loadOpts, config.WithSharedConfigProfile(prof))
	}
	if ak := strings.TrimSpace(opts.AccessKeyID); ak != "" {
		loadOpts = append(loadOpts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(ak, strings.TrimSpace(opts.SecretAccessKey), strings.TrimSpace(opts.SessionToken)),
		))
	}

	awsCfg, err := config.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("s3 config load: %w", err)
	}
	if ep := strings.TrimSpace(opts.BaseEndpoint); ep != "" {
		awsCfg.BaseEndpoint = aws.String(ep)
	}

	cli := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.UsePathStyle = opts.UsePathStyle
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return cli, nil
}

// ProbeBucketRegion discovers the actual hosting region of `bucketName` on multi-region clouds (such as AWS S3)
// using `HeadBucket` (`BucketRegion` / `x-amz-bucket-region` header, even on 301 redirects) with `GetBucketLocation` fallback.
func ProbeBucketRegion(ctx context.Context, cli *s3.Client, bucketName, fallbackRegion string) string {
	if cli == nil || strings.TrimSpace(bucketName) == "" {
		return fallbackRegion
	}
	headOut, err := cli.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(bucketName),
	})
	if err == nil && headOut != nil {
		if r := strings.TrimSpace(aws.ToString(headOut.BucketRegion)); r != "" {
			return r
		}
	}
	if err != nil {
		var respErr *awshttp.ResponseError
		if errors.As(err, &respErr) && respErr.HTTPResponse() != nil {
			if hdrReg := strings.TrimSpace(respErr.HTTPResponse().Header.Get("X-Amz-Bucket-Region")); hdrReg != "" {
				return hdrReg
			}
		}
	}
	locOut, locErr := cli.GetBucketLocation(ctx, &s3.GetBucketLocationInput{
		Bucket: aws.String(bucketName),
	})
	if locErr == nil && locOut != nil {
		loc := strings.TrimSpace(string(locOut.LocationConstraint))
		if loc == "" {
			return "us-east-1"
		}
		if loc == "EU" {
			return "eu-west-1"
		}
		return loc
	}
	return fallbackRegion
}

// ListBuckets returns all S3 buckets accessible to `cli` sorted alphabetically.
func ListBuckets(ctx context.Context, cli *s3.Client) ([]BucketItem, error) {
	if cli == nil {
		return nil, errors.New("s3: nil client")
	}
	out, err := cli.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, err
	}
	items := make([]BucketItem, 0, len(out.Buckets))
	for _, b := range out.Buckets {
		var created time.Time
		if b.CreationDate != nil {
			created = *b.CreationDate
		}
		name := aws.ToString(b.Name)
		if name != "" {
			items = append(items, BucketItem{Name: name, CreationDate: created})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}

// CreateBucket creates a new bucket on the target S3-compatible provider (auto-inferring vendor location constraint rules).
func CreateBucket(ctx context.Context, cli *s3.Client, bucketName, region string) error {
	return CreateBucketForVendor(ctx, cli, "", bucketName, region)
}

// CreateBucketForVendor creates a new bucket while respecting vendor-specific `CreateBucketConfiguration` rules
// (omitting `LocationConstraint` on Alibaba Cloud OSS, Tencent Cloud COS, Cloudflare R2, GCS, and `us-east-1`).
func CreateBucketForVendor(ctx context.Context, cli *s3.Client, vendorID, bucketName, region string) error {
	if cli == nil {
		return errors.New("s3: nil client")
	}
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		return errors.New("s3: bucket name is required")
	}
	in := &s3.CreateBucketInput{
		Bucket: aws.String(bkt),
	}
	reg := strings.TrimSpace(region)
	omitXML := reg == "" || reg == "us-east-1" || reg == "auto"
	if vendorID != "" {
		if LookupVendor(vendorID).OmitCreateLocationXML {
			omitXML = true
		}
	} else if strings.HasPrefix(reg, "cn-") && !strings.HasPrefix(reg, "cn-north-") && !strings.HasPrefix(reg, "cn-northwest-") {
		omitXML = true
	} else if strings.HasPrefix(reg, "ap-guangzhou") || strings.HasPrefix(reg, "ap-shanghai") || strings.HasPrefix(reg, "ap-beijing") || strings.HasPrefix(reg, "ap-chengdu") || strings.HasPrefix(reg, "ap-nanjing") {
		omitXML = true
	}
	if !omitXML {
		in.CreateBucketConfiguration = &s3types.CreateBucketConfiguration{
			LocationConstraint: s3types.BucketLocationConstraint(reg),
		}
	}
	_, err := cli.CreateBucket(ctx, in)
	return err
}

// DeleteBucket deletes an empty S3 bucket.
func DeleteBucket(ctx context.Context, cli *s3.Client, bucketName string) error {
	return DeleteBucketWithOptions(ctx, cli, bucketName, false)
}

// DeleteBucketWithOptions deletes an S3 bucket, optionally emptying all objects inside first when `forceEmpty` is true.
func DeleteBucketWithOptions(ctx context.Context, cli *s3.Client, bucketName string, forceEmpty bool) error {
	if cli == nil {
		return errors.New("s3: nil client")
	}
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		return errors.New("s3: bucket name is required")
	}
	if forceEmpty {
		const maxDeletePages = 10_000
		var contToken *string
		seenTokens := make(map[string]bool)
		for pageNum := 0; pageNum < maxDeletePages; pageNum++ {
			page, err := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:            aws.String(bkt),
				ContinuationToken: contToken,
			})
			if err != nil {
				return err
			}
			for _, obj := range page.Contents {
				key := aws.ToString(obj.Key)
				if key == "" {
					continue
				}
				if _, dErr := cli.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket: aws.String(bkt),
					Key:    aws.String(key),
				}); dErr != nil {
					return dErr
				}
			}
			nextTok := aws.ToString(page.NextContinuationToken)
			if page.IsTruncated == nil || !*page.IsTruncated || nextTok == "" || seenTokens[nextTok] {
				break
			}
			seenTokens[nextTok] = true
			contToken = page.NextContinuationToken
		}

		// Also purge versioned objects & delete markers when bucket versioning is enabled (ignore NotImplemented on non-versioned stores).
		var keyMarker, verIdMarker *string
		seenVerMarkers := make(map[string]bool)
		for pageNum := 0; pageNum < maxDeletePages; pageNum++ {
			vPage, vErr := cli.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{
				Bucket:          aws.String(bkt),
				KeyMarker:       keyMarker,
				VersionIdMarker: verIdMarker,
			})
			if vErr != nil {
				break
			}
			for _, ver := range vPage.Versions {
				k := aws.ToString(ver.Key)
				if k == "" {
					continue
				}
				if _, dErr := cli.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    aws.String(bkt),
					Key:       aws.String(k),
					VersionId: ver.VersionId,
				}); dErr != nil {
					return dErr
				}
			}
			for _, dm := range vPage.DeleteMarkers {
				k := aws.ToString(dm.Key)
				if k == "" {
					continue
				}
				if _, dErr := cli.DeleteObject(ctx, &s3.DeleteObjectInput{
					Bucket:    aws.String(bkt),
					Key:       aws.String(k),
					VersionId: dm.VersionId,
				}); dErr != nil {
					return dErr
				}
			}
			nextKM := aws.ToString(vPage.NextKeyMarker)
			nextVM := aws.ToString(vPage.NextVersionIdMarker)
			composite := nextKM + "\x00" + nextVM
			if vPage.IsTruncated == nil || !*vPage.IsTruncated || (nextKM == "" && nextVM == "") || seenVerMarkers[composite] {
				break
			}
			seenVerMarkers[composite] = true
			keyMarker = vPage.NextKeyMarker
			verIdMarker = vPage.NextVersionIdMarker
		}
	}
	_, err := cli.DeleteBucket(ctx, &s3.DeleteBucketInput{
		Bucket: aws.String(bkt),
	})
	return err
}

// PresignDownloadURL generates a time-limited HTTPS/HTTP GET presigned URL for sharing an S3 object without exposing keys.
func PresignDownloadURL(ctx context.Context, cli *s3.Client, bucketName, objectKey string, expiry time.Duration) (string, error) {
	if cli == nil {
		return "", errors.New("s3: nil client")
	}
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	key := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if bkt == "" || key == "" {
		return "", errors.New("s3 presign: both bucket name and object key are required")
	}
	const maxSigV4PresignExpiry = 7 * 24 * time.Hour
	if expiry <= 0 {
		expiry = time.Hour
	} else if expiry > maxSigV4PresignExpiry {
		expiry = maxSigV4PresignExpiry
	}
	ps := s3.NewPresignClient(cli)
	req, err := ps.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bkt),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(expiry))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

// PresignUploadURL generates a time-limited HTTPS/HTTP PUT presigned URL allowing external clients to upload an object directly.
func PresignUploadURL(ctx context.Context, cli *s3.Client, bucketName, objectKey string, expiry time.Duration) (string, error) {
	if cli == nil {
		return "", errors.New("s3: nil client")
	}
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	key := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if bkt == "" || key == "" {
		return "", errors.New("s3 presign upload: both bucket name and object key are required")
	}
	const maxSigV4PresignExpiry = 7 * 24 * time.Hour
	if expiry <= 0 {
		expiry = time.Hour
	} else if expiry > maxSigV4PresignExpiry {
		expiry = maxSigV4PresignExpiry
	}
	ps := s3.NewPresignClient(cli)
	req, err := ps.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bkt),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(expiry))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}
