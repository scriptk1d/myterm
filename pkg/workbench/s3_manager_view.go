/**
 * @file s3_manager_view.go
 * @brief Multi-Vendor S3 Object Storage Account & Bucket Manager, Saved S3 Bookmarks Switcher,
 *        Reactive New Connection S3 Vendor/Region/AccountID Sync, and Inline Connection Tester across
 *        AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage (S3 HMAC),
 *        DigitalOcean Spaces, Hetzner Object Storage, Backblaze B2, Wasabi, and MinIO / Custom S3.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/s3vendor"
)

// S3ManagerUIState holds reactive state for the Multi-Vendor S3 Object Storage Manager dialog.
type S3ManagerUIState struct {
	Open             *ui.Signal[bool]
	EditingAccountID *ui.Signal[string] // Bookmark.ID when editing/updating an existing saved S3 account
	AccountTitle     *ui.Signal[string]
	Vendor           *ui.Signal[string] // "aws", "r2", "oss", "cos", "gcs", "spaces", "hetzner", "b2", "wasabi", "custom"
	Profile          *ui.Signal[string]
	AccountID        *ui.Signal[string] // Cloudflare R2 account ID
	DefaultBucket    *ui.Signal[string] // Optional fixed bucket (essential for bucket-scoped API tokens)
	Region           *ui.Signal[string]
	Host             *ui.Signal[string]
	Port             *ui.Signal[string]
	AccessKeyID      *ui.Signal[string]
	SecretAccessKey  *ui.Signal[string]
	SessionToken     *ui.Signal[string]
	UseTLS           *ui.Signal[bool]
	PathStyle        *ui.Signal[bool]

	Busy           *ui.Signal[bool]
	StatusMsg      *ui.Signal[string]
	ErrorMsg       *ui.Signal[string]
	Buckets        *ui.Signal[[]s3vendor.BucketItem]
	NewBucketInput *ui.Signal[string]

	PresignBucket *ui.Signal[string]
	PresignKey    *ui.Signal[string]
	PresignTTL    *ui.Signal[string] // "15m", "1h", "24h", "168h"
	PresignedURL  *ui.Signal[string]
}

// NewS3ManagerUIState initializes clean reactive state for Multi-Vendor S3 management.
func NewS3ManagerUIState() *S3ManagerUIState {
	return &S3ManagerUIState{
		Open:             ui.NewSignal(false),
		EditingAccountID: ui.NewSignal(""),
		AccountTitle:     ui.NewSignal(""),
		Vendor:           ui.NewSignal("aws"),
		Profile:          ui.NewSignal(""),
		AccountID:        ui.NewSignal(""),
		DefaultBucket:    ui.NewSignal(""),
		Region:           ui.NewSignal("ap-southeast-1"),
		Host:             ui.NewSignal("s3.ap-southeast-1.amazonaws.com"),
		Port:             ui.NewSignal("443"),
		AccessKeyID:      ui.NewSignal(""),
		SecretAccessKey:  ui.NewSignal(""),
		SessionToken:     ui.NewSignal(""),
		UseTLS:           ui.NewSignal(true),
		PathStyle:        ui.NewSignal(false),
		Busy:             ui.NewSignal(false),
		StatusMsg:        ui.NewSignal(""),
		ErrorMsg:         ui.NewSignal(""),
		Buckets:          ui.NewSignalFunc([]s3vendor.BucketItem{}, nil),
		NewBucketInput:   ui.NewSignal(""),
		PresignBucket:    ui.NewSignal(""),
		PresignKey:       ui.NewSignal(""),
		PresignTTL:       ui.NewSignal("1h"),
		PresignedURL:     ui.NewSignal(""),
	}
}

// PurgeInMemorySecrets clears sensitive S3 SecretAccessKey / SessionToken / PresignedURL values when Workspace Lock engages.
func (st *S3ManagerUIState) PurgeInMemorySecrets() {
	if st == nil {
		return
	}
	st.SecretAccessKey.Set("")
	st.SessionToken.Set("")
	st.PresignedURL.Set("")
	ClearS3WorkbenchTabSecrets()
}

// ResetNewS3AccountForm clears the S3 Manager form to create a fresh S3 provider account.
func (st *S3ManagerUIState) ResetNewS3AccountForm() {
	if st == nil {
		return
	}
	st.EditingAccountID.Set("")
	st.AccountTitle.Set("")
	st.DefaultBucket.Set("")
	st.Profile.Set("")
	st.AccountID.Set("")
	st.AccessKeyID.Set("")
	st.SecretAccessKey.Set("")
	st.SessionToken.Set("")
	st.Buckets.Set([]s3vendor.BucketItem{})
	st.PresignedURL.Set("")
	st.StatusMsg.Set("")
	st.ErrorMsg.Set("")
	st.SelectS3VendorPreset("aws")
}

// SelectS3VendorPreset updates S3ManagerUIState's Endpoint Host, Port, TLS, Region, and Path-Style flag for vendorID.
func (st *S3ManagerUIState) SelectS3VendorPreset(vendorID string) {
	if st == nil {
		return
	}
	v := s3vendor.LookupVendor(vendorID)
	st.Vendor.Set(v.ID)
	reg := v.DefaultRegion
	st.Region.Set(reg)
	host, _, ps := s3vendor.ResolveEndpoint(v.ID, reg, st.AccountID.Peek(), "")
	st.Host.Set(host)
	st.PathStyle.Set(ps)
	st.UseTLS.Set(v.DefaultTLS)
	st.Port.Set(strconv.Itoa(v.DefaultPort))
	st.ErrorMsg.Set("")
}

// SyncEndpointFromRegionOrAccount updates Host automatically when the user edits Region or Cloudflare AccountID in S3 Manager.
func (st *S3ManagerUIState) SyncEndpointFromRegionOrAccount() {
	if st == nil {
		return
	}
	vID := st.Vendor.Peek()
	if vID == "custom" {
		return
	}
	host, _, ps := s3vendor.ResolveEndpoint(vID, st.Region.Peek(), st.AccountID.Peek(), "")
	if host != "" && st.Host.Peek() != host {
		st.Host.Set(host)
	}
	if st.PathStyle.Peek() != ps && (vID == "oss" || vID == "cos") {
		st.PathStyle.Set(false)
	}
}

// LoadSavedS3Bookmark populates S3ManagerUIState from an existing saved `s3://` or `s3s://` Bookmark.
func (a *AppState) LoadSavedS3Bookmark(bm Bookmark) {
	if a == nil || a.S3UI == nil {
		return
	}
	scheme, cfg, err := protocol.ParseURI(bm.URI)
	if err != nil {
		a.S3UI.ErrorMsg.Set(err.Error())
		return
	}
	st := a.S3UI
	useTLS := strings.EqualFold(scheme, "s3s") || cfg.Bool("tls")
	_, hasTLS := cfg["tls"]
	_, hasPS := cfg["path_style"]
	norm := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:          cfg.String("vendor"),
		Host:            cfg.String("host"),
		Port:            cfg.Int("port"),
		Region:          cfg.String("region"),
		AccountID:       cfg.String("account_id"),
		Bucket:          cfg.String("bucket"),
		UseTLS:          useTLS,
		HasExplicitTLS:  hasTLS || strings.EqualFold(scheme, "s3s"),
		PathStyle:       cfg.Bool("path_style"),
		HasExplicitPath: hasPS,
	})
	if norm.Bucket == "" {
		if rawP := strings.Trim(strings.TrimSpace(cfg.String("path")), "/"); rawP != "" {
			norm.Bucket = strings.SplitN(rawP, "/", 2)[0]
		}
	}

	st.EditingAccountID.Set(bm.ID)
	st.AccountTitle.Set(bm.Name)
	st.Vendor.Set(norm.Vendor)
	st.Host.Set(norm.Host)
	st.Port.Set(strconv.Itoa(norm.Port))
	st.Region.Set(norm.Region)
	st.AccountID.Set(norm.AccountID)
	st.DefaultBucket.Set(norm.Bucket)
	st.Profile.Set(cfg.String("profile"))
	st.AccessKeyID.Set(cfg.String("user"))
	st.SecretAccessKey.Set(cfg.String("password"))
	st.SessionToken.Set(cfg.String("session_token"))
	st.UseTLS.Set(norm.UseTLS)
	st.PathStyle.Set(norm.UsePathStyle)
	st.Buckets.Set([]s3vendor.BucketItem{})
	if norm.Bucket != "" {
		st.PresignBucket.Set(norm.Bucket)
	}
	st.ErrorMsg.Set("")
	st.StatusMsg.Set("Loaded saved S3 account: " + bm.Name)
}

// SavedS3Bookmarks returns all bookmarks with `s3://` or `s3s://` scheme.
func (a *AppState) SavedS3Bookmarks() []Bookmark {
	if a == nil || a.Bookmarks == nil {
		return nil
	}
	var out []Bookmark
	for _, bm := range a.Bookmarks.Get() {
		sc := ExtractURIScheme(bm.URI)
		if sc == "s3" || sc == "s3s" {
			out = append(out, bm)
		}
	}
	return out
}

// OpenS3ManagerModal opens the Multi-Vendor S3 Object Storage Manager modal.
func (a *AppState) OpenS3ManagerModal() {
	if a == nil || a.S3UI == nil {
		return
	}
	a.S3UI.ErrorMsg.Set("")
	a.S3UI.Open.Set(true)
}

// OpenEditConnectionForTab reopens the New Connection dialog pre-populated with `tab.RawURI` and `tab.Title`
// so users can immediately inspect or fix credentials/endpoints on any active or failed tab without re-typing.
func (a *AppState) OpenEditConnectionForTab(tab *TabSession) bool {
	if a == nil || a.DraftState == nil || tab == nil || tab.IsLocalTerm || strings.TrimSpace(tab.RawURI) == "" {
		return false
	}
	for _, bm := range a.Bookmarks.Peek() {
		if bm.URI == tab.RawURI {
			return a.OpenEditConnectionDialog(bm)
		}
	}
	d := a.DraftState
	scheme, parsedCfg, err := protocol.ParseURI(tab.RawURI)
	if err != nil {
		a.StatusBanner.Set("Cannot parse tab URI: " + err.Error())
		return false
	}
	drv, ok := d.Reg.DriverByScheme(scheme)
	if !ok {
		return false
	}
	drvName := drv.Meta().Name
	schema := drv.Schema()
	d.populateSchemaFromMap(drvName, schema, parsedCfg)
	if len(tab.SavedFramerCfg) > 0 {
		d.populateSchemaFromMap("framer", d.framerSchema, tab.SavedFramerCfg)
	} else {
		d.resetSchemaDefaults("framer", d.framerSchema)
	}
	fam := FamilyForDriver(drvName)
	caps := CapabilitiesForDriver(drvName, scheme)
	d.SelectedCategory.Set(string(fam))
	d.SelectedDriver.Set(drvName)
	d.SelectedScheme.Set(scheme)
	d.InitialView.Set(string(caps.DefaultView))
	d.SessionTitle.Set(tab.Title.Peek())
	d.EditingBookmarkID.Set("")
	d.ValidationErr.Set("")
	d.ActiveSection.Set("basic")
	a.NewConnOpen.Set(true)
	return true
}

func (a *AppState) normalizedS3ManagerEndpoint() s3vendor.NormalizedEndpoint {
	st := a.S3UI
	portNum, _ := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	norm := s3vendor.NormalizeEndpointInput(s3vendor.EndpointInput{
		Vendor:          st.Vendor.Peek(),
		Host:            st.Host.Peek(),
		Port:            portNum,
		Region:          st.Region.Peek(),
		AccountID:       st.AccountID.Peek(),
		Bucket:          st.DefaultBucket.Peek(),
		UseTLS:          st.UseTLS.Peek(),
		HasExplicitTLS:  true,
		PathStyle:       st.PathStyle.Peek(),
		HasExplicitPath: true,
	})
	// Keep UI fields cleanly synced with normalized host/port/vendor/bucket/pathStyle
	if norm.Host != "" && st.Host.Peek() != norm.Host {
		st.Host.Set(norm.Host)
	}
	if norm.Port > 0 && st.Port.Peek() != strconv.Itoa(norm.Port) {
		st.Port.Set(strconv.Itoa(norm.Port))
	}
	if norm.AccountID != "" && st.AccountID.Peek() == "" {
		st.AccountID.Set(norm.AccountID)
	}
	if norm.Bucket != "" && st.DefaultBucket.Peek() == "" {
		st.DefaultBucket.Set(norm.Bucket)
	}
	if st.PathStyle.Peek() != norm.UsePathStyle {
		st.PathStyle.Set(norm.UsePathStyle)
	}
	return norm
}

type s3ClientCredSnapshot struct {
	Norm            s3vendor.NormalizedEndpoint
	Profile         string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// snapshotS3ManagerClientInputs MUST be called on the UI thread before spawning background goroutines.
func (a *AppState) snapshotS3ManagerClientInputs() s3ClientCredSnapshot {
	st := a.S3UI
	norm := a.normalizedS3ManagerEndpoint()
	return s3ClientCredSnapshot{
		Norm:            norm,
		Profile:         st.Profile.Peek(),
		AccessKeyID:     st.AccessKeyID.Peek(),
		SecretAccessKey: st.SecretAccessKey.Peek(),
		SessionToken:    st.SessionToken.Peek(),
	}
}

func buildS3ClientFromSnapshot(ctx context.Context, snap s3ClientCredSnapshot) (*s3.Client, error) {
	norm := snap.Norm
	if norm.Vendor == "r2" && (norm.Host == "" || strings.EqualFold(norm.Host, "r2.cloudflarestorage.com") || strings.HasPrefix(norm.Host, "<")) {
		return nil, fmt.Errorf("Cloudflare R2 requires your Cloudflare Account ID (or <account_id>.r2.cloudflarestorage.com)")
	}
	return s3vendor.NewS3Client(ctx, s3vendor.ClientOptions{
		Profile:         snap.Profile,
		Region:          norm.Region,
		AccessKeyID:     snap.AccessKeyID,
		SecretAccessKey: snap.SecretAccessKey,
		SessionToken:    snap.SessionToken,
		BaseEndpoint:    norm.BaseEndpoint,
		UsePathStyle:    norm.UsePathStyle,
	})
}

// BuildS3ConnectionURI builds a canonical `s3://` or `s3s://` VFS URI from S3ManagerUIState for `bucketName` (or `DefaultBucket` / `""`).
func (a *AppState) BuildS3ConnectionURI(bucketName string) string {
	st := a.S3UI
	norm := a.normalizedS3ManagerEndpoint()
	scheme := "s3"
	defPort := 80
	if norm.UseTLS {
		scheme = "s3s"
		defPort = 443
	}
	hostPort := norm.Host
	if norm.Port > 0 && norm.Port != defPort {
		hostPort = net.JoinHostPort(norm.Host, strconv.Itoa(norm.Port))
	}

	var uInfo *url.Userinfo
	ak := strings.TrimSpace(st.AccessKeyID.Peek())
	sk := strings.TrimSpace(st.SecretAccessKey.Peek())
	if ak != "" {
		if sk != "" {
			uInfo = url.UserPassword(ak, sk)
		} else {
			uInfo = url.User(ak)
		}
	}

	q := url.Values{}
	q.Set("vendor", norm.Vendor)
	if norm.Region != "" {
		q.Set("region", norm.Region)
	}
	if p := strings.TrimSpace(st.Profile.Peek()); p != "" {
		q.Set("profile", p)
	}
	if tok := strings.TrimSpace(st.SessionToken.Peek()); tok != "" {
		q.Set("session_token", tok)
	}
	if norm.AccountID != "" {
		q.Set("account_id", norm.AccountID)
	}
	q.Set("path_style", strconv.FormatBool(norm.UsePathStyle))
	q.Set("tls", strconv.FormatBool(norm.UseTLS))

	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt != "" {
		q.Set("bucket", bkt)
	}
	u := url.URL{
		Scheme:   scheme,
		User:     uInfo,
		Host:     hostPort,
		Path:     "/",
		RawQuery: q.Encode(),
	}
	return u.String()
}

// RefreshS3ManagerBuckets queries all accessible S3 buckets (or verifies `DefaultBucket` for bucket-scoped API tokens).
func (a *AppState) RefreshS3ManagerBuckets() {
	if a == nil || a.S3UI == nil || a.S3UI.Busy.Peek() {
		return
	}
	st := a.S3UI
	snap := a.snapshotS3ManagerClientInputs()
	norm := snap.Norm
	st.Busy.Set(true)
	st.ErrorMsg.Set("")
	st.StatusMsg.Set("Connecting & querying S3 endpoint…")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cli, err := buildS3ClientFromSnapshot(ctx, snap)
		if err != nil {
			a.PostUI(func() {
				st.Busy.Set(false)
				st.ErrorMsg.Set(err.Error())
			})
			return
		}
		bkts, lErr := s3vendor.ListBuckets(ctx, cli)
		if lErr != nil && norm.Bucket != "" && s3vendor.IsAccessDeniedError(lErr) {
			// Verify bucket-scoped token directly against norm.Bucket!
			maxKeys := int32(1)
			if _, bErr := cli.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
				Bucket:  aws.String(norm.Bucket),
				MaxKeys: &maxKeys,
			}); bErr == nil {
				bkts = []s3vendor.BucketItem{{Name: norm.Bucket}}
				lErr = nil
			}
		}
		a.PostUI(func() {
			st.Busy.Set(false)
			if lErr != nil {
				if s3vendor.IsAccessDeniedError(lErr) && norm.Bucket == "" {
					st.ErrorMsg.Set("Bucket-scoped token detected (ListBuckets 403 AccessDenied): enter your Bucket name in 'Bucket (Optional)' above and click Test/Open!")
				} else {
					st.ErrorMsg.Set(lErr.Error())
				}
				return
			}
			st.Buckets.Set(bkts)
			if st.PresignBucket.Peek() == "" && len(bkts) > 0 {
				st.PresignBucket.Set(bkts[0].Name)
			}
			st.StatusMsg.Set(fmt.Sprintf("Connected OK — %d bucket(s) accessible on %s", len(bkts), norm.Host))
		})
	}()
}

// CreateS3BucketFromManager creates a new bucket using vendor-compliant XML rules and refreshes the bucket table.
func (a *AppState) CreateS3BucketFromManager() {
	if a == nil || a.S3UI == nil {
		return
	}
	st := a.S3UI
	name := strings.Trim(strings.TrimSpace(st.NewBucketInput.Peek()), "/")
	if name == "" {
		st.ErrorMsg.Set("Enter a new bucket name first")
		return
	}
	snap := a.snapshotS3ManagerClientInputs()
	norm := snap.Norm
	st.Busy.Set(true)
	st.ErrorMsg.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cli, err := buildS3ClientFromSnapshot(ctx, snap)
		if err == nil {
			err = s3vendor.CreateBucketForVendor(ctx, cli, norm.Vendor, name, norm.Region)
		}
		var bkts []s3vendor.BucketItem
		if err == nil {
			bkts, _ = s3vendor.ListBuckets(ctx, cli)
		}
		a.PostUI(func() {
			st.Busy.Set(false)
			if err != nil {
				st.ErrorMsg.Set(err.Error())
				return
			}
			st.NewBucketInput.Set("")
			if len(bkts) > 0 {
				st.Buckets.Set(bkts)
			} else {
				cur := st.Buckets.Peek()
				st.Buckets.Set(append(append([]s3vendor.BucketItem(nil), cur...), s3vendor.BucketItem{Name: name}))
			}
			st.StatusMsg.Set("Created bucket " + name)
		})
	}()
}

// DeleteS3BucketFromManager deletes an empty S3 bucket (or empties & deletes when forceEmpty is true) and refreshes the bucket table.
func (a *AppState) DeleteS3BucketFromManager(bucketName string) {
	a.DeleteS3BucketFromManagerWithOptions(bucketName, false)
}

// DeleteS3BucketFromManagerWithOptions deletes an S3 bucket with optional recursive object purge.
func (a *AppState) DeleteS3BucketFromManagerWithOptions(bucketName string, forceEmpty bool) {
	if a == nil || a.S3UI == nil {
		return
	}
	st := a.S3UI
	snap := a.snapshotS3ManagerClientInputs()
	st.Busy.Set(true)
	st.ErrorMsg.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cli, err := buildS3ClientFromSnapshot(ctx, snap)
		if err == nil {
			err = s3vendor.DeleteBucketWithOptions(ctx, cli, bucketName, forceEmpty)
		}
		var bkts []s3vendor.BucketItem
		if err == nil {
			bkts, _ = s3vendor.ListBuckets(ctx, cli)
		}
		a.PostUI(func() {
			st.Busy.Set(false)
			if err != nil {
				st.ErrorMsg.Set(err.Error())
				return
			}
			st.Buckets.Set(bkts)
			st.StatusMsg.Set("Deleted bucket " + bucketName)
		})
	}()
}

// MountS3BucketFromManager opens either a specific S3 bucket (`bucketName != ""`) or `DefaultBucket` / Account-Root (`""`) in a full-screen S3 Workbench Tab.
func (a *AppState) MountS3BucketFromManager(bucketName string) *TabSession {
	if a == nil || a.S3UI == nil {
		return nil
	}
	st := a.S3UI
	norm := a.normalizedS3ManagerEndpoint()
	vSpec := s3vendor.LookupVendor(norm.Vendor)
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	uri := a.BuildS3ConnectionURI(bkt)
	customTitle := strings.TrimSpace(st.AccountTitle.Peek())
	title := customTitle
	if title == "" {
		title = vSpec.ShortLabel
		if bkt != "" {
			title = fmt.Sprintf("%s · %s", vSpec.ShortLabel, bkt)
		} else {
			title = fmt.Sprintf("%s (%s)", vSpec.ShortLabel, norm.Host)
		}
	} else if bkt != "" && bkt != norm.Bucket {
		title = fmt.Sprintf("%s · %s", customTitle, bkt)
	}
	st.Open.Set(false)
	return a.OpenProtocolSessionAsync(title, uri, FamilyBadgeHex(FamilyVFS), ViewModeVFS, nil, nil)
}

// SaveS3BookmarkFromManager saves or updates the configured S3 provider account in Connection Explorer & Vault.
func (a *AppState) SaveS3BookmarkFromManager(bucketName string) {
	if a == nil || a.S3UI == nil {
		return
	}
	st := a.S3UI
	norm := a.normalizedS3ManagerEndpoint()
	vSpec := s3vendor.LookupVendor(norm.Vendor)
	bkt := strings.Trim(strings.TrimSpace(bucketName), "/")
	if bkt == "" {
		bkt = norm.Bucket
	}
	uri := a.BuildS3ConnectionURI(bkt)
	title := strings.TrimSpace(st.AccountTitle.Peek())
	if title == "" {
		if bkt != "" {
			title = fmt.Sprintf("%s · %s", vSpec.ShortLabel, bkt)
		} else {
			title = fmt.Sprintf("%s (%s)", vSpec.ShortLabel, norm.Host)
		}
	}
	folder := "S3 Object Storage"
	a.CreateBookmarkFolder(folder)

	editID := strings.TrimSpace(st.EditingAccountID.Peek())
	cur := a.Bookmarks.Peek()
	if editID != "" && strings.TrimSpace(bucketName) == "" {
		next := make([]Bookmark, len(cur))
		updated := false
		for i, existing := range cur {
			if existing.ID == editID {
				existing.Name = title
				existing.URI = uri
				existing.BadgeHex = FamilyBadgeHex(FamilyVFS)
				existing.DefaultMode = ViewModeVFS
				existing.Group = "File System"
				updated = true
			}
			next[i] = existing
		}
		if updated {
			a.Bookmarks.Set(next)
			a.SaveVaultOrWarn()
			st.StatusMsg.Set("Updated S3 account: " + title)
			return
		}
	}

	bm := Bookmark{
		ID:          fmt.Sprintf("bm-s3-%d-%d", len(cur)+1, a.tabSeq.Add(1)),
		Name:        title,
		Folder:      folder,
		Group:       "File System",
		URI:         uri,
		BadgeHex:    FamilyBadgeHex(FamilyVFS),
		DefaultMode: ViewModeVFS,
	}
	a.Bookmarks.Set(append(append([]Bookmark(nil), cur...), bm))
	st.EditingAccountID.Set(bm.ID)
	a.SaveVaultOrWarn()
	st.StatusMsg.Set("Saved S3 account: " + title)
}

// GenerateS3PresignedURLFromManager generates and copies a time-limited Presigned GET URL for `PresignBucket/PresignKey`.
func (a *AppState) GenerateS3PresignedURLFromManager() {
	a.generateS3PresignedURLFromManagerInternal(false)
}

func (a *AppState) generateS3PresignedURLFromManagerInternal(isUpload bool) {
	if a == nil || a.S3UI == nil {
		return
	}
	st := a.S3UI
	bkt := strings.TrimSpace(st.PresignBucket.Peek())
	if bkt == "" {
		bkt = strings.TrimSpace(st.DefaultBucket.Peek())
	}
	key := strings.TrimPrefix(strings.TrimSpace(st.PresignKey.Peek()), "/")
	ttlStr := st.PresignTTL.Peek()
	ttl, err := time.ParseDuration(ttlStr)
	if err != nil || ttl <= 0 {
		ttl = time.Hour
	}
	snap := a.snapshotS3ManagerClientInputs()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cli, cErr := buildS3ClientFromSnapshot(ctx, snap)
		var signed string
		if cErr == nil {
			if isUpload {
				signed, cErr = s3vendor.PresignUploadURL(ctx, cli, bkt, key, ttl)
			} else {
				signed, cErr = s3vendor.PresignDownloadURL(ctx, cli, bkt, key, ttl)
			}
		}
		a.PostUI(func() {
			if cErr != nil {
				st.ErrorMsg.Set(cErr.Error())
				return
			}
			st.ErrorMsg.Set("")
			st.PresignedURL.Set(signed)
			a.CopyTextToClipboard(signed)
			st.StatusMsg.Set("Generated & copied Presigned URL (" + ttlStr + ")")
		})
	}()
}

// ApplyS3VendorPresetToNewConnDraft populates `vendor`, `host`, `region`, `port`, `tls`, and `path_style` inside New Connection when `s3` is selected.
func ApplyS3VendorPresetToNewConnDraft(d *NewConnDialogState, vendorID string) {
	if d == nil {
		return
	}
	v := s3vendor.LookupVendor(vendorID)
	d.strSig("s3", "vendor").Set(v.ID)
	reg := v.DefaultRegion
	d.strSig("s3", "region").Set(reg)
	acc := strings.TrimSpace(d.strSig("s3", "account_id").Peek())
	host, _, ps := s3vendor.ResolveEndpoint(v.ID, reg, acc, "")
	d.strSig("s3", "host").Set(host)
	d.boolSig("s3", "path_style").Set(ps)
	d.boolSig("s3", "tls").Set(v.DefaultTLS)
	d.strSig("s3", "port").Set(strconv.Itoa(v.DefaultPort))
	if v.DefaultTLS {
		d.SelectedScheme.Set("s3s")
	} else {
		d.SelectedScheme.Set("s3")
	}
}

// MountNewConnS3ReactiveSync keeps New Connection's `s3` Endpoint Host, Port, Scheme, and Path-Style reactively synchronized
// whenever the user changes the `S3 Cloud Provider` dropdown, `Region`, or `Cloudflare Account ID`.
func MountNewConnS3ReactiveSync(d *NewConnDialogState) {
	if d == nil {
		return
	}
	lastVendor := d.strSig("s3", "vendor").Peek()
	lastRegion := d.strSig("s3", "region").Peek()
	lastAcc := d.strSig("s3", "account_id").Peek()

	ui.Effect(func() {
		drv := d.SelectedDriver.Get()
		vID := strings.TrimSpace(d.strSig("s3", "vendor").Get())
		reg := strings.TrimSpace(d.strSig("s3", "region").Get())
		acc := strings.TrimSpace(d.strSig("s3", "account_id").Get())
		if drv != "s3" {
			return
		}
		if vID != lastVendor {
			lastVendor = vID
			ApplyS3VendorPresetToNewConnDraft(d, vID)
			lastRegion = d.strSig("s3", "region").Peek()
			lastAcc = d.strSig("s3", "account_id").Peek()
			return
		}
		if reg != lastRegion || acc != lastAcc {
			lastRegion = reg
			lastAcc = acc
			if vID != "" && vID != "custom" {
				host, _, ps := s3vendor.ResolveEndpoint(vID, reg, acc, "")
				if host != "" {
					d.strSig("s3", "host").Set(host)
				}
				d.boolSig("s3", "path_style").Set(ps)
			}
		}
	})
}

// RenderNewConnS3PresetHelper renders the 10-Vendor S3 preset strip and an inline non-closing `Test S3 Connection` button inside New Connection -> File Transfer -> s3.
func RenderNewConnS3PresetHelper(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil {
		return
	}
	testingSig := ui.NewSignal(false)
	testResultSig := ui.NewSignal("")
	testIsErrSig := ui.NewSignal(false)

	runInlineTest := func() {
		if testingSig.Peek() {
			return
		}
		drv, ok := d.Reg.DriverByName("s3")
		if !ok {
			return
		}
		schema := drv.Schema()
		rawCfg := d.SnapshotConfig("s3", schema)
		scheme := resolveValidScheme(drv.Meta().Schemes, d.SelectedScheme.Peek())
		normCfg, err := schema.ValidateAndNormalize(rawCfg)
		if err != nil {
			testIsErrSig.Set(true)
			testResultSig.Set(err.Error())
			return
		}
		uri := protocol.FormatURI(scheme, normCfg, true, &schema)
		testingSig.Set(true)
		testIsErrSig.Set(false)
		testResultSig.Set("Testing S3 connection…")

		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			sess, err := app.Registry.OpenURI(ctx, uri)
			var summary string
			if err == nil && sess != nil {
				if s3s, ok := sess.(*protocol.S3VFSSession); ok {
					bkts, _ := s3s.ListAccessibleBuckets(ctx)
					if s3s.ScopedBucket() != "" {
						summary = fmt.Sprintf("OK — Connected to %s bucket %q", s3s.EndpointHost(), s3s.ScopedBucket())
					} else if s3s.IsListBucketsRestricted() {
						summary = fmt.Sprintf("OK — Authenticated to %s (bucket-scoped key; enter Bucket Name or mount dynamically)", s3s.EndpointHost())
					} else {
						summary = fmt.Sprintf("OK — Connected to %s (%d bucket(s) accessible)", s3s.EndpointHost(), len(bkts))
					}
				} else {
					summary = "OK — S3 connection succeeded"
				}
				_ = sess.Close()
			}
			app.PostUI(func() {
				testingSig.Set(false)
				if err != nil {
					testIsErrSig.Set(true)
					testResultSig.Set(err.Error())
					return
				}
				testIsErrSig.Set(false)
				testResultSig.Set(summary)
			})
		}()
	}

	ui.Dynamic(func() {
		_ = app.Locale.Get()
		curV := d.strSig("s3", "vendor").Get()
		busy := testingSig.Get()
		resTxt := testResultSig.Get()
		isErr := testIsErrSig.Get()

		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(8, 10),
			s.Gap(6),
			s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("s3mgr.preset_label")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.Button(app.T("s3mgr.test_btn")).Disabled(busy).OnClick(runInlineTest)
					ui.Button(app.T("s3mgr.open_mgr_btn")).OnClick(func() {
						app.NewConnOpen.Set(false)
						app.OpenS3ManagerModal()
					})
				})
			})
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				for _, vItem := range s3vendor.Vendors() {
					v := vItem
					GhostPillButton(v.ShortLabel, v.HostExample, curV == v.ID, func() {
						ApplyS3VendorPresetToNewConnDraft(d, v.ID)
						testResultSig.Set("")
					})
				}
			})
			if resTxt != "" {
				col := s.Palette.Success
				if isErr {
					col = s.Palette.Danger
				}
				ui.Text(resTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col))
			}
		})
	})
}

// RenderS3ManagerDialog renders the standalone Multi-Vendor S3 Object Storage Account & Bucket Manager modal.
func RenderS3ManagerDialog(app *AppState) {
	if app == nil || app.S3UI == nil {
		return
	}
	st := app.S3UI

	// Live endpoint auto-sync when Region or Cloudflare Account ID changes inside S3 Manager
	lastReg := st.Region.Peek()
	lastAcc := st.AccountID.Peek()
	ui.Effect(func() {
		reg := st.Region.Get()
		acc := st.AccountID.Get()
		if reg != lastReg || acc != lastAcc {
			lastReg = reg
			lastAcc = acc
			st.SyncEndpointFromRegionOrAccount()
		}
	})

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "s3mgr.title", 1120, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curV := st.Vendor.Get()
			vSpec := s3vendor.LookupVendor(curV)

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderUnifiedStudioHeader(app, IconDatabase, "s3mgr.title", "", nil, func() {
					st.Open.Set(false)
				})

				ui.Row().Style(s.Gap(14), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					// Left Sidebar: Saved S3 Provider Accounts (ScrollView stays permanently mounted!)
					ui.Column().Style(
						s.Width(225),
						s.Shrink(0),
						s.Padding(8),
						s.Gap(6),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							editingID := st.EditingAccountID.Get()
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Text(app.T("s3mgr.saved_accounts")).Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Palette.TextMuted))
								GhostPillButton(app.T("s3mgr.new_account"), app.TP("s3mgr.new_account"), editingID == "", func() {
									st.ResetNewS3AccountForm()
								})
							})
						})

						ui.ScrollView().Style(s.Height(390), s.Width(s.Fill), s.PaddingRight(10)).Children(func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								savedAccounts := app.SavedS3Bookmarks()
								editingID := st.EditingAccountID.Get()
								ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
									if len(savedAccounts) == 0 {
									ui.Text(app.T("s3mgr.no_saved")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								}
								for _, bmItem := range savedAccounts {
									bm := bmItem
									isSel := editingID == bm.ID
									bg := s.Palette.Surface
									if isSel {
										bg = s.Palette.SurfaceHover
									}
									ui.Column().
										OnClick(func() {
											app.LoadSavedS3Bookmark(bm)
										}).
										ContextMenu(func(m *ui.Menu) {
											m.Item(app.TP("s3mgr.open_tab_btn")).OnClick(func() {
												st.Open.Set(false)
												app.OpenBookmark(bm)
											})
											m.Separator()
											m.Item(app.TP("s3wb.delete_btn")).Danger().OnClick(func() {
												app.DeleteBookmarkByID(bm.ID)
												if st.EditingAccountID.Peek() == bm.ID {
													st.EditingAccountID.Set("")
												}
											})
										}).
										Style(
											s.Width(s.Fill),
											s.Padding(6, 8),
											s.Gap(3),
											s.Radius(4),
											s.Background(bg),
											s.BorderWidth(1),
											s.BorderColor(func() s.Color {
												if isSel {
													return s.Palette.Accent
												}
												return s.Palette.Border
											}()),
											s.Cursor(s.CursorPointer),
										).Children(func() {
										ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
											ui.Text(bm.Name).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
											GhostPillButton(app.T("s3mgr.open_filer"), bm.Name, false, func() {
												st.Open.Set(false)
												app.OpenBookmark(bm)
											})
										})
										ui.Text(CompactEndpoint(bm.URI)).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})
									}
								})
							})
						})
					})

					// Right Main Area: 10-Vendor Presets + Credentials + Bucket Discovery + Presign Generator
					ui.Column().Style(s.Gap(8), s.Grow(1), s.MinWidth(0)).Children(func() {
						// 10-Vendor S3 Preset Strip
						ui.Row().Style(s.Gap(5), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							for _, vItem := range s3vendor.Vendors() {
								v := vItem
								GhostPillButton(v.ShortLabel, v.DisplayName, curV == v.ID, func() {
									st.SelectS3VendorPreset(v.ID)
								})
							}
						})

						// Account Display Name & Optional Fixed Bucket (for bucket-scoped R2/OSS/COS/B2 tokens)
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.AccountTitle).Placeholder(app.T("s3mgr.account_name_ph")).Style(s.Grow(1), s.Basis(0))
							ui.TextInput(st.DefaultBucket).Placeholder(app.T("s3mgr.default_bkt_ph")).Style(s.Grow(1), s.Basis(0))
						})

						// Endpoint Host, Port, Region, AccountID / Profile
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.Host).Placeholder("Endpoint Host (" + vSpec.HostExample + ")").Style(s.Grow(2), s.Basis(0))
							ui.TextInput(st.Port).Placeholder("Port").Style(s.Width(68))
							ui.TextInput(st.Region).Placeholder("Region (" + vSpec.RegionHint + ")").Style(s.Grow(1), s.Basis(0))
							if vSpec.NeedsAccountID {
								ui.TextInput(st.AccountID).Placeholder("Cloudflare Account ID *").Style(s.Grow(1), s.Basis(0))
							} else {
								ui.TextInput(st.Profile).Placeholder("~/.aws Profile (Optional)").Style(s.Grow(1), s.Basis(0))
							}
						})

						// Credentials + HTTPS / Path-Style + 1-Click Keyring AK/SK Picker
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.AccessKeyID).Placeholder("Access Key ID / SecretId / HMAC Key").Style(s.Grow(1), s.Basis(0))
							PasswordInputWithEye(app, st.SecretAccessKey, PasswordInputOptions{
								Placeholder: "Secret Access Key",
								Height:      28,
								OuterStyle:  []s.Attr{s.Grow(1), s.Basis(0)},
							})
							ui.Checkbox(st.UseTLS, app.T("s3mgr.opt_https"))
							ui.Checkbox(st.PathStyle, app.T("s3mgr.opt_path_style"))
						})
						RenderS3KeyringBar(app)

						// Action Bar: Open S3 Workbench | List/Test Buckets | Save Account | + Create Bucket
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.PrimaryButton(app.T("s3mgr.open_tab_btn")).OnClick(func() {
								app.MountS3BucketFromManager(strings.TrimSpace(st.DefaultBucket.Peek()))
							})
							ui.Dynamic(func() {
								ui.Button(app.T("s3mgr.list_btn")).Disabled(st.Busy.Get()).OnClick(func() { app.RefreshS3ManagerBuckets() })
							})
							ui.Button(app.T("s3mgr.save_bm_btn")).OnClick(func() { app.SaveS3BookmarkFromManager("") })
							ui.Spacer()
							ui.TextInput(st.NewBucketInput).Placeholder("new-bucket-name").Style(s.Width(155))
							ui.Dynamic(func() {
								ui.Button(app.T("s3mgr.create_btn")).Disabled(st.Busy.Get()).OnClick(func() { app.CreateS3BucketFromManager() })
							})
						})

						ui.Dynamic(func() {
							errMsg := st.ErrorMsg.Get()
							statusMsg := st.StatusMsg.Get()
							if errMsg != "" {
								ui.Text(errMsg).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
							} else if statusMsg != "" {
								ui.Text(statusMsg).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
							}
						})

						// Discovered Buckets Scrollable List (ScrollView stays permanently mounted!)
						ui.ScrollView().Style(s.Height(168), s.Width(s.Fill), s.Padding(6, 10, 6, 6), s.Radius(4), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border)).Children(func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								bkts := st.Buckets.Get()
								ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
									if len(bkts) == 0 {
										ui.Text(app.T("s3mgr.empty_bkts_hint")).
											Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
									}
								for _, bItem := range bkts {
									b := bItem
									ui.Row().Style(
										s.Justify(s.SpaceBetween),
										s.Align(s.Center),
										s.Padding(5, 8),
										s.Radius(3),
										s.Background(s.Palette.Surface),
										s.Width(s.Fill),
									).Children(func() {
										created := ""
										if !b.CreationDate.IsZero() {
											created = " · " + b.CreationDate.Format("2006-01-02")
										}
										ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() { ui.Icon(IconDatabase).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent)); ui.Text(b.Name+created).Style(s.Font("monospace"), s.FontSize(11.5)) })
										ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
											ui.Button(app.T("s3mgr.open_filer")).OnClick(func() { app.MountS3BucketFromManager(b.Name) })
											ui.Button(app.T("s3mgr.save_bm_btn")).OnClick(func() { app.SaveS3BookmarkFromManager(b.Name) })
											DangerButtonSM(app.T("s3mgr.delete_bkt"), func() { app.DeleteS3BucketFromManager(b.Name) })
										})
									})
									}
								})
							})
						})

						// Presigned Download & Upload URL Generator
						ui.Column().Style(s.Gap(6), s.Padding(8, 10), s.Radius(4), s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("s3mgr.presign_title")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.TextInput(st.PresignBucket).Placeholder("Bucket").Style(s.Width(135))
								ui.Dynamic(func() {
									bkts := st.Buckets.Get()
									if len(bkts) > 0 {
										ui.ButtonBase().
											Label("Bucket").
											PopoverMenuButton(func(m *ui.Menu) {
												for _, item := range bkts {
													bName := item.Name
													m.Item(bName).OnClick(func() { st.PresignBucket.Set(bName) })
												}
											}).
											Style(s.Height(26), s.Padding(0, 6), s.Radius(4), s.Align(s.Center), s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent), s.Cursor(s.CursorPointer)).
											Children(func() { ui.Text("Bucket").Style(s.FontSize(10.5)) })
									}
								})
								ui.TextInput(st.PresignKey).Placeholder("object/path/file.tar.gz").Style(s.Grow(1), s.Basis(0))
								ui.Select(st.PresignTTL, []string{"15m", "1h", "24h", "168h"}).Style(s.Width(86), s.MinWidth(0))
								ui.Button(app.T("s3mgr.presign_btn")).OnClick(func() { app.GenerateS3PresignedURLFromManager() })
								ui.Button(app.T("s3mgr.presign_put_btn")).OnClick(func() { app.generateS3PresignedURLFromManagerInternal(true) })
							})
							ui.Show(func() bool { return st.PresignedURL.Get() != "" }, func() {
								ui.Text(st.PresignedURL).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
							})
						})
					})
				})
			})
		})
	})
}
