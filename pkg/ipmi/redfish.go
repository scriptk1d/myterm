// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file redfish.go
 * @brief Pure-Go DMTF Redfish v1 (/redfish/v1) Out-of-Band BMC client supporting
 *        Session & Basic Authentication, Chassis Power Actions, Next-Boot Target
 *        Override, Thermal/Fan/PSU Telemetry, Virtual Media ISO Mount/Eject, and
 *        System Event Log (SEL) inspection.
 * @ingroup ipmi
 */
package ipmi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DialFunc dials TCP connections to a Redfish BMC HTTPS endpoint directly or via SSH Jump Host.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func defaultTCPDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return d.DialContext(ctx, network, addr)
}

// BMCSummary captures a non-jumping telemetry snapshot of a bare-metal server BMC.
type BMCSummary struct {
	Host          string
	Manufacturer  string
	Model         string
	SerialNumber  string
	BIOSVersion   string
	BMCVersion    string
	Hostname      string
	PowerState    string // "On", "Off"
	HealthStatus  string // "OK", "Warning", "Critical"
	IndicatorLED  string // "Lit", "Blinking", "Off"
	CPUCount      int
	CPUModel      string
	MemoryGiB     int
	BootTarget    string // "None", "Pxe", "Hdd", "BiosSetup", "Cd"
	BootEnabled   string // "Disabled", "Once", "Continuous"
	PowerWatts    int
	PowerCapWatts int
	Temperatures  []TempSensor
	Fans          []FanSensor
	VirtualMedia  VirtualMediaState
	SELEntries    []SELEntry
	SampledAt     time.Time
}

type TempSensor struct {
	Name           string
	ReadingCelsius float64
	UpperCritC     float64
	Status         string
}

type FanSensor struct {
	Name       string
	ReadingRPM int
	Status     string
}

type VirtualMediaState struct {
	Inserted bool
	ImageURL string
	MediaID  string
}

type SELEntry struct {
	ID       string
	Created  string
	Severity string // "OK", "Warning", "Critical"
	Message  string
}

// RedfishClient communicates with a DMTF Redfish v1 BMC over HTTPS.
type RedfishClient struct {
	cfg        EndpointConfig
	baseURL    string
	httpClient *http.Client

	mu         sync.Mutex
	authToken  string
	sessionURI string
	sysPath    string
	chasPath   string
	mgrPath    string
}

// NewRedfishClient initializes a DMTF Redfish v1 client.
func NewRedfishClient(cfg EndpointConfig, dial DialFunc) (*RedfishClient, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("redfish: BMC host is required")
	}
	port := cfg.RedfishPort
	if port <= 0 {
		port = DefaultRedfishPort
	}
	if dial == nil {
		dial = defaultTCPDial
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureTLS,
	}
	tr := &http.Transport{
		DialContext:     dial,
		TLSClientConfig: tlsCfg,
		MaxIdleConns:    8,
		IdleConnTimeout: 30 * time.Second,
	}
	return &RedfishClient{
		cfg:     cfg,
		baseURL: "https://" + net.JoinHostPort(strings.Trim(cfg.Host, "[]"), strconv.Itoa(port)),
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
		},
	}, nil
}

func (r *RedfishClient) BaseURL() string        { return r.baseURL }
func (r *RedfishClient) Config() EndpointConfig { return r.cfg }

// Login authenticates via Redfish SessionService (`/redfish/v1/SessionService/Sessions`),
// falling back gracefully to HTTP Basic Auth on BMCs without SessionService.
func (r *RedfishClient) Login(ctx context.Context) error {
	payload, _ := json.Marshal(map[string]string{
		"UserName": r.cfg.Username,
		"Password": r.cfg.Password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/redfish/v1/SessionService/Sessions", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("redfish (%d): invalid BMC credentials", resp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		tok := strings.TrimSpace(resp.Header.Get("X-Auth-Token"))
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if tok != "" {
			r.mu.Lock()
			r.authToken = tok
			r.sessionURI = loc
			r.mu.Unlock()
		}
	} else {
		_ = raw
	}
	return r.discoverRootPaths(ctx)
}

func (r *RedfishClient) doJSON(ctx context.Context, method, apiPath string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.baseURL+apiPath, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	r.mu.Lock()
	tok := r.authToken
	r.mu.Unlock()
	if tok != "" {
		req.Header.Set("X-Auth-Token", tok)
	} else if r.cfg.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(r.cfg.Username + ":" + r.cfg.Password))
		req.Header.Set("Authorization", "Basic "+cred)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("redfish (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (r *RedfishClient) discoverRootPaths(ctx context.Context) error {
	firstMember := func(colPath, fallback string) (string, error) {
		var col struct {
			Members []struct {
				ODataID string `json:"@odata.id"`
			} `json:"Members"`
		}
		if err := r.doJSON(ctx, http.MethodGet, colPath, nil, &col); err != nil {
			return "", err
		}
		if len(col.Members) > 0 && col.Members[0].ODataID != "" {
			return col.Members[0].ODataID, nil
		}
		return fallback, nil
	}
	var (
		sysP, chasP, mgrP string
		sysErr            error
		wg                sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		sysP, sysErr = firstMember("/redfish/v1/Systems", "/redfish/v1/Systems/1")
	}()
	go func() {
		defer wg.Done()
		chasP, _ = firstMember("/redfish/v1/Chassis", "/redfish/v1/Chassis/1")
	}()
	go func() {
		defer wg.Done()
		mgrP, _ = firstMember("/redfish/v1/Managers", "/redfish/v1/Managers/BMC")
	}()
	wg.Wait()
	if sysErr != nil {
		return sysErr
	}

	r.mu.Lock()
	r.sysPath = sysP
	r.chasPath = chasP
	r.mgrPath = mgrP
	r.mu.Unlock()
	return nil
}

func (r *RedfishClient) paths(ctx context.Context) (sysP, chasP, mgrP string) {
	r.mu.Lock()
	sysP, chasP, mgrP = r.sysPath, r.chasPath, r.mgrPath
	r.mu.Unlock()
	if sysP == "" {
		_ = r.discoverRootPaths(ctx)
		r.mu.Lock()
		sysP, chasP, mgrP = r.sysPath, r.chasPath, r.mgrPath
		r.mu.Unlock()
	}
	if sysP == "" {
		sysP = "/redfish/v1/Systems/1"
	}
	if chasP == "" {
		chasP = "/redfish/v1/Chassis/1"
	}
	if mgrP == "" {
		mgrP = "/redfish/v1/Managers/BMC"
	}
	return sysP, chasP, mgrP
}

// FetchSummary collects System, Manager, Thermal, Power, VirtualMedia, and SEL hardware events concurrently.
func (r *RedfishClient) FetchSummary(ctx context.Context) (*BMCSummary, error) {
	sysP, chasP, mgrP := r.paths(ctx)

	var sys struct {
		Manufacturer string `json:"Manufacturer"`
		Model        string `json:"Model"`
		SerialNumber string `json:"SerialNumber"`
		BiosVersion  string `json:"BiosVersion"`
		HostName     string `json:"HostName"`
		PowerState   string `json:"PowerState"`
		IndicatorLED string `json:"IndicatorLED"`
		Status       struct {
			Health       string `json:"Health"`
			HealthRollup string `json:"HealthRollup"`
		} `json:"Status"`
		ProcessorSummary struct {
			Count int    `json:"Count"`
			Model string `json:"Model"`
		} `json:"ProcessorSummary"`
		MemorySummary struct {
			TotalSystemMemoryGiB float64 `json:"TotalSystemMemoryGiB"`
		} `json:"MemorySummary"`
		Boot struct {
			BootSourceOverrideTarget  string `json:"BootSourceOverrideTarget"`
			BootSourceOverrideEnabled string `json:"BootSourceOverrideEnabled"`
		} `json:"Boot"`
	}

	sum := &BMCSummary{
		Host:      r.cfg.Host,
		SampledAt: time.Now(),
	}
	var (
		sumMu  sync.Mutex
		sysErr error
		wg     sync.WaitGroup
	)

	wg.Add(6)
	go func() {
		defer wg.Done()
		if err := r.doJSON(ctx, http.MethodGet, sysP, nil, &sys); err != nil {
			sysErr = err
			return
		}
		health := sys.Status.HealthRollup
		if health == "" {
			health = sys.Status.Health
		}
		if health == "" {
			health = "OK"
		}
		sumMu.Lock()
		sum.Manufacturer = sys.Manufacturer
		sum.Model = sys.Model
		sum.SerialNumber = sys.SerialNumber
		sum.BIOSVersion = sys.BiosVersion
		sum.Hostname = sys.HostName
		sum.PowerState = sys.PowerState
		sum.HealthStatus = health
		sum.IndicatorLED = sys.IndicatorLED
		sum.CPUCount = sys.ProcessorSummary.Count
		sum.CPUModel = sys.ProcessorSummary.Model
		sum.MemoryGiB = int(sys.MemorySummary.TotalSystemMemoryGiB)
		sum.BootTarget = sys.Boot.BootSourceOverrideTarget
		sum.BootEnabled = sys.Boot.BootSourceOverrideEnabled
		sumMu.Unlock()
	}()

	go func() {
		defer wg.Done()
		var mgr struct {
			FirmwareVersion string `json:"FirmwareVersion"`
		}
		if r.doJSON(ctx, http.MethodGet, mgrP, nil, &mgr) == nil {
			sumMu.Lock()
			sum.BMCVersion = mgr.FirmwareVersion
			sumMu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		var therm struct {
			Temperatures []struct {
				Name                   string  `json:"Name"`
				ReadingCelsius         float64 `json:"ReadingCelsius"`
				UpperThresholdCritical float64 `json:"UpperThresholdCritical"`
				Status                 struct {
					Health string `json:"Health"`
				} `json:"Status"`
			} `json:"Temperatures"`
			Fans []struct {
				Name    string `json:"Name"`
				Reading int    `json:"Reading"`
				Status  struct {
					Health string `json:"Health"`
				} `json:"Status"`
			} `json:"Fans"`
		}
		if r.doJSON(ctx, http.MethodGet, chasP+"/Thermal", nil, &therm) == nil {
			temps := make([]TempSensor, 0, len(therm.Temperatures))
			for _, tp := range therm.Temperatures {
				st := tp.Status.Health
				if st == "" {
					st = "OK"
				}
				temps = append(temps, TempSensor{
					Name:           tp.Name,
					ReadingCelsius: tp.ReadingCelsius,
					UpperCritC:     tp.UpperThresholdCritical,
					Status:         st,
				})
			}
			fans := make([]FanSensor, 0, len(therm.Fans))
			for _, fn := range therm.Fans {
				st := fn.Status.Health
				if st == "" {
					st = "OK"
				}
				fans = append(fans, FanSensor{
					Name:       fn.Name,
					ReadingRPM: fn.Reading,
					Status:     st,
				})
			}
			sumMu.Lock()
			sum.Temperatures = temps
			sum.Fans = fans
			sumMu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		var pwr struct {
			PowerControl []struct {
				PowerConsumedWatts int `json:"PowerConsumedWatts"`
				PowerCapacityWatts int `json:"PowerCapacityWatts"`
			} `json:"PowerControl"`
		}
		if r.doJSON(ctx, http.MethodGet, chasP+"/Power", nil, &pwr) == nil && len(pwr.PowerControl) > 0 {
			sumMu.Lock()
			sum.PowerWatts = pwr.PowerControl[0].PowerConsumedWatts
			sum.PowerCapWatts = pwr.PowerControl[0].PowerCapacityWatts
			sumMu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		var vmCol struct {
			Members []struct {
				ODataID string `json:"@odata.id"`
			} `json:"Members"`
		}
		if r.doJSON(ctx, http.MethodGet, mgrP+"/VirtualMedia", nil, &vmCol) == nil && len(vmCol.Members) > 0 {
			vmPath := vmCol.Members[0].ODataID
			var vm struct {
				Id       string `json:"Id"`
				Inserted bool   `json:"Inserted"`
				Image    string `json:"Image"`
			}
			if r.doJSON(ctx, http.MethodGet, vmPath, nil, &vm) == nil {
				sumMu.Lock()
				sum.VirtualMedia = VirtualMediaState{
					MediaID:  vm.Id,
					Inserted: vm.Inserted,
					ImageURL: vm.Image,
				}
				sumMu.Unlock()
			}
		}
	}()

	go func() {
		defer wg.Done()
		var sel struct {
			Members []struct {
				Id       string `json:"Id"`
				Created  string `json:"Created"`
				Severity string `json:"Severity"`
				Message  string `json:"Message"`
			} `json:"Members"`
		}
		if r.doJSON(ctx, http.MethodGet, sysP+"/LogServices/SEL/Entries", nil, &sel) == nil {
			entries := make([]SELEntry, 0, len(sel.Members))
			for _, e := range sel.Members {
				entries = append(entries, SELEntry{
					ID:       e.Id,
					Created:  e.Created,
					Severity: e.Severity,
					Message:  e.Message,
				})
			}
			sumMu.Lock()
			sum.SELEntries = entries
			sumMu.Unlock()
		}
	}()

	wg.Wait()
	if sysErr != nil {
		return nil, sysErr
	}
	return sum, nil
}

// ResetSystem triggers a Redfish ComputerSystem.Reset power action
// ("On", "ForceOff", "GracefulShutdown", "ForceRestart", "PowerCycle").
func (r *RedfishClient) ResetSystem(ctx context.Context, resetType string) error {
	sysP, _, _ := r.paths(ctx)
	return r.doJSON(ctx, http.MethodPost, sysP+"/Actions/ComputerSystem.Reset", map[string]string{
		"ResetType": resetType,
	}, nil)
}

// SetBootOverride configures Next-Boot source ("None", "Pxe", "Hdd", "BiosSetup", "Cd") and persistence ("Once" or "Continuous").
func (r *RedfishClient) SetBootOverride(ctx context.Context, target, enabled string) error {
	sysP, _, _ := r.paths(ctx)
	if enabled == "" {
		if target == "None" {
			enabled = "Disabled"
		} else {
			enabled = "Once"
		}
	}
	return r.doJSON(ctx, http.MethodPatch, sysP, map[string]any{
		"Boot": map[string]string{
			"BootSourceOverrideTarget":  target,
			"BootSourceOverrideEnabled": enabled,
		},
	}, nil)
}

// SetIndicatorLED updates the physical chassis UID Locator LED ("Lit", "Blinking", "Off").
func (r *RedfishClient) SetIndicatorLED(ctx context.Context, state string) error {
	sysP, _, _ := r.paths(ctx)
	return r.doJSON(ctx, http.MethodPatch, sysP, map[string]string{
		"IndicatorLED": state,
	}, nil)
}

// InsertVirtualMedia mounts a remote HTTP/HTTPS/NFS ISO image onto VirtualMedia CD1.
func (r *RedfishClient) InsertVirtualMedia(ctx context.Context, imageURL string) error {
	imageURL = strings.TrimSpace(imageURL)
	if imageURL == "" {
		return errors.New("redfish: virtual media ISO URL is required")
	}
	_, _, mgrP := r.paths(ctx)
	return r.doJSON(ctx, http.MethodPost, mgrP+"/VirtualMedia/CD1/Actions/VirtualMedia.InsertMedia", map[string]any{
		"Image":    imageURL,
		"Inserted": true,
	}, nil)
}

// EjectVirtualMedia unmounts the currently mounted virtual ISO image.
func (r *RedfishClient) EjectVirtualMedia(ctx context.Context) error {
	_, _, mgrP := r.paths(ctx)
	return r.doJSON(ctx, http.MethodPost, mgrP+"/VirtualMedia/CD1/Actions/VirtualMedia.EjectMedia", map[string]any{}, nil)
}

// ClearSEL clears the BMC System Event Log.
func (r *RedfishClient) ClearSEL(ctx context.Context) error {
	sysP, _, _ := r.paths(ctx)
	return r.doJSON(ctx, http.MethodPost, sysP+"/LogServices/SEL/Actions/LogService.ClearLog", map[string]any{}, nil)
}

func (r *RedfishClient) Close(ctx context.Context) error {
	r.mu.Lock()
	sessURI := r.sessionURI
	r.sessionURI = ""
	r.authToken = ""
	r.mu.Unlock()
	if sessURI != "" && strings.HasPrefix(sessURI, "/") {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		logoutCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), 3*time.Second)
		defer cancel()
		_ = r.doJSON(logoutCtx, http.MethodDelete, sessURI, nil, nil)
	}
	r.httpClient.CloseIdleConnections()
	return nil
}
