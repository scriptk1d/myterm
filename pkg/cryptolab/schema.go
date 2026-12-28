// SPDX-License-Identifier: MIT
// Copyright (c) 2026 myterm contributors
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file schema.go
 * @brief Core schema, operation registry, pipeline execution engine, and shared byte/padding helpers for myterm cryptolab.
 */

package cryptolab

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MaxOutputBytes caps intermediate and final pipeline output (32 MiB) to prevent OOM and decompression bombs.
	MaxOutputBytes = 32 * 1024 * 1024
	// PreviewMaxBytes caps trace and result preview strings.
	PreviewMaxBytes = 512
)

// CategoryID identifies an operation group in the cryptolab palette.
type CategoryID string

const (
	CategoryFavorites   CategoryID = "favorites"
	CategoryEncoding    CategoryID = "encoding"
	CategorySymmetric   CategoryID = "symmetric"
	CategoryHash        CategoryID = "hash"
	CategoryKDF         CategoryID = "kdf"
	CategoryAsymmetric  CategoryID = "asymmetric"
	CategoryCompression CategoryID = "compression"
	CategoryData        CategoryID = "data"
)

// CategoryInfo describes a palette category with a stable English label and i18n key.
type CategoryInfo struct {
	ID       CategoryID `json:"id"`
	Label    string     `json:"label"`
	LabelKey string     `json:"label_key"`
}

// ParamKind defines the UI widget kind for a parameter.
type ParamKind string

const (
	ParamSelect ParamKind = "select"
	ParamText   ParamKind = "text"
	ParamSecret ParamKind = "secret"
	ParamInt    ParamKind = "int"
	ParamBool   ParamKind = "bool"
)

// ParamOption is a selectable value/label pair for ParamSelect fields.
type ParamOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// ParamSpec describes a single typed parameter for an operation.
type ParamSpec struct {
	Key         string              `json:"key"`
	Label       string              `json:"label"`
	Kind        ParamKind           `json:"kind"`
	Default     string              `json:"default"`
	Placeholder string              `json:"placeholder"`
	Options     []ParamOption       `json:"options,omitempty"`
	ShowWhen    map[string][]string `json:"show_when,omitempty"`
}

// VisibleFor reports whether p is applicable under current step parameter values.
// For example, ECB mode has no IV at all, stream/AEAD modes (GCM/CTR/CFB/OFB) have no block padding,
// and non-AEAD modes have no AAD or GCM tag layout.
func (p ParamSpec) VisibleFor(values map[string]string) bool {
	if len(p.ShowWhen) == 0 {
		return true
	}
	for depKey, allowedList := range p.ShowWhen {
		cur := strings.TrimSpace(values[depKey])
		matched := false
		for _, allowed := range allowedList {
			if strings.EqualFold(cur, allowed) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// OpSpec describes a registered operation in the zero-JSON catalog.
type OpSpec struct {
	ID               string      `json:"id"`
	Category         CategoryID  `json:"category"`
	Name             string      `json:"name"`
	Summary          string      `json:"summary"`
	Params           []ParamSpec `json:"params,omitempty"`
	ReversiblePairID string      `json:"reversible_pair_id,omitempty"`
}

// RecipeStep is a single step in a user pipeline recipe.
type RecipeStep struct {
	ID       string            `json:"id"`
	OpID     string            `json:"op_id"`
	Params   map[string]string `json:"params,omitempty"`
	Disabled bool              `json:"disabled,omitempty"`
}

// StepTrace captures execution telemetry and preview for one pipeline step.
type StepTrace struct {
	StepIndex      int    `json:"step_index"`
	OpID           string `json:"op_id"`
	OpName         string `json:"op_name"`
	OutputPreview  string `json:"output_preview"`
	OutputLen      int    `json:"output_len"`
	DurationMicros int64  `json:"duration_micros"`
	Err            string `json:"err,omitempty"`
}

// BakeResult holds the output, diagnostics, and per-step trace of Bake.
type BakeResult struct {
	Output             []byte      `json:"output"`
	IsUTF8             bool        `json:"is_utf8"`
	HexPreview         string      `json:"hex_preview"`
	EntropyBitsPerByte float64     `json:"entropy_bits_per_byte"`
	Traces             []StepTrace `json:"traces"`
	TotalMicros        int64       `json:"total_micros"`
}

// MagicSuggestion is a non-destructive auto-detected decoding recommendation.
type MagicSuggestion struct {
	Label      string       `json:"label"`
	Confidence string       `json:"confidence"`
	Steps      []RecipeStep `json:"steps"`
	Preview    string       `json:"preview"`
}

// RecipePreset is a built-in ready-to-run workflow for DevOps and security engineers.
type RecipePreset struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Summary     string       `json:"summary"`
	SampleInput string       `json:"sample_input"`
	Steps       []RecipeStep `json:"steps"`
}

// OpFunc executes a single operation on input bytes with resolved parameters.
type OpFunc func(ctx context.Context, input []byte, params map[string]string) ([]byte, error)

type registeredOp struct {
	spec OpSpec
	fn   OpFunc
}

var (
	regMu sync.RWMutex
	reg   = make(map[string]registeredOp)
	order []string
)

// Register adds an operation specification and handler to the global catalog.
func Register(spec OpSpec, fn OpFunc) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, exists := reg[spec.ID]; !exists {
		order = append(order, spec.ID)
	}
	reg[spec.ID] = registeredOp{spec: spec, fn: fn}
}

// Categories returns all palette categories in display order.
func Categories() []CategoryInfo {
	return []CategoryInfo{
		{ID: CategoryFavorites, Label: "Favorites", LabelKey: CategoryKey(CategoryFavorites)},
		{ID: CategoryEncoding, Label: "Encoding", LabelKey: CategoryKey(CategoryEncoding)},
		{ID: CategorySymmetric, Label: "Symmetric", LabelKey: CategoryKey(CategorySymmetric)},
		{ID: CategoryHash, Label: "Hash & MAC", LabelKey: CategoryKey(CategoryHash)},
		{ID: CategoryKDF, Label: "KDF & Passwords", LabelKey: CategoryKey(CategoryKDF)},
		{ID: CategoryAsymmetric, Label: "Asymmetric & JWT", LabelKey: CategoryKey(CategoryAsymmetric)},
		{ID: CategoryCompression, Label: "Compression", LabelKey: CategoryKey(CategoryCompression)},
		{ID: CategoryData, Label: "Data & Network", LabelKey: CategoryKey(CategoryData)},
	}
}

// CategoryKey returns the stable i18n lookup key for a category.
func CategoryKey(id CategoryID) string {
	return "clab.cat." + string(id)
}

// OpNameKey returns the stable i18n lookup key for an operation display name.
func OpNameKey(opID string) string {
	return "clab.op." + opID
}

// OpSummaryKey returns the stable i18n lookup key for an operation summary.
func OpSummaryKey(opID string) string {
	return "clab.op." + opID + ".summary"
}

// Catalog returns a copy of all registered operations in registration order.
func Catalog() []OpSpec {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]OpSpec, 0, len(order))
	for _, id := range order {
		out = append(out, cloneOpSpec(reg[id].spec))
	}
	return out
}

// CatalogByCategory returns registered operations belonging to the given category.
func CatalogByCategory(cat CategoryID) []OpSpec {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]OpSpec, 0)
	for _, id := range order {
		s := reg[id].spec
		if s.Category == cat {
			out = append(out, cloneOpSpec(s))
		}
	}
	return out
}

// LookupOp retrieves the specification of an operation by ID.
func LookupOp(id string) (OpSpec, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	r, ok := reg[id]
	if !ok {
		return OpSpec{}, false
	}
	return cloneOpSpec(r.spec), true
}

func cloneOpSpec(s OpSpec) OpSpec {
	cp := s
	if len(s.Params) > 0 {
		cp.Params = make([]ParamSpec, len(s.Params))
		for i, p := range s.Params {
			pp := p
			if len(p.Options) > 0 {
				pp.Options = make([]ParamOption, len(p.Options))
				copy(pp.Options, p.Options)
			}
			cp.Params[i] = pp
		}
	}
	return cp
}

func resolveParams(spec OpSpec, provided map[string]string) map[string]string {
	res := make(map[string]string, len(spec.Params)+len(provided))
	for _, p := range spec.Params {
		res[p.Key] = p.Default
	}
	for k, v := range provided {
		res[k] = v
	}
	return res
}

// Bake executes the ordered pipeline recipe on input with safety caps and context cancellation.
func Bake(ctx context.Context, input []byte, steps []RecipeStep) (BakeResult, error) {
	startAll := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	if len(input) > MaxOutputBytes {
		return BakeResult{}, fmt.Errorf("input exceeds maximum allowed size of %d bytes", MaxOutputBytes)
	}

	cur := make([]byte, len(input))
	copy(cur, input)

	traces := make([]StepTrace, 0, len(steps))
	for i, step := range steps {
		if err := ctx.Err(); err != nil {
			res := buildBakeResult(cur, traces, time.Since(startAll))
			return res, fmt.Errorf("pipeline cancelled before step %d (%s): %w", i, step.OpID, err)
		}
		if step.Disabled {
			continue
		}

		regMu.RLock()
		entry, ok := reg[step.OpID]
		regMu.RUnlock()
		if !ok {
			err := fmt.Errorf("unknown operation %q", step.OpID)
			traces = append(traces, StepTrace{
				StepIndex: i,
				OpID:      step.OpID,
				OpName:    step.OpID,
				Err:       err.Error(),
			})
			return buildBakeResult(cur, traces, time.Since(startAll)), err
		}

		params := resolveParams(entry.spec, step.Params)
		t0 := time.Now()
		out, err := entry.fn(ctx, cur, params)
		dur := time.Since(t0).Microseconds()

		if err != nil {
			traces = append(traces, StepTrace{
				StepIndex:      i,
				OpID:           step.OpID,
				OpName:         entry.spec.Name,
				DurationMicros: dur,
				Err:            err.Error(),
			})
			return buildBakeResult(cur, traces, time.Since(startAll)), fmt.Errorf("step %d (%s): %w", i, step.OpID, err)
		}
		if len(out) > MaxOutputBytes {
			err := fmt.Errorf("output exceeds maximum allowed size of %d bytes", MaxOutputBytes)
			traces = append(traces, StepTrace{
				StepIndex:      i,
				OpID:           step.OpID,
				OpName:         entry.spec.Name,
				OutputLen:      len(out),
				DurationMicros: dur,
				Err:            err.Error(),
			})
			return buildBakeResult(cur, traces, time.Since(startAll)), fmt.Errorf("step %d (%s): %w", i, step.OpID, err)
		}

		cur = out
		traces = append(traces, StepTrace{
			StepIndex:      i,
			OpID:           step.OpID,
			OpName:         entry.spec.Name,
			OutputPreview:  makePreview(cur, PreviewMaxBytes),
			OutputLen:      len(cur),
			DurationMicros: dur,
		})
	}

	return buildBakeResult(cur, traces, time.Since(startAll)), nil
}

func buildBakeResult(output []byte, traces []StepTrace, elapsed time.Duration) BakeResult {
	return BakeResult{
		Output:             output,
		IsUTF8:             utf8.Valid(output) && isMostlyPrintable(output),
		HexPreview:         makeHexPreview(output, 128),
		EntropyBitsPerByte: ShannonEntropy(output),
		Traces:             traces,
		TotalMicros:        elapsed.Microseconds(),
	}
}

// InvertRecipe reverses step order and replaces each enabled step with its ReversiblePairID.
// Returns (nil, false) if any enabled step is not reversible.
func InvertRecipe(steps []RecipeStep) ([]RecipeStep, bool) {
	out := make([]RecipeStep, 0, len(steps))
	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		if s.Disabled {
			continue
		}
		spec, ok := LookupOp(s.OpID)
		if !ok || spec.ReversiblePairID == "" {
			return nil, false
		}
		paramsCopy := make(map[string]string, len(s.Params))
		for k, v := range s.Params {
			paramsCopy[k] = v
		}
		out = append(out, RecipeStep{
			ID:     s.ID + "_inv",
			OpID:   spec.ReversiblePairID,
			Params: paramsCopy,
		})
	}
	return out, true
}

// ParseFormattedBytes decodes a string in utf8, hex, base64, or latin1 format into raw bytes.
func ParseFormattedBytes(raw, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "utf8", "utf-8", "text":
		return []byte(raw), nil
	case "hex":
		return decodeHexTolerant([]byte(raw))
	case "base64", "b64":
		return decodeBase64Flexible([]byte(raw), "auto")
	case "latin1", "iso-8859-1", "bytes":
		out := make([]byte, 0, len(raw))
		for _, r := range raw {
			if r > 255 {
				return nil, fmt.Errorf("latin1 rune out of range: U+%04X", r)
			}
			out = append(out, byte(r))
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported byte format %q (expected utf8, hex, base64, or latin1)", format)
	}
}

// ApplyPadding applies pkcs7, zero, iso7816, or none padding to data for the given blockSize.
func ApplyPadding(data []byte, blockSize int, scheme string) ([]byte, error) {
	if blockSize <= 0 || blockSize > 255 {
		return nil, fmt.Errorf("invalid block size %d", blockSize)
	}
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "", "pkcs7":
		pad := blockSize - (len(data) % blockSize)
		out := make([]byte, len(data)+pad)
		copy(out, data)
		for i := len(data); i < len(out); i++ {
			out[i] = byte(pad)
		}
		return out, nil
	case "zero", "zeros":
		rem := len(data) % blockSize
		if rem == 0 {
			out := make([]byte, len(data))
			copy(out, data)
			return out, nil
		}
		out := make([]byte, len(data)+(blockSize-rem))
		copy(out, data)
		return out, nil
	case "iso7816", "iso7816-4":
		pad := blockSize - (len(data) % blockSize)
		out := make([]byte, len(data)+pad)
		copy(out, data)
		out[len(data)] = 0x80
		return out, nil
	case "none":
		if len(data)%blockSize != 0 {
			return nil, fmt.Errorf("input length %d is not a multiple of block size %d with padding=none", len(data), blockSize)
		}
		out := make([]byte, len(data))
		copy(out, data)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported padding scheme %q", scheme)
	}
}

// RemovePadding strips pkcs7, zero, iso7816, or none padding from decrypted data.
func RemovePadding(data []byte, blockSize int, scheme string) ([]byte, error) {
	if len(data) == 0 {
		if strings.ToLower(strings.TrimSpace(scheme)) == "none" || strings.ToLower(strings.TrimSpace(scheme)) == "zero" {
			return []byte{}, nil
		}
		return nil, errors.New("cannot unpad empty data")
	}
	if len(data)%blockSize != 0 {
		return nil, fmt.Errorf("padded data length %d is not a multiple of block size %d", len(data), blockSize)
	}
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "", "pkcs7":
		pad := int(data[len(data)-1])
		if pad == 0 || pad > blockSize || pad > len(data) {
			return nil, fmt.Errorf("invalid pkcs7 padding byte: %d", pad)
		}
		for i := len(data) - pad; i < len(data); i++ {
			if data[i] != byte(pad) {
				return nil, errors.New("invalid pkcs7 padding bytes")
			}
		}
		return append([]byte(nil), data[:len(data)-pad]...), nil
	case "zero", "zeros":
		return append([]byte(nil), bytes.TrimRight(data, "\x00")...), nil
	case "iso7816", "iso7816-4":
		idx := len(data) - 1
		for idx >= 0 && data[idx] == 0x00 {
			idx--
		}
		if idx < 0 || data[idx] != 0x80 {
			return nil, errors.New("invalid iso7816-4 padding marker")
		}
		return append([]byte(nil), data[:idx]...), nil
	case "none":
		return append([]byte(nil), data...), nil
	default:
		return nil, fmt.Errorf("unsupported padding scheme %q", scheme)
	}
}

// ShannonEntropy computes the Shannon entropy in bits per byte (0.0 to 8.0).
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func makePreview(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return ""
	}
	slice := data
	truncated := false
	if len(slice) > maxBytes {
		slice = slice[:maxBytes]
		truncated = true
	}
	var b strings.Builder
	if utf8.Valid(slice) && isMostlyPrintable(slice) {
		b.Write(slice)
	} else {
		b.WriteString(hex.EncodeToString(slice))
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}

func makeHexPreview(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return ""
	}
	slice := data
	truncated := false
	if len(slice) > maxBytes {
		slice = slice[:maxBytes]
		truncated = true
	}
	encoded := hex.EncodeToString(slice)
	var b strings.Builder
	for i := 0; i < len(encoded); i += 2 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(encoded[i : i+2])
	}
	if truncated {
		b.WriteString(" ...")
	}
	return b.String()
}

func isMostlyPrintable(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	nonPrint := 0
	for _, b := range data {
		if b == '\n' || b == '\r' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			nonPrint++
		}
	}
	return float64(nonPrint)/float64(len(data)) <= 0.1
}

func paramInt(params map[string]string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(params[key])
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("parameter %q must be an integer, got %q", key, raw)
	}
	return v, nil
}

func paramBool(params map[string]string, key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(params[key]))
	if raw == "" {
		return fallback
	}
	return raw == "true" || raw == "1" || raw == "yes" || raw == "on"
}

func formatOutputBytes(data []byte, format string) []byte {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "hex_upper":
		return []byte(strings.ToUpper(hex.EncodeToString(data)))
	case "base64":
		return []byte(base64.StdEncoding.EncodeToString(data))
	case "raw":
		return append([]byte(nil), data...)
	default:
		return []byte(hex.EncodeToString(data))
	}
}

func decodeHexTolerant(input []byte) ([]byte, error) {
	return DecodeHexMultiFormat(input, "auto")
}

func decodeBase64Flexible(input []byte, variant string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, string(input))
	switch strings.ToLower(strings.TrimSpace(variant)) {
	case "std", "standard":
		return base64.StdEncoding.DecodeString(cleaned)
	case "url", "url_safe":
		return base64.URLEncoding.DecodeString(cleaned)
	case "raw_std":
		return base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "="))
	case "raw_url":
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "="))
	default:
		// Auto-detect URL-safe vs standard and padded vs unpadded.
		if strings.ContainsAny(cleaned, "-_") {
			if out, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(cleaned, "=")); err == nil {
				return out, nil
			}
			return base64.URLEncoding.DecodeString(cleaned)
		}
		if out, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "=")); err == nil {
			return out, nil
		}
		return base64.StdEncoding.DecodeString(cleaned)
	}
}

// sortedMapKeys is a small utility for deterministic formatting.
func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
