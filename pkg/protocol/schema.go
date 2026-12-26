/**
 * @file schema.go
 * @brief Declarative protocol configuration schema, field visibility evaluator, and canonical URI formatter.
 * @ingroup protocol
 */
package protocol

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FieldType defines the UI widget type for declarative configuration forms in MyGo Native UI.
type FieldType string

const (
	FieldString   FieldType = "string"
	FieldInt      FieldType = "int"
	FieldFloat    FieldType = "float"
	FieldBool     FieldType = "bool"
	FieldSecret   FieldType = "secret"
	FieldSelect   FieldType = "select"
	FieldDuration FieldType = "duration"
	FieldFilePath FieldType = "filepath"
)

// SelectOption represents an enum choice in a FieldSelect dropdown or segmented control.
type SelectOption struct {
	Value string
	Label string
}

// Condition controls dynamic field visibility (e.g., show multicast fields only when mode == "multicast").
type Condition struct {
	Field  string
	Equals any
	In     []any
}

// Evaluate checks whether the condition holds against the current config state.
func (c *Condition) Evaluate(cfg ConfigMap) bool {
	if c == nil {
		return true
	}
	val, exists := cfg[c.Field]
	if !exists {
		return false
	}
	valStr := fmt.Sprint(val)
	if c.Equals != nil && valStr == fmt.Sprint(c.Equals) {
		return true
	}
	for _, candidate := range c.In {
		if valStr == fmt.Sprint(candidate) {
			return true
		}
	}
	return false
}

// FieldSpec describes a single configuration parameter for dynamic UI generation and validation.
type FieldSpec struct {
	Key         string
	Label       string
	Group       string
	Description string
	Placeholder string
	Type        FieldType
	Default     any
	Required    bool
	Min         *float64
	Max         *float64
	Options     []SelectOption
	VisibleWhen *Condition
}

// Float64Ptr is a helper for setting numeric Min/Max bounds inline in schema definitions.
func Float64Ptr(v float64) *float64 { return &v }

// ConfigSchema declares all parameters accepted by a Driver.
type ConfigSchema struct {
	Title  string
	Fields []FieldSpec
}

// ConfigMap holds key-value parameters for opening a protocol session.
type ConfigMap map[string]any

func (m ConfigMap) Clone() ConfigMap {
	out := make(ConfigMap, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (m ConfigMap) String(key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func (m ConfigMap) Int(key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	default:
		return 0
	}
}

func (m ConfigMap) Float(key string) float64 {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case string:
		f, _ := strconv.ParseFloat(n, 64)
		return f
	default:
		return 0
	}
}

func (m ConfigMap) Bool(key string) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		parsed, _ := strconv.ParseBool(b)
		return parsed
	default:
		return false
	}
}

func (m ConfigMap) Duration(key string) time.Duration {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch d := v.(type) {
	case time.Duration:
		return d
	case int:
		return time.Duration(d) * time.Millisecond
	case string:
		parsed, err := time.ParseDuration(d)
		if err == nil {
			return parsed
		}
		if ms, err := strconv.Atoi(d); err == nil {
			return time.Duration(ms) * time.Millisecond
		}
		return 0
	default:
		return 0
	}
}

// SplitInlineHostPort extracts an inline ":port" (and strips any pasted "scheme://") when a user pastes
// "207.241.172.66:3389" or "vnc://91.80.173.80:5900" directly into a Host field, while preserving bare IPv6 literals.
func SplitInlineHostPort(rawHost string, curPort int) (string, int) {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return "", curPort
	}
	if idx := strings.Index(h, "://"); idx > 0 {
		if u, err := url.Parse(h); err == nil && u.Host != "" {
			h = u.Host
		} else {
			h = h[idx+3:]
			if slash := strings.IndexByte(h, '/'); slash >= 0 {
				h = h[:slash]
			}
		}
	}
	if sh, sp, err := net.SplitHostPort(h); err == nil {
		if p, convErr := strconv.Atoi(sp); convErr == nil && p >= 0 && p <= 65535 {
			return strings.Trim(sh, "[]"), p
		}
	}
	return strings.Trim(h, "[]"), curPort
}

// ValidateAndNormalize applies schema defaults, coerces string types (e.g. from URI queries),
// evaluates VisibleWhen rules, and checks required fields, numeric bounds, and select enums.
func (s ConfigSchema) ValidateAndNormalize(raw ConfigMap) (ConfigMap, error) {
	out := make(ConfigMap, len(s.Fields)+len(raw))
	for k, v := range raw {
		out[k] = v
	}

	hasPortField := false
	for _, f := range s.Fields {
		if f.Key == "port" {
			hasPortField = true
			break
		}
	}
	if hasPortField {
		if rawH := out.String("host"); rawH != "" {
			nh, np := SplitInlineHostPort(rawH, -1)
			out["host"] = nh
			if np > 0 {
				out["port"] = np
			}
		}
	}

	// Pass 1: apply defaults for missing or empty values.
	for _, f := range s.Fields {
		val, exists := out[f.Key]
		if !exists || val == nil || val == "" {
			if f.Default != nil {
				out[f.Key] = f.Default
			}
		}
	}

	// Pass 2: coerce types and validate active (visible) fields.
	for _, f := range s.Fields {
		visible := f.VisibleWhen.Evaluate(out)
		val, exists := out[f.Key]
		isEmpty := !exists || val == nil || val == ""

		if isEmpty {
			if visible && f.Required {
				return nil, fmt.Errorf("protocol config: missing required field %q (%s)", f.Key, f.Label)
			}
			continue
		}

		coerced, err := coerceFieldValue(f, val)
		if err != nil {
			return nil, fmt.Errorf("protocol config: invalid field %q: %w", f.Key, err)
		}
		out[f.Key] = coerced

		if !visible {
			continue
		}

		// Range validation for numbers.
		if f.Type == FieldInt || f.Type == FieldFloat {
			num := out.Float(f.Key)
			if f.Min != nil && num < *f.Min {
				return nil, fmt.Errorf("protocol config: field %q (%v) is less than minimum %v", f.Key, num, *f.Min)
			}
			if f.Max != nil && num > *f.Max {
				return nil, fmt.Errorf("protocol config: field %q (%v) exceeds maximum %v", f.Key, num, *f.Max)
			}
		}

		// Enum validation for select fields.
		if f.Type == FieldSelect && len(f.Options) > 0 {
			strVal := fmt.Sprint(coerced)
			matched := false
			for _, opt := range f.Options {
				if opt.Value == strVal {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("protocol config: field %q has unsupported option %q", f.Key, strVal)
			}
		}
	}

	return out, nil
}

func coerceFieldValue(f FieldSpec, val any) (any, error) {
	switch f.Type {
	case FieldString, FieldSecret, FieldFilePath, FieldSelect:
		return fmt.Sprint(val), nil

	case FieldInt:
		switch v := val.(type) {
		case int:
			return v, nil
		case int64:
			return int(v), nil
		case float64:
			return int(v), nil
		case string:
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("expected integer, got %q", v)
			}
			return n, nil
		default:
			return nil, fmt.Errorf("expected integer, got %T", val)
		}

	case FieldFloat:
		switch v := val.(type) {
		case float64:
			return v, nil
		case int:
			return float64(v), nil
		case int64:
			return float64(v), nil
		case string:
			n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				return nil, fmt.Errorf("expected number, got %q", v)
			}
			return n, nil
		default:
			return nil, fmt.Errorf("expected float, got %T", val)
		}

	case FieldBool:
		switch v := val.(type) {
		case bool:
			return v, nil
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return nil, fmt.Errorf("expected boolean, got %q", v)
			}
			return b, nil
		default:
			return nil, fmt.Errorf("expected boolean, got %T", val)
		}

	case FieldDuration:
		switch v := val.(type) {
		case time.Duration:
			return v, nil
		case int:
			return time.Duration(v) * time.Millisecond, nil
		case string:
			s := strings.TrimSpace(v)
			if d, err := time.ParseDuration(s); err == nil {
				return d, nil
			}
			if ms, err := strconv.Atoi(s); err == nil {
				return time.Duration(ms) * time.Millisecond, nil
			}
			return nil, fmt.Errorf("expected duration (e.g. 5s, 200ms), got %q", v)
		default:
			return nil, fmt.Errorf("expected duration, got %T", val)
		}
	}
	return val, nil
}

// ParseURI parses a connection URI into a normalized scheme and ConfigMap.
// Examples:
//   - tcp://192.168.1.10:9000?nodelay=true&keepalive=15s
//   - tcp-listen://0.0.0.0:9000?max_peers=64
//   - udp-mcast://239.255.0.1:5000?iface=eth0&multicast_ttl=4
//   - serial:///dev/ttyUSB0?baud=115200
func ParseURI(rawURI string) (string, ConfigMap, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return "", nil, fmt.Errorf("protocol uri: %w", err)
	}
	if u.Scheme == "" {
		return "", nil, fmt.Errorf("protocol uri: missing scheme in %q", rawURI)
	}

	scheme := strings.ToLower(u.Scheme)
	cfg := make(ConfigMap)

	if u.Host != "" {
		if host, portStr, splitErr := net.SplitHostPort(u.Host); splitErr == nil {
			cleanHost, inlinePort := SplitInlineHostPort(host, -1)
			cfg["host"] = cleanHost
			if inlinePort > 0 {
				cfg["port"] = inlinePort
			} else if p, convErr := strconv.Atoi(portStr); convErr == nil {
				cfg["port"] = p
			} else {
				cfg["port"] = portStr
			}
		} else {
			cfg["host"] = strings.Trim(u.Host, "[]")
		}
	}

	if u.User != nil {
		if username := u.User.Username(); username != "" {
			cfg["user"] = username
		}
		if pwd, ok := u.User.Password(); ok {
			cfg["password"] = pwd
		}
	}

	if u.Path != "" && u.Path != "/" {
		cfg["path"] = u.Path
	}

	for k, vals := range u.Query() {
		if len(vals) > 0 {
			cfg[k] = vals[len(vals)-1]
		}
	}

	return scheme, cfg, nil
}

// FormatURI builds a canonical connection URI from a scheme and ConfigMap
// (redacting secret fields unless includeSecrets is true).
func FormatURI(scheme string, cfg ConfigMap, includeSecrets bool, schema *ConfigSchema) string {
	secretKeys := map[string]bool{"password": true, "passphrase": true, "token": true, "private_key_pem": true}
	if schema != nil {
		for _, f := range schema.Fields {
			if f.Type == FieldSecret {
				secretKeys[f.Key] = true
			}
		}
	}

	host, port := SplitInlineHostPort(cfg.String("host"), cfg.Int("port"))
	hostPort := host
	if host != "" && port > 0 {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}

	u := url.URL{
		Scheme: scheme,
		Host:   hostPort,
		Path:   cfg.String("path"),
	}

	user := cfg.String("user")
	pwd := cfg.String("password")
	if user != "" {
		if pwd != "" && includeSecrets {
			u.User = url.UserPassword(user, pwd)
		} else {
			u.User = url.User(user)
		}
	} else if pwd != "" && includeSecrets {
		u.User = url.UserPassword("", pwd)
	}

	reserved := map[string]bool{
		"host": true, "port": true, "user": true, "password": true, "path": true,
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		if reserved[k] {
			continue
		}
		if secretKeys[k] && !includeSecrets {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	q := url.Values{}
	for _, k := range keys {
		val := cfg.String(k)
		if val == "" {
			continue
		}
		if !includeSecrets && (k == "proxy_url" || k == "jump_host") {
			val = RedactProxyChainSecrets(val)
		}
		q.Set(k, val)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// RedactProxyChainSecrets strips embedded passwords from comma- or pipe-separated proxy/tunnel hop URIs.
func RedactProxyChainSecrets(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var out strings.Builder
	var tok strings.Builder
	flush := func() {
		part := strings.TrimSpace(tok.String())
		tok.Reset()
		if part == "" {
			return
		}
		out.WriteString(redactSingleProxyHopSecret(part))
	}
	for _, r := range trimmed {
		if r == ',' || r == '|' {
			flush()
			out.WriteRune(r)
			continue
		}
		tok.WriteRune(r)
	}
	flush()
	return out.String()
}

func redactSingleProxyHopSecret(hop string) string {
	hasScheme := strings.Contains(hop, "://")
	probe := hop
	if !hasScheme {
		if !strings.Contains(hop, "@") {
			return hop
		}
		probe = "ssh://" + hop
	}
	u, err := url.Parse(probe)
	if err != nil || u.User == nil {
		return hop
	}
	if _, hasPw := u.User.Password(); !hasPw {
		return hop
	}
	un := u.User.Username()
	if un != "" {
		u.User = url.User(un)
	} else {
		u.User = nil
	}
	res := u.String()
	if !hasScheme {
		res = strings.TrimPrefix(res, "ssh://")
	}
	return res
}
