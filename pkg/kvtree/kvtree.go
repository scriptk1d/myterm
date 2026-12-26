/**
 * @file kvtree.go
 * @brief Schema-agnostic JSON, NDJSON, Embedded-JSON, and Key-Value parser producing a searchable,
 *        collapsible File-Explorer Folder Tree with depth-level expansion, breadcrumb resolution,
 *        and subtree JSON serialization for arbitrary container/Pod/host inspect payloads and logs.
 * @ingroup kvtree
 */
package kvtree

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// NodeKind classifies the data type of a node in a visual JSON / KV folder tree.
type NodeKind string

const (
	KindObject NodeKind = "object"
	KindArray  NodeKind = "array"
	KindString NodeKind = "string"
	KindNumber NodeKind = "number"
	KindBool   NodeKind = "bool"
	KindNull   NodeKind = "null"
)

// KVNode represents a folder (JSON Object / Array) or leaf property inside a structured folder tree.
type KVNode struct {
	ID        string
	ParentID  string
	Key       string
	Path      string
	Kind      NodeKind
	ValueText string
	RawValue  any
	Depth     int
	Children  []*KVNode
}

// IsBranch reports whether the node is an expandable folder containing child items.
func (n *KVNode) IsBranch() bool {
	return n != nil && len(n.Children) > 0
}

// HighlightFact represents a concise top-bar summary attribute dynamically extracted from a parsed document.
type HighlightFact struct {
	Label string
	Value string
}

// BreadcrumbItem represents one clickable segment along a node's root-to-leaf directory trail.
type BreadcrumbItem struct {
	NodeID   string
	Label    string
	IsFolder bool
}

// ParsedDocument holds the root folder tree, fast ID lookup index, top-level folder names, and summary facts.
type ParsedDocument struct {
	Format     string // "json" or "kv"
	Root       *KVNode
	ByID       map[string]*KVNode
	Sections   []string
	Highlights []HighlightFact
	TotalNodes int
}

// NodeByID resolves a node by its unique tree ID in O(1).
func (d *ParsedDocument) NodeByID(id string) *KVNode {
	if d == nil || id == "" || d.ByID == nil {
		return nil
	}
	return d.ByID[id]
}

// Breadcrumbs returns the root-to-target folder breadcrumb trail for `nodeID`.
const maxKVTreeDepth = 64

// ChildNodeID returns a collision-free child node ID under parentID, preserving plain "parent.key"
// IDs for keys without '.' or '\' while escaping '.' and '\' so dotted keys never collide.
func ChildNodeID(parentID, key string) string {
	esc := strings.ReplaceAll(key, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `.`, `\.`)
	return parentID + "." + esc
}

func uniqueChildNodeID(parentID, key string, seq int, index map[string]*KVNode) string {
	cid := ChildNodeID(parentID, key)
	if index != nil {
		if _, exists := index[cid]; exists {
			cid = cid + "#" + strconv.Itoa(seq)
		}
	}
	return cid
}

func (d *ParsedDocument) Breadcrumbs(nodeID string) []BreadcrumbItem {
	n := d.NodeByID(nodeID)
	if n == nil {
		return nil
	}
	var chain []BreadcrumbItem
	visited := make(map[string]struct{}, 16)
	cur := n
	for steps := 0; cur != nil && cur.ID != "root" && steps <= maxKVTreeDepth+8; steps++ {
		if _, seen := visited[cur.ID]; seen {
			break
		}
		visited[cur.ID] = struct{}{}
		chain = append(chain, BreadcrumbItem{
			NodeID:   cur.ID,
			Label:    cur.Key,
			IsFolder: cur.IsBranch(),
		})
		cur = d.NodeByID(cur.ParentID)
	}
	// Reverse to root -> leaf order
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// SubtreePrettyJSON serializes a folder or leaf node back into cleanly indented 2-space JSON.
func SubtreePrettyJSON(n *KVNode) string {
	if n == nil {
		return ""
	}
	if !n.IsBranch() && n.RawValue == nil && n.Kind != KindNull {
		return n.ValueText
	}
	target := n.RawValue
	if target == nil && n.IsBranch() {
		// Reconstruct map from KV fallback nodes
		m := make(map[string]any, len(n.Children))
		for _, ch := range n.Children {
			m[ch.Key] = ch.ValueText
		}
		target = m
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(target); err != nil {
		return n.ValueText
	}
	return strings.TrimRight(buf.String(), "\n")
}

// FlatRow represents one visible row in the scrollable File-Explorer Folder Tree renderer,
// including ancestor continuation flags for drawing vertical folder-tree guide rails.
type FlatRow struct {
	Node              *KVNode
	Expanded          bool
	MatchDirect       bool
	IsLastChild       bool
	AncestorContinues []bool
}

var priorityKeyOrder = map[string]int{
	"name":            1,
	"id":              2,
	"state":           3,
	"status":          4,
	"image":           5,
	"imageid":         6,
	"created":         7,
	"platform":        8,
	"config":          9,
	"mounts":          10,
	"networksettings": 11,
	"ports":           12,
	"hostconfig":      13,
	"graphdriver":     14,
	"metadata":        15,
	"spec":            16,
}

// ParseStructured parses arbitrary JSON (including `InspectContainer` outputs prefixed by a summary banner,
// single-element `docker inspect` `[ { ... } ]` arrays, or strings containing embedded JSON) or clean `Key: Value`
// text output into a hierarchical File-Explorer Folder Tree.
func ParseStructured(raw string) (*ParsedDocument, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, false
	}

	if val, ok := extractAndDecodeJSON(trimmed); ok {
		// Unwrap single-element top-level inspect arrays `[ { ... } ]` while preserving multi-element arrays.
		if arr, isArr := val.([]any); isArr && len(arr) == 1 {
			if obj, isObj := arr[0].(map[string]any); isObj {
				val = obj
			}
		}
		var count int
		index := make(map[string]*KVNode, 64)
		root := buildNode("root", "", "", "", val, -1, &count, index)
		doc := &ParsedDocument{
			Format:     "json",
			Root:       root,
			ByID:       index,
			TotalNodes: count,
		}
		for _, ch := range root.Children {
			if ch.IsBranch() {
				doc.Sections = append(doc.Sections, ch.Key)
			}
		}
		doc.Highlights = extractDynamicHighlights(root)
		return doc, true
	}

	// Fallback: parse non-JSON `Key: Value` or `KEY=VALUE` lines (e.g. `virsh dominfo`, `systemctl show`).
	if kvDoc, ok := parseLineKeyValueFallback(trimmed); ok {
		return kvDoc, true
	}
	return nil, false
}

// TryParseJSONLogLine extracts and parses a JSON object embedded in a single log line
// (supporting leading timestamps or stream prefixes such as `2026-12-21T06:55:51Z stdout F {"method":"GET",...}`).
func TryParseJSONLogLine(line string) (*ParsedDocument, bool) {
	s := strings.TrimSpace(line)
	if s == "" {
		return nil, false
	}
	braceIdx := strings.IndexByte(s, '{')
	endIdx := strings.LastIndexByte(s, '}')
	if braceIdx < 0 || endIdx <= braceIdx {
		return nil, false
	}
	candidate := s[braceIdx : endIdx+1]
	if val, ok := decodeJSONStrict(candidate); ok {
		if _, isObj := val.(map[string]any); isObj {
			var count int
			index := make(map[string]*KVNode, 16)
			root := buildNode("root", "", "", "", val, -1, &count, index)
			return &ParsedDocument{
				Format:     "json",
				Root:       root,
				ByID:       index,
				Highlights: extractDynamicHighlights(root),
				TotalNodes: count,
			}, true
		}
	}
	return nil, false
}

// extractJSONPayload locates the pure JSON document inside `s`, supporting leading summary headers
// (such as `InspectContainer`'s `ID: ...\n────\n{\n ...}`) or CLI warning lines before the opening `{` or `[`.
func extractJSONPayload(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return "", false
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if _, ok := decodeJSONStrict(trimmed); ok {
			return trimmed, true
		}
	}
	offset := 0
	for offset < len(trimmed) {
		nl := strings.IndexByte(trimmed[offset:], '\n')
		if nl < 0 {
			break
		}
		lineStart := offset + nl + 1
		offset = lineStart
		rest := strings.TrimSpace(trimmed[lineStart:])
		if len(rest) >= 2 && (rest[0] == '{' || rest[0] == '[') {
			if _, ok := decodeJSONStrict(rest); ok {
				return rest, true
			}
		}
	}
	return "", false
}

func extractAndDecodeJSON(s string) (any, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return nil, false
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		if v, ok := decodeJSONStrict(trimmed); ok {
			return v, true
		}
	}
	offset := 0
	for offset < len(trimmed) {
		nl := strings.IndexByte(trimmed[offset:], '\n')
		if nl < 0 {
			break
		}
		lineStart := offset + nl + 1
		offset = lineStart
		rest := strings.TrimSpace(trimmed[lineStart:])
		if len(rest) >= 2 && (rest[0] == '{' || rest[0] == '[') {
			if v, ok := decodeJSONStrict(rest); ok {
				return v, true
			}
		}
	}
	return nil, false
}

func decodeJSONStrict(s string) (any, bool) {
	if len(s) < 2 {
		return nil, false
	}
	first := s[0]
	if first != '{' && first != '[' {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, false
	}
	return v, true
}

func buildNode(id, parentID, key, path string, val any, depth int, total *int, index map[string]*KVNode) *KVNode {
	*total++
	node := &KVNode{
		ID:       id,
		ParentID: parentID,
		Key:      key,
		Path:     path,
		RawValue: val,
		Depth:    depth,
	}
	if index != nil {
		index[id] = node
	}
	if depth >= maxKVTreeDepth {
		node.Kind = KindString
		if b, err := json.Marshal(val); err == nil {
			node.ValueText = string(b)
		} else {
			node.ValueText = fmt.Sprintf("%v", val)
		}
		return node
	}

	switch tv := val.(type) {
	case map[string]any:
		node.Kind = KindObject
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		// Sort folders (non-empty objects/arrays) and priority keys cleanly like an IDE folder tree.
		sort.Slice(keys, func(i, j int) bool {
			pi := priorityKeyOrder[strings.ToLower(keys[i])]
			pj := priorityKeyOrder[strings.ToLower(keys[j])]
			if pi != pj {
				if pi == 0 {
					return false
				}
				if pj == 0 {
					return true
				}
				return pi < pj
			}
			bi := isNonEmptyContainer(tv[keys[i]])
			bj := isNonEmptyContainer(tv[keys[j]])
			if bi != bj {
				return bi // Folders appear together before plain files within the same directory
			}
			return strings.ToLower(keys[i]) < strings.ToLower(keys[j])
		})
		node.ValueText = fmt.Sprintf("%d items", len(keys))
		if len(keys) == 0 {
			node.ValueText = "{}"
		}
		node.Children = make([]*KVNode, 0, len(keys))
		for _, k := range keys {
			childPath := k
			if path != "" {
				if strings.ContainsAny(k, " ./:[]") {
					childPath = fmt.Sprintf("%s[%q]", path, k)
				} else {
					childPath = path + "." + k
				}
			}
			childID := uniqueChildNodeID(id, k, *total+1, index)
			node.Children = append(node.Children, buildNode(childID, id, k, childPath, tv[k], depth+1, total, index))
		}

	case []any:
		node.Kind = KindArray
		node.ValueText = fmt.Sprintf("%d items", len(tv))
		if len(tv) == 0 {
			node.ValueText = "[]"
		}
		// If an array is a list of `KEY=VALUE` strings (such as Docker `Config.Env`),
		// expose each `KEY` directly as a clean leaf entry inside the `Env` folder.
		allEnvKV := len(tv) > 0
		for _, elem := range tv {
			str, ok := elem.(string)
			if !ok || !looksLikeEnvAssignment(str) {
				allEnvKV = false
				break
			}
		}
		node.Children = make([]*KVNode, 0, len(tv))
		for idx, elem := range tv {
			if allEnvKV {
				str := elem.(string)
				eq := strings.IndexByte(str, '=')
				ek, ev := str[:eq], str[eq+1:]
				childPath := fmt.Sprintf("%s[%d](%s)", path, idx, ek)
				*total++
				childID := uniqueChildNodeID(id, strconv.Itoa(idx), *total, index)
				leaf := &KVNode{
					ID:        childID,
					ParentID:  id,
					Key:       ek,
					Path:      childPath,
					Kind:      KindString,
					ValueText: ev,
					RawValue:  ev,
					Depth:     depth + 1,
				}
				if index != nil {
					index[childID] = leaf
				}
				node.Children = append(node.Children, leaf)
				continue
			}
			idxKey := fmt.Sprintf("[%d]", idx)
			if m, ok := elem.(map[string]any); ok {
				if hint := summarizeObjectBadge(m); hint != "" {
					idxKey = fmt.Sprintf("[%d] %s", idx, hint)
				}
			}
			childPath := fmt.Sprintf("%s[%d]", path, idx)
			childID := uniqueChildNodeID(id, strconv.Itoa(idx), *total+1, index)
			node.Children = append(node.Children, buildNode(childID, id, idxKey, childPath, elem, depth+1, total, index))
		}

	case string:
		trimmed := strings.TrimSpace(tv)
		if depth < 8 && len(trimmed) >= 2 && ((strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) || (strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]"))) {
			if nested, ok := decodeJSONStrict(trimmed); ok {
				return buildNode(id, parentID, key, path, nested, depth, total, index)
			}
		}
		node.Kind = KindString
		node.ValueText = tv

	case json.Number:
		node.Kind = KindNumber
		node.ValueText = tv.String()

	case float64:
		node.Kind = KindNumber
		node.ValueText = fmt.Sprintf("%v", tv)

	case bool:
		node.Kind = KindBool
		if tv {
			node.ValueText = "true"
		} else {
			node.ValueText = "false"
		}

	case nil:
		node.Kind = KindNull
		node.ValueText = "null"

	default:
		node.Kind = KindString
		node.ValueText = fmt.Sprintf("%v", tv)
	}
	return node
}

func isNonEmptyContainer(v any) bool {
	switch tv := v.(type) {
	case map[string]any:
		return len(tv) > 0
	case []any:
		return len(tv) > 0
	default:
		return false
	}
}

func looksLikeEnvAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 || eq > 96 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func summarizeObjectBadge(m map[string]any) string {
	for _, k := range []string{"Name", "name", "Destination", "Source", "ContainerPort", "IPAddress", "Type"} {
		if v, ok := m[k]; ok {
			if s, isStr := v.(string); isStr && s != "" && len(s) <= 48 {
				return s
			}
		}
	}
	return ""
}

func looksLikeLogTimestampOrInvalidKey(k string) bool {
	if k == "" || len(k) > 48 {
		return true
	}
	// Reject ISO-8601 / journalctl date prefixes like "2026-12-21T20" or "[2026-12-21"
	if len(k) >= 10 && k[0] >= '0' && k[0] <= '9' && (strings.Contains(k, "-") || strings.Contains(k, "/")) {
		return true
	}
	if strings.HasPrefix(k, "[") || strings.ContainsAny(k, "[]") {
		return true
	}
	// Reject syslog month-day prefixes ("Dec 21 20", "Jan  4 09")
	if strings.Count(k, " ") >= 2 {
		return true
	}
	return false
}

func parseLineKeyValueFallback(raw string) (*ParsedDocument, bool) {
	lines := strings.Split(raw, "\n")
	var children []*KVNode
	index := make(map[string]*KVNode, 32)
	jsonLikeLines := 0
	candidateLines := 0
	nonEmptyLines := 0
	idx := 0

	for _, ln := range lines {
		clean := strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if clean == "" || strings.HasPrefix(clean, "#") || strings.HasPrefix(clean, "---") || strings.HasPrefix(clean, "───") {
			continue
		}
		nonEmptyLines++
		if clean == "{" || clean == "}" || clean == "}," || clean == "[" || clean == "]" || clean == "]," {
			jsonLikeLines++
			continue
		}
		var k, v string
		if colon := strings.IndexByte(clean, ':'); colon > 0 && colon < 48 &&
			(colon+1 == len(clean) || clean[colon+1] == ' ' || clean[colon+1] == '\t') {
			k = strings.TrimSpace(clean[:colon])
			v = strings.TrimSpace(clean[colon+1:])
		} else if eq := strings.IndexByte(clean, '='); eq > 0 && eq < 48 && !strings.Contains(clean[:eq], " ") {
			k = strings.TrimSpace(clean[:eq])
			v = strings.TrimSpace(clean[eq+1:])
		} else {
			continue
		}
		if looksLikeLogTimestampOrInvalidKey(k) {
			continue
		}
		candidateLines++
		// Detect raw/broken JSON syntax lines (`"Key": {`, `"Key": "val",`) so broken JSON never renders as flat KV text.
		if strings.HasPrefix(k, `"`) && strings.HasSuffix(k, `"`) {
			jsonLikeLines++
			continue
		}
		if v == "{" || v == "[" || v == "{}," || v == "[]," {
			jsonLikeLines++
			continue
		}
		idx++
		cid := fmt.Sprintf("root.%d.%s", idx, k)
		ch := &KVNode{
			ID:        cid,
			ParentID:  "root",
			Key:       k,
			Path:      k,
			Kind:      KindString,
			ValueText: v,
			RawValue:  v,
			Depth:     0,
		}
		index[cid] = ch
		children = append(children, ch)
	}
	if jsonLikeLines > 2 && jsonLikeLines >= len(children) {
		return nil, false
	}
	if candidateLines == 0 || len(children) < 3 || (nonEmptyLines > 4 && len(children)*2 < nonEmptyLines) {
		return nil, false
	}
	root := &KVNode{
		ID:        "root",
		Kind:      KindObject,
		ValueText: fmt.Sprintf("%d properties", len(children)),
		Depth:     -1,
		Children:  children,
	}
	index["root"] = root
	return &ParsedDocument{
		Format:     "kv",
		Root:       root,
		ByID:       index,
		Highlights: extractDynamicHighlights(root),
		TotalNodes: len(children) + 1,
	}, true
}

func extractDynamicHighlights(root *KVNode) []HighlightFact {
	if root == nil {
		return nil
	}
	byKey := make(map[string]*KVNode, len(root.Children))
	for _, ch := range root.Children {
		byKey[strings.ToLower(ch.Key)] = ch
	}

	var facts []HighlightFact
	addScalar := func(label string, n *KVNode) {
		if n == nil || n.IsBranch() || n.Kind == KindNull || strings.TrimSpace(n.ValueText) == "" {
			return
		}
		val := strings.TrimPrefix(strings.TrimSpace(n.ValueText), "/")
		if len(val) > 44 {
			val = val[:44] + "…"
		}
		facts = append(facts, HighlightFact{Label: label, Value: val})
	}
	findChild := func(parent *KVNode, name string) *KVNode {
		if parent == nil {
			return nil
		}
		for _, c := range parent.Children {
			if strings.EqualFold(c.Key, name) {
				return c
			}
		}
		return nil
	}

	addScalar("Name", byKey["name"])
	if st := byKey["state"]; st != nil {
		if st.IsBranch() {
			addScalar("Status", findChild(st, "Status"))
			if h := findChild(st, "Health"); h != nil {
				addScalar("Health", findChild(h, "Status"))
			}
			addScalar("PID", findChild(st, "Pid"))
		} else {
			addScalar("State", st)
		}
	} else {
		addScalar("Status", byKey["status"])
	}

	if cfg := byKey["config"]; cfg != nil && cfg.IsBranch() {
		addScalar("Image", findChild(cfg, "Image"))
	} else {
		addScalar("Image", byKey["image"])
	}

	if ns := byKey["networksettings"]; ns != nil && ns.IsBranch() {
		ipNode := findChild(ns, "IPAddress")
		if ipNode != nil && strings.TrimSpace(ipNode.ValueText) != "" {
			addScalar("IP", ipNode)
		} else if nets := findChild(ns, "Networks"); nets != nil && len(nets.Children) > 0 {
			firstNet := nets.Children[0]
			addScalar("Network", &KVNode{Kind: KindString, ValueText: firstNet.Key})
			addScalar("IP", findChild(firstNet, "IPAddress"))
		}
	}
	if m := byKey["mounts"]; m != nil && m.Kind == KindArray {
		facts = append(facts, HighlightFact{Label: "Mounts", Value: fmt.Sprintf("%d", len(m.Children))})
	}
	if len(facts) > 6 {
		facts = facts[:6]
	}
	return facts
}

// CollapsedMap collapses every subfolder so only the top-level directory entries are shown.
func CollapsedMap(root *KVNode) map[string]bool {
	out := make(map[string]bool, 1)
	if root != nil {
		out[root.ID] = true
	}
	return out
}

// ExpandToDepth expands all folder nodes up to `maxLevels` deep (`maxLevels == 0` collapses to root entries;
// `maxLevels == 1` opens top-level folders; `maxLevels == 2` opens top-level and second-level folders).
func ExpandToDepth(root *KVNode, maxLevels int) map[string]bool {
	out := CollapsedMap(root)
	if root == nil || maxLevels <= 0 {
		return out
	}
	var walk func(n *KVNode)
	walk = func(n *KVNode) {
		if n == nil || !n.IsBranch() {
			return
		}
		if n.Depth < maxLevels {
			out[n.ID] = true
			for _, c := range n.Children {
				walk(c)
			}
		}
	}
	walk(root)
	return out
}

// DefaultExpandedMap returns a clean File-Explorer Folder-Tree initial expansion state:
// top-level folders (`State`, `Config`, `Mounts`, `NetworkSettings`, `HostConfig`, `Metadata`, `Spec`) appear as
// crisp collapsible folders (`> Config`, `> Mounts`), opening only small documents (`<= 2` top-level folders)
// or `State` so the folder hierarchy is immediately clear without dumping hundreds of deep lines at once.
func DefaultExpandedMap(root *KVNode) map[string]bool {
	out := CollapsedMap(root)
	if root == nil {
		return out
	}
	branchCount := 0
	for _, ch := range root.Children {
		if ch.IsBranch() {
			branchCount++
		}
	}
	for _, ch := range root.Children {
		if !ch.IsBranch() {
			continue
		}
		if branchCount <= 2 && len(ch.Children) <= 12 {
			out[ch.ID] = true
			continue
		}
		if strings.EqualFold(ch.Key, "State") && len(ch.Children) <= 14 {
			out[ch.ID] = true
		}
	}
	return out
}

// SetAllExpanded returns an expansion map expanding (`expand == true`) or collapsing (`expand == false`) every folder node.
func SetAllExpanded(root *KVNode, expand bool) map[string]bool {
	if !expand {
		return CollapsedMap(root)
	}
	out := make(map[string]bool)
	if root == nil {
		return out
	}
	var walk func(n *KVNode)
	walk = func(n *KVNode) {
		if n == nil || !n.IsBranch() {
			return
		}
		out[n.ID] = true
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	return out
}

// FlattenVisible computes the ordered slice of visible folder-tree rows given `expanded` state and an optional search `query`,
// populating `IsLastChild` and `AncestorContinues` for drawing folder-tree vertical and horizontal connector lines.
func FlattenVisible(root *KVNode, expanded map[string]bool, query string) []FlatRow {
	if root == nil {
		return nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	var rows []FlatRow

	if q == "" {
		var walk func(n *KVNode, ancestors []bool)
		walk = func(n *KVNode, ancestors []bool) {
			for idx, ch := range n.Children {
				isLast := idx == len(n.Children)-1
				isExp := expanded[ch.ID]
				ancCopy := make([]bool, len(ancestors))
				copy(ancCopy, ancestors)
				rows = append(rows, FlatRow{
					Node:              ch,
					Expanded:          isExp,
					IsLastChild:       isLast,
					AncestorContinues: ancCopy,
				})
				if ch.IsBranch() && isExp {
					nextAnc := append(ancCopy, !isLast)
					walk(ch, nextAnc)
				}
			}
		}
		walk(root, nil)
		return rows
	}

	// Search mode: mark direct matches and any folder containing a matching descendant.
	directMatch := make(map[string]bool)
	hasDescMatch := make(map[string]bool)

	qASCII := isPureASCIIKV(q)
	var mark func(n *KVNode) bool
	mark = func(n *KVNode) bool {
		selfHit := containsFoldFastKV(n.Key, q, qASCII) ||
			containsFoldFastKV(n.Path, q, qASCII) ||
			(!n.IsBranch() && containsFoldFastKV(n.ValueText, q, qASCII))
		if selfHit {
			directMatch[n.ID] = true
		}
		childHit := false
		for _, c := range n.Children {
			if mark(c) {
				childHit = true
			}
		}
		if childHit {
			hasDescMatch[n.ID] = true
		}
		return selfHit || childHit
	}
	for _, ch := range root.Children {
		mark(ch)
	}

	var collect func(n *KVNode, ancestorMatched bool, ancestors []bool)
	collect = func(n *KVNode, ancestorMatched bool, ancestors []bool) {
		var visible []*KVNode
		for _, ch := range n.Children {
			if directMatch[ch.ID] || hasDescMatch[ch.ID] || ancestorMatched {
				visible = append(visible, ch)
			}
		}
		for idx, ch := range visible {
			isLast := idx == len(visible)-1
			dm := directMatch[ch.ID]
			hm := hasDescMatch[ch.ID]
			exp := hm || (dm && ch.IsBranch() && len(ch.Children) <= 20) || (ancestorMatched && expanded[ch.ID])
			ancCopy := make([]bool, len(ancestors))
			copy(ancCopy, ancestors)
			rows = append(rows, FlatRow{
				Node:              ch,
				Expanded:          exp,
				MatchDirect:       dm,
				IsLastChild:       isLast,
				AncestorContinues: ancCopy,
			})
			if ch.IsBranch() && exp {
				nextAnc := append(ancCopy, !isLast)
				collect(ch, ancestorMatched || dm, nextAnc)
			}
		}
	}
	collect(root, false, nil)
	return rows
}

// PrettyJSON extracts and formats the JSON payload cleanly with 2-space indentation (returning `raw` unchanged if not JSON).
func PrettyJSON(raw string) string {
	target := strings.TrimSpace(raw)
	if payload, ok := extractJSONPayload(target); ok {
		target = payload
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(target), "", "  "); err != nil {
		return raw
	}
	return buf.String()
}

func isPureASCIIKV(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func containsFoldFastKV(haystack, needleLower string, asciiNeedle bool) bool {
	nLen := len(needleLower)
	if nLen == 0 {
		return true
	}
	hLen := len(haystack)
	if hLen < nLen {
		return false
	}
	if !asciiNeedle {
		return strings.Contains(strings.ToLower(haystack), needleLower)
	}
	c0Lo := needleLower[0]
	limit := hLen - nLen
	if c0Lo < 'a' || c0Lo > 'z' {
		for off := 0; off <= limit; {
			rel := strings.IndexByte(haystack[off:limit+1], c0Lo)
			if rel < 0 {
				return false
			}
			pos := off + rel
			match := true
			for j := 1; j < nLen; j++ {
				b := haystack[pos+j]
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				if b != needleLower[j] {
					match = false
					break
				}
			}
			if match {
				return true
			}
			off = pos + 1
		}
		return false
	}
	c0Hi := c0Lo - ('a' - 'A')
	for off := 0; off <= limit; {
		sub := haystack[off : limit+1]
		iLo := strings.IndexByte(sub, c0Lo)
		iHi := strings.IndexByte(sub, c0Hi)
		var rel int
		if iLo < 0 {
			if iHi < 0 {
				return false
			}
			rel = iHi
		} else if iHi < 0 || iLo < iHi {
			rel = iLo
		} else {
			rel = iHi
		}
		pos := off + rel
		match := true
		for j := 1; j < nLen; j++ {
			b := haystack[pos+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needleLower[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
		off = pos + 1
	}
	return false
}
