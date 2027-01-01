/**
 * @file importers.go
 * @brief Multi-format pure-Go session migration importers (OpenSSH config, PuTTY `.reg`, MobaXterm `.mxtsessions`,
 *        SecureCRT `.xml`, Ansible `hosts.ini`, and CSV host sheets) preserving nested folder hierarchies.
 * @ingroup migration
 */
package migration

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"

	"myterm/pkg/sshconfig"
)

// FormatKind enumerates supported session migration source formats.
type FormatKind string

const (
	FormatAuto       FormatKind = "auto"
	FormatOpenSSH    FormatKind = "openssh"
	FormatPuTTYReg   FormatKind = "putty_reg"
	FormatMobaXterm  FormatKind = "mobaxterm"
	FormatSecureCRT  FormatKind = "securecrt_xml"
	FormatAnsibleINI FormatKind = "ansible_ini"
	FormatCSV        FormatKind = "csv"
)

// ImportedSession represents one normalized session bookmark produced by a migration importer.
type ImportedSession struct {
	Name     string
	Folder   string
	Scheme   string
	URI      string
	Forwards []sshconfig.ForwardSpec
}

const (
	maxImportFileBytes    = 16 << 20 // 16 MiB file size cap
	maxSecureCRTXMLDepth  = 32
)

// ImportFile reads a regular file up to 16 MiB (auto-decoding UTF-16LE BOM for Windows `.reg` exports) and imports sessions.
func ImportFile(filePath string, explicitFormat FormatKind) (FormatKind, []ImportedSession, error) {
	st, err := os.Stat(filePath)
	if err != nil {
		return "", nil, err
	}
	if !st.Mode().IsRegular() {
		return "", nil, fmt.Errorf("migration: refusing non-regular import file %q", filePath)
	}
	if st.Size() > maxImportFileBytes {
		return "", nil, fmt.Errorf("migration: import file exceeds %d MiB safety limit", maxImportFileBytes>>20)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxImportFileBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(raw) > maxImportFileBytes {
		return "", nil, fmt.Errorf("migration: import file exceeds %d MiB safety limit", maxImportFileBytes>>20)
	}
	text := decodeTextWithUTF16Support(raw)
	detected := explicitFormat
	if detected == "" || detected == FormatAuto {
		detected = DetectFormat(filepath.Base(filePath), strings.TrimSpace(text))
	}
	if detected == FormatOpenSSH {
		entries, pErr := sshconfig.ParseFile(filePath)
		if pErr == nil {
			out := make([]ImportedSession, 0, len(entries))
			for _, e := range entries {
				out = append(out, ImportedSession{
					Name:     e.Alias,
					Folder:   "OpenSSH Config",
					Scheme:   "ssh",
					URI:      e.ToURI(),
					Forwards: e.Forwards,
				})
			}
			return FormatOpenSSH, out, nil
		}
	}
	return DetectAndImport(filepath.Base(filePath), text, explicitFormat)
}

func decodeTextWithUTF16Support(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u16 := make([]uint16, 0, (len(raw)-2)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			u16 = append(u16, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return string(utf16.Decode(u16))
	}
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		raw = raw[3:]
	}
	return string(raw)
}

// DetectAndImport auto-detects (when format is FormatAuto or "") and parses session definitions into ImportedSession records.
func DetectAndImport(filename, content string, format FormatKind) (FormatKind, []ImportedSession, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return "", nil, errors.New("migration: input content is empty")
	}
	detected := format
	if detected == "" || detected == FormatAuto {
		detected = DetectFormat(filename, trimmed)
	}

	switch detected {
	case FormatPuTTYReg:
		list, err := parsePuTTYReg(trimmed)
		return detected, list, err
	case FormatMobaXterm:
		list, err := parseMobaXtermINI(trimmed)
		return detected, list, err
	case FormatSecureCRT:
		list, err := parseSecureCRTXML(trimmed)
		return detected, list, err
	case FormatAnsibleINI:
		list, err := parseAnsibleINI(trimmed)
		return detected, list, err
	case FormatCSV:
		list, err := parseCSVInventory(trimmed)
		return detected, list, err
	case FormatOpenSSH:
		list, err := parseOpenSSH(trimmed)
		return detected, list, err
	default:
		return "", nil, fmt.Errorf("migration: unsupported format %q", detected)
	}
}

// DetectFormat inspects filename extensions and header signatures to classify session export files.
func DetectFormat(filename, content string) FormatKind {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	switch ext {
	case ".reg":
		return FormatPuTTYReg
	case ".mxtsessions":
		return FormatMobaXterm
	case ".xml":
		return FormatSecureCRT
	case ".csv":
		return FormatCSV
	}

	low := strings.ToLower(content)
	switch {
	case strings.Contains(low, "windows registry editor") || strings.Contains(low, `simontatham\putty\sessions\`):
		return FormatPuTTYReg
	case strings.Contains(low, "[bookmarks") && strings.Contains(low, "subrep="):
		return FormatMobaXterm
	case strings.HasPrefix(strings.TrimSpace(low), "<?xml") || strings.Contains(low, `<van_dyke`) || strings.Contains(low, `<key name="sessions"`):
		return FormatSecureCRT
	case strings.Contains(low, "ansible_host="):
		return FormatAnsibleINI
	case looksLikeCSVHeader(content):
		return FormatCSV
	default:
		return FormatOpenSSH
	}
}

func looksLikeCSVHeader(content string) bool {
	firstLine := content
	if idx := strings.IndexByte(content, '\n'); idx >= 0 {
		firstLine = content[:idx]
	}
	low := strings.ToLower(strings.TrimSpace(firstLine))
	return strings.Contains(low, ",") && (strings.Contains(low, "host") || strings.Contains(low, "uri"))
}

func parseOpenSSH(content string) ([]ImportedSession, error) {
	entries, err := sshconfig.ParseString(content, "")
	if err != nil {
		return nil, err
	}
	out := make([]ImportedSession, 0, len(entries))
	for _, e := range entries {
		out = append(out, ImportedSession{
			Name:     e.Alias,
			Folder:   "OpenSSH Config",
			Scheme:   "ssh",
			URI:      e.ToURI(),
			Forwards: e.Forwards,
		})
	}
	return out, nil
}

// --- 1. PuTTY Windows Registry (`.reg`) Importer ---

func parsePuTTYReg(content string) ([]ImportedSession, error) {
	const prefix = `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\`
	var out []ImportedSession

	var curName string
	curMap := make(map[string]string)

	flush := func() {
		if curName == "" || strings.EqualFold(curName, "Default%20Settings") || strings.EqualFold(curName, "Default Settings") {
			return
		}
		host := strings.TrimSpace(curMap["HostName"])
		if host == "" {
			return
		}
		decodedName, err := url.PathUnescape(curName)
		if err != nil || strings.TrimSpace(decodedName) == "" {
			decodedName = curName
		}
		proto := strings.ToLower(strings.TrimSpace(curMap["Protocol"]))
		if proto == "" {
			proto = "ssh"
		}
		port := parseRegDWORD(curMap["PortNumber"], defaultPortForProto(proto))
		user := strings.TrimSpace(curMap["UserName"])
		if at := strings.LastIndexByte(host, '@'); at > 0 && user == "" {
			user = host[:at]
			host = host[at+1:]
		}

		scheme := "ssh"
		switch proto {
		case "telnet":
			scheme = "telnet"
		case "raw":
			scheme = "tcp"
		case "serial":
			scheme = "serial"
		}

		var uri string
		if scheme == "serial" {
			serialLine := strings.TrimSpace(curMap["SerialLine"])
			if serialLine == "" {
				serialLine = host
			}
			baud := parseRegDWORD(curMap["SerialSpeed"], 115200)
			uri = fmt.Sprintf("serial://localhost/%s?baud=%d", strings.TrimPrefix(serialLine, "/"), baud)
		} else {
			q := url.Values{}
			if keyFile := strings.TrimSpace(curMap["PublicKeyFile"]); keyFile != "" && scheme == "ssh" {
				q.Set("auth_method", "key")
				q.Set("key_path", keyFile)
			}
			if proxyHost := strings.TrimSpace(curMap["ProxyHost"]); proxyHost != "" {
				proxyPort := parseRegDWORD(curMap["ProxyPort"], 1080)
				proxyMethod := parseRegDWORD(curMap["ProxyMethod"], 2) // 1=SOCKS4, 2=SOCKS5, 3=HTTP
				pScheme := "socks5"
				if proxyMethod == 3 {
					pScheme = "http"
				}
				q.Set("proxy_url", fmt.Sprintf("%s://%s:%d", pScheme, proxyHost, proxyPort))
			}
			u := &url.URL{
				Scheme:   scheme,
				Host:     net.JoinHostPort(host, strconv.Itoa(port)),
				RawQuery: q.Encode(),
			}
			if user != "" {
				u.User = url.User(user)
			}
			uri = u.String()
		}

		out = append(out, ImportedSession{
			Name:   decodedName,
			Folder: "PuTTY",
			Scheme: scheme,
			URI:    uri,
		})
	}

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			curName = ""
			curMap = make(map[string]string)
			sec := line[1 : len(line)-1]
			if len(sec) > len(prefix) && strings.EqualFold(sec[:len(prefix)], prefix) {
				curName = sec[len(prefix):]
			}
			continue
		}
		if curName == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.Trim(strings.TrimSpace(line[:eq]), `"`)
		v := strings.TrimSpace(line[eq+1:])
		if strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) && len(v) >= 2 {
			v = strings.ReplaceAll(v[1:len(v)-1], `\\`, `\`)
		}
		curMap[k] = v
	}
	flush()
	return out, nil
}

func parseRegDWORD(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(raw), "dword:") {
		hexStr := strings.TrimPrefix(strings.ToLower(raw), "dword:")
		if v, err := strconv.ParseInt(hexStr, 16, 32); err == nil && v > 0 {
			return int(v)
		}
	}
	if v, err := strconv.Atoi(raw); err == nil && v > 0 {
		return v
	}
	return fallback
}

// --- 2. MobaXterm (`.mxtsessions` / `.ini`) Importer ---

func parseMobaXtermINI(content string) ([]ImportedSession, error) {
	var out []ImportedSession
	inBookmarks := false
	curFolder := "MobaXterm"

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(line[1 : len(line)-1])
			inBookmarks = strings.HasPrefix(sec, "bookmarks")
			curFolder = "MobaXterm"
			continue
		}
		if !inBookmarks {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if strings.EqualFold(k, "SubRep") {
			cleanSub := strings.Trim(strings.ReplaceAll(v, `\`, "/"), "/")
			if cleanSub == "" {
				curFolder = "MobaXterm"
			} else {
				curFolder = cleanSub
			}
			continue
		}
		if strings.EqualFold(k, "ImgNum") {
			continue
		}
		// Entry format: Name=#icon#type%host%port%user%...#...
		hashParts := strings.Split(v, "#")
		if len(hashParts) < 3 {
			continue
		}
		fields := strings.Split(hashParts[2], "%")
		if len(fields) < 2 {
			continue
		}
		typeCode, _ := strconv.Atoi(strings.TrimSpace(fields[0]))
		host := strings.TrimSpace(fields[1])
		if host == "" {
			continue
		}
		scheme := "ssh"
		defPort := 22
		switch typeCode {
		case 0:
			scheme, defPort = "ssh", 22
		case 1:
			scheme, defPort = "telnet", 23
		case 4:
			scheme, defPort = "rdp", 3389
		case 5:
			scheme, defPort = "vnc", 5900
		case 6:
			scheme, defPort = "ftp", 21
		case 7:
			scheme, defPort = "sftp", 22
		default:
			continue
		}
		port := defPort
		if len(fields) >= 3 {
			if pv, err := strconv.Atoi(strings.TrimSpace(fields[2])); err == nil && pv > 0 {
				port = pv
			}
		}
		user := ""
		if len(fields) >= 4 {
			user = strings.TrimSpace(fields[3])
		}
		q := url.Values{}
		if scheme == "ssh" && len(fields) >= 15 {
			if kp := strings.TrimSpace(fields[14]); kp != "" {
				q.Set("auth_method", "key")
				q.Set("key_path", kp)
			}
		}
		u := &url.URL{
			Scheme:   scheme,
			Host:     net.JoinHostPort(host, strconv.Itoa(port)),
			RawQuery: q.Encode(),
		}
		if user != "" {
			u.User = url.User(user)
		}
		out = append(out, ImportedSession{
			Name:   k,
			Folder: curFolder,
			Scheme: scheme,
			URI:    u.String(),
		})
	}
	return out, nil
}

// --- 3. SecureCRT XML (`Sessions.xml`) Importer ---

type crtXMLNode struct {
	XMLName xml.Name
	Name    string        `xml:"name,attr"`
	Keys    []crtXMLNode  `xml:"key"`
	Dwords  []crtXMLValue `xml:"dword"`
	Strings []crtXMLValue `xml:"string"`
}

type crtXMLValue struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

func checkXMLMaxDepth(content string, maxDepth int) error {
	dec := xml.NewDecoder(strings.NewReader(content))
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				return fmt.Errorf("securecrt xml exceeds maximum nesting depth (%d)", maxDepth)
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
}

func parseSecureCRTXML(content string) ([]ImportedSession, error) {
	if len(content) > maxImportFileBytes {
		return nil, fmt.Errorf("securecrt xml exceeds %d MiB safety limit", maxImportFileBytes>>20)
	}
	if err := checkXMLMaxDepth(content, maxSecureCRTXMLDepth); err != nil {
		return nil, fmt.Errorf("securecrt xml parse: %w", err)
	}
	dec := xml.NewDecoder(strings.NewReader(content))
	var root crtXMLNode
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("securecrt xml parse: %w", err)
	}

	var out []ImportedSession
	var walk func(node crtXMLNode, folderPath string, insideSessions bool, depth int)
	walk = func(node crtXMLNode, folderPath string, insideSessions bool, depth int) {
		if depth > maxSecureCRTXMLDepth {
			return
		}
		isSessionsRoot := insideSessions || strings.EqualFold(node.Name, "Sessions")
		props := make(map[string]string)
		for _, s := range node.Strings {
			props[s.Name] = strings.TrimSpace(s.Value)
		}
		for _, d := range node.Dwords {
			props[d.Name] = strings.TrimSpace(d.Value)
		}

		host := props["Hostname"]
		if isSessionsRoot && host != "" && !strings.EqualFold(node.Name, "Default") {
			protoRaw := strings.ToLower(props["Protocol Name"])
			scheme := "ssh"
			port := 22
			switch {
			case strings.Contains(protoRaw, "telnet"):
				scheme = "telnet"
				port = parseIntOr(props["[Telnet] Port"], 23)
			case strings.Contains(protoRaw, "rdp"):
				scheme = "rdp"
				port = parseIntOr(props["Port"], 3389)
			case strings.Contains(protoRaw, "serial"):
				scheme = "serial"
			default:
				scheme = "ssh"
				port = parseIntOr(props["[SSH2] Port"], 22)
			}

			u := &url.URL{
				Scheme: scheme,
				Host:   net.JoinHostPort(host, strconv.Itoa(port)),
			}
			if user := props["Username"]; user != "" {
				u.User = url.User(user)
			}
			fld := strings.Trim(folderPath, "/")
			if fld == "" {
				fld = "SecureCRT"
			}
			out = append(out, ImportedSession{
				Name:   node.Name,
				Folder: fld,
				Scheme: scheme,
				URI:    u.String(),
			})
		}

		nextFolder := folderPath
		if isSessionsRoot && !strings.EqualFold(node.Name, "Sessions") && len(node.Keys) > 0 && host == "" {
			if nextFolder == "" {
				nextFolder = node.Name
			} else {
				nextFolder = nextFolder + "/" + node.Name
			}
		}
		for _, child := range node.Keys {
			walk(child, nextFolder, isSessionsRoot, depth+1)
		}
	}
	walk(root, "", false, 0)
	return out, nil
}

// --- 4. Ansible Inventory (`hosts.ini`) Importer ---

func parseAnsibleINI(content string) ([]ImportedSession, error) {
	var out []ImportedSession
	curGroup := "Ansible"
	skipSection := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			// Skip `:vars` and `:children` group modifiers
			if strings.Contains(sec, ":") {
				skipSection = true
				continue
			}
			skipSection = false
			curGroup = sec
			continue
		}
		if skipSection {
			continue
		}
		toks := strings.Fields(line)
		if len(toks) == 0 {
			continue
		}
		alias := toks[0]
		if strings.Contains(alias, "=") {
			continue
		}
		kv := make(map[string]string)
		for _, tok := range toks[1:] {
			if eq := strings.IndexByte(tok, '='); eq > 0 {
				kv[strings.ToLower(tok[:eq])] = strings.Trim(tok[eq+1:], `"'`)
			}
		}
		host := kv["ansible_host"]
		if host == "" {
			host = alias
		}
		port := parseIntOr(kv["ansible_port"], 22)
		user := kv["ansible_user"]
		if user == "" {
			user = kv["ansible_ssh_user"]
		}
		if user == "" {
			user = "root"
		}
		q := url.Values{}
		if kp := kv["ansible_ssh_private_key_file"]; kp != "" {
			q.Set("auth_method", "key")
			q.Set("key_path", kp)
		}
		u := &url.URL{
			Scheme:   "ssh",
			User:     url.User(user),
			Host:     net.JoinHostPort(host, strconv.Itoa(port)),
			RawQuery: q.Encode(),
		}
		out = append(out, ImportedSession{
			Name:   alias,
			Folder: curGroup,
			Scheme: "ssh",
			URI:    u.String(),
		})
	}
	return out, nil
}

// --- 5. CSV Host Inventory Importer & Exporter ---

func parseCSVInventory(content string) ([]ImportedSession, error) {
	r := csv.NewReader(strings.NewReader(content))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true

	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	colIdx := make(map[string]int)
	for i, h := range header {
		colIdx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	getCol := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := colIdx[n]; ok && idx < len(row) {
				if val := strings.TrimSpace(row[idx]); val != "" {
					return val
				}
			}
		}
		return ""
	}

	var out []ImportedSession
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(row) == 0 {
			continue
		}
		name := getCol(row, "name", "title", "alias")
		folder := getCol(row, "folder", "group", "category")
		directURI := getCol(row, "uri", "url")
		if directURI != "" {
			scheme := "ssh"
			if idx := strings.Index(directURI, "://"); idx > 0 {
				scheme = strings.ToLower(directURI[:idx])
			}
			if name == "" {
				name = directURI
			}
			out = append(out, ImportedSession{
				Name:   name,
				Folder: folder,
				Scheme: scheme,
				URI:    directURI,
			})
			continue
		}

		host := getCol(row, "host", "hostname", "ip", "address")
		if host == "" {
			continue
		}
		scheme := strings.ToLower(getCol(row, "protocol", "scheme", "type"))
		if scheme == "" {
			scheme = "ssh"
		}
		port := parseIntOr(getCol(row, "port"), defaultPortForProto(scheme))
		user := getCol(row, "user", "username")
		keyPath := getCol(row, "key_path", "identity_file", "key")
		jumpHost := getCol(row, "jump_host", "proxy_jump", "bastion")

		q := url.Values{}
		if keyPath != "" {
			q.Set("auth_method", "key")
			q.Set("key_path", keyPath)
		}
		if jumpHost != "" {
			q.Set("jump_host", jumpHost)
		}
		u := &url.URL{
			Scheme:   scheme,
			Host:     net.JoinHostPort(host, strconv.Itoa(port)),
			RawQuery: q.Encode(),
		}
		if user != "" {
			u.User = url.User(user)
		}
		if name == "" {
			name = host
		}
		out = append(out, ImportedSession{
			Name:   name,
			Folder: folder,
			Scheme: scheme,
			URI:    u.String(),
		})
	}
	return out, nil
}

// ExportCSVInventory serializes a list of sessions into a portable CSV host inventory sheet.
func ExportCSVInventory(sessions []ImportedSession) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"name", "folder", "protocol", "uri"}); err != nil {
		return nil, err
	}
	for _, s := range sessions {
		if err := w.Write([]string{s.Name, s.Folder, s.Scheme, s.URI}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func defaultPortForProto(proto string) int {
	switch strings.ToLower(proto) {
	case "telnet":
		return 23
	case "rdp":
		return 3389
	case "vnc":
		return 5900
	case "ftp":
		return 21
	case "s3", "s3s", "webdavs":
		return 443
	case "webdav":
		return 80
	default:
		return 22
	}
}

func parseIntOr(s string, fallback int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && v > 0 && v <= 65535 {
		return v
	}
	return fallback
}
