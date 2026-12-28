/**
 * @file xml.go
 * @brief Document-order KDBX 3.1/4.x XML parser and serializer preserving protected stream offsets.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// kdbxEpoch is 0001-01-01 00:00:00 UTC used by KDBX 4 Base64 int64-LE timestamps.
var kdbxEpoch = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)

func parseKDBXTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	// KDBX 3.1 ISO-8601 timestamp.
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return t.UTC()
	}
	// KDBX 4.0 Base64-encoded little-endian int64 seconds since 0001-01-01T00:00:00Z.
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 8 {
		secs := int64(binary.LittleEndian.Uint64(b))
		return time.Unix(kdbxEpoch.Unix()+secs, 0).UTC()
	}
	return time.Time{}
}

func formatKDBXTime(t time.Time, v4 bool) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	t = t.UTC()
	if !v4 {
		return t.Format(time.RFC3339)
	}
	secs := t.Unix() - kdbxEpoch.Unix()
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(secs))
	return base64.StdEncoding.EncodeToString(b[:])
}

// parseKDBXPayload decodes a KDBX XML document while XORing every <Value Protected="True">
// element strictly in document order (including inside <History>) so the inner stream never drifts.
func parseKDBXPayload(xmlData []byte, innerStream *innerStreamCipher, innerBins []Attachment, header HeaderInfo) (*Database, error) {
	dec := xml.NewDecoder(bytes.NewReader(xmlData))
	db := &Database{
		Header:     header,
		CustomData: make(map[string]string),
	}

	// KDBX 3.1 binary pool stored in <Meta><Binaries><Binary ID="n" Compressed="True">base64</Binary>
	metaBins := make(map[int]Attachment)

	type ctxKind int
	const (
		ctxNone ctxKind = iota
		ctxMeta
		ctxMetaBinaries
		ctxGroup
		ctxEntry
		ctxHistory
		ctxString
		ctxBinary
		ctxTimes
		ctxCustomData
		ctxCustomItem
	)

	var stack []ctxKind
	var groupStack []*Group
	var entryStack []*Entry
	var inHistory bool

	var curField StringField
	var curBinName string
	var curBinRef int
	var curBinHasRef bool
	var curMetaBinID int
	var curMetaBinComp bool
	var curCustomKey, curCustomVal string

	var curText strings.Builder
	var curValueProtected bool

	topCtx := func() ctxKind {
		if len(stack) == 0 {
			return ctxNone
		}
		return stack[len(stack)-1]
	}

	attrVal := func(attrs []xml.Attr, name string) (string, bool) {
		for _, a := range attrs {
			if strings.EqualFold(a.Name.Local, name) {
				return a.Value, true
			}
		}
		return "", false
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("keepass: parse XML payload: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			curText.Reset()

			// Any <Value Protected="True"> anywhere in the document must consume stream bytes.
			if name == "Value" {
				p, _ := attrVal(t.Attr, "Protected")
				curValueProtected = strings.EqualFold(p, "true")
			}

			switch name {
			case "Meta":
				stack = append(stack, ctxMeta)
			case "Binaries":
				if topCtx() == ctxMeta {
					stack = append(stack, ctxMetaBinaries)
				} else {
					stack = append(stack, ctxNone)
				}
			case "Binary":
				if topCtx() == ctxMetaBinaries {
					idStr, _ := attrVal(t.Attr, "ID")
					curMetaBinID, _ = strconv.Atoi(idStr)
					compStr, _ := attrVal(t.Attr, "Compressed")
					curMetaBinComp = strings.EqualFold(compStr, "true")
					stack = append(stack, ctxBinary)
				} else if topCtx() == ctxEntry {
					curBinName = ""
					curBinRef = 0
					curBinHasRef = false
					stack = append(stack, ctxBinary)
				} else {
					stack = append(stack, ctxNone)
				}
			case "Group":
				g := &Group{IsExpanded: true}
				groupStack = append(groupStack, g)
				stack = append(stack, ctxGroup)
			case "Entry":
				e := &Entry{Fields: make(map[string]StringField)}
				entryStack = append(entryStack, e)
				stack = append(stack, ctxEntry)
			case "History":
				inHistory = true
				stack = append(stack, ctxHistory)
			case "String":
				curField = StringField{}
				stack = append(stack, ctxString)
			case "Times":
				stack = append(stack, ctxTimes)
			case "CustomData":
				stack = append(stack, ctxCustomData)
			case "Item":
				if topCtx() == ctxCustomData {
					curCustomKey, curCustomVal = "", ""
					stack = append(stack, ctxCustomItem)
				} else {
					stack = append(stack, ctxNone)
				}
			case "Value":
				if topCtx() == ctxBinary {
					if refStr, ok := attrVal(t.Attr, "Ref"); ok {
						if ref, err := strconv.Atoi(refStr); err == nil {
							curBinRef = ref
							curBinHasRef = true
						}
					}
				}
			}

		case xml.CharData:
			curText.Write(t)

		case xml.EndElement:
			name := t.Name.Local
			text := curText.String()
			curText.Reset()

			if name == "Value" {
				val := text
				if curValueProtected {
					raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
					if err == nil {
						innerStream.XOR(raw)
						val = string(raw)
					}
				}
				switch topCtx() {
				case ctxString:
					curField.Value = val
					curField.Protected = curValueProtected
				case ctxCustomItem:
					curCustomVal = val
				case ctxBinary:
					if curBinHasRef && len(entryStack) > 0 {
						e := entryStack[len(entryStack)-1]
						var att Attachment
						att.Name = curBinName
						if curBinRef >= 0 && curBinRef < len(innerBins) {
							att.Data = append([]byte(nil), innerBins[curBinRef].Data...)
							att.Protected = innerBins[curBinRef].Protected
						} else if mb, ok := metaBins[curBinRef]; ok {
							att.Data = append([]byte(nil), mb.Data...)
							att.Protected = mb.Protected
						}
						e.Attachments = append(e.Attachments, att)
					}
				}
				curValueProtected = false
				continue
			}

			switch name {
			case "Generator":
				if topCtx() == ctxMeta {
					db.Generator = text
				}
			case "DatabaseName":
				if topCtx() == ctxMeta {
					db.Name = text
				}
			case "DatabaseDescription":
				if topCtx() == ctxMeta {
					db.Description = text
				}
			case "Key":
				switch topCtx() {
				case ctxString:
					curField.Key = text
				case ctxBinary:
					curBinName = text
				case ctxCustomItem:
					curCustomKey = text
				}
			case "String":
				if len(entryStack) > 0 && curField.Key != "" {
					e := entryStack[len(entryStack)-1]
					e.SetField(curField.Key, curField.Value, curField.Protected)
				}
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Binary":
				if len(stack) >= 2 && stack[len(stack)-2] == ctxMetaBinaries {
					raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
					if err == nil {
						if curMetaBinComp {
							if decData, gErr := gzipDecompress(raw); gErr == nil {
								raw = decData
							}
						}
						metaBins[curMetaBinID] = Attachment{Data: raw}
					}
				}
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Binaries":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "UUID":
				if u, err := ParseUUIDBase64(text); err == nil {
					if topCtx() == ctxEntry && len(entryStack) > 0 {
						entryStack[len(entryStack)-1].UUID = u
					} else if topCtx() == ctxGroup && len(groupStack) > 0 {
						groupStack[len(groupStack)-1].UUID = u
					}
				}
			case "Name":
				if topCtx() == ctxGroup && len(groupStack) > 0 {
					groupStack[len(groupStack)-1].Name = text
				}
			case "Notes":
				if topCtx() == ctxGroup && len(groupStack) > 0 {
					groupStack[len(groupStack)-1].Notes = text
				}
			case "IconID":
				if id, err := strconv.Atoi(strings.TrimSpace(text)); err == nil {
					if topCtx() == ctxEntry && len(entryStack) > 0 {
						entryStack[len(entryStack)-1].IconID = id
					} else if topCtx() == ctxGroup && len(groupStack) > 0 {
						groupStack[len(groupStack)-1].IconID = id
					}
				}
			case "Tags":
				if topCtx() == ctxEntry && len(entryStack) > 0 && strings.TrimSpace(text) != "" {
					parts := strings.FieldsFunc(text, func(r rune) bool {
						return r == ';' || r == ','
					})
					var tags []string
					for _, p := range parts {
						if tp := strings.TrimSpace(p); tp != "" {
							tags = append(tags, tp)
						}
					}
					entryStack[len(entryStack)-1].Tags = tags
				}
			case "CreationTime":
				if topCtx() == ctxTimes {
					tm := parseKDBXTime(text)
					if len(stack) >= 2 && stack[len(stack)-2] == ctxEntry && len(entryStack) > 0 {
						entryStack[len(entryStack)-1].CreatedAt = tm
					} else if len(stack) >= 2 && stack[len(stack)-2] == ctxGroup && len(groupStack) > 0 {
						groupStack[len(groupStack)-1].CreatedAt = tm
					}
				}
			case "LastModificationTime":
				if topCtx() == ctxTimes {
					tm := parseKDBXTime(text)
					if len(stack) >= 2 && stack[len(stack)-2] == ctxEntry && len(entryStack) > 0 {
						entryStack[len(entryStack)-1].UpdatedAt = tm
					} else if len(stack) >= 2 && stack[len(stack)-2] == ctxGroup && len(groupStack) > 0 {
						groupStack[len(groupStack)-1].UpdatedAt = tm
					}
				}
			case "LastAccessTime":
				if topCtx() == ctxTimes && len(stack) >= 2 && stack[len(stack)-2] == ctxEntry && len(entryStack) > 0 {
					entryStack[len(entryStack)-1].LastAccessed = parseKDBXTime(text)
				}
			case "IsExpanded":
				if topCtx() == ctxGroup && len(groupStack) > 0 {
					groupStack[len(groupStack)-1].IsExpanded = strings.EqualFold(strings.TrimSpace(text), "true")
				}
			case "Times":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "History":
				inHistory = false
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Entry":
				if len(entryStack) > 0 {
					finished := entryStack[len(entryStack)-1]
					entryStack = entryStack[:len(entryStack)-1]
					if inHistory && len(entryStack) > 0 {
						entryStack[len(entryStack)-1].History = append(entryStack[len(entryStack)-1].History, *finished)
					} else if len(groupStack) > 0 {
						groupStack[len(groupStack)-1].Entries = append(groupStack[len(groupStack)-1].Entries, finished)
					}
				}
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Group":
				if len(groupStack) > 0 {
					finished := groupStack[len(groupStack)-1]
					groupStack = groupStack[:len(groupStack)-1]
					if len(groupStack) > 0 {
						groupStack[len(groupStack)-1].Groups = append(groupStack[len(groupStack)-1].Groups, finished)
					} else {
						db.Root = finished
					}
				}
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Item":
				if topCtx() == ctxCustomItem && curCustomKey != "" {
					db.CustomData[curCustomKey] = curCustomVal
				}
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case "Meta", "CustomData":
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
	}

	if db.Root == nil {
		db.Root = NewGroup(db.Name)
	}
	return db, nil
}

// buildKDBX4XML serializes db into a UTF-8 KDBX 4 XML payload, collecting binary attachments
// for the inner header and XORing every <Value Protected="True"> strictly in document order.
func buildKDBX4XML(db *Database, innerStream *innerStreamCipher) ([]byte, []Attachment, error) {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="utf-8" standalone="yes"?>` + "\n")
	buf.WriteString("<KeePassFile>\n")

	gen := db.Generator
	if gen == "" {
		gen = "myterm"
	}
	name := db.Name
	if name == "" {
		name = "myterm"
	}

	buf.WriteString("\t<Meta>\n")
	writeTag(&buf, "\t\t", "Generator", gen)
	writeTag(&buf, "\t\t", "DatabaseName", name)
	writeTag(&buf, "\t\t", "DatabaseDescription", db.Description)
	if len(db.CustomData) > 0 {
		buf.WriteString("\t\t<CustomData>\n")
		keys := make([]string, 0, len(db.CustomData))
		for k := range db.CustomData {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			buf.WriteString("\t\t\t<Item>\n")
			writeTag(&buf, "\t\t\t\t", "Key", k)
			writeTag(&buf, "\t\t\t\t", "Value", db.CustomData[k])
			buf.WriteString("\t\t\t</Item>\n")
		}
		buf.WriteString("\t\t</CustomData>\n")
	}
	buf.WriteString("\t</Meta>\n")

	var bins []Attachment
	root := db.Root
	if root == nil {
		root = NewGroup(name)
	}
	buf.WriteString("\t<Root>\n")
	if err := writeGroupXML(&buf, "\t\t", root, innerStream, &bins); err != nil {
		return nil, nil, err
	}
	buf.WriteString("\t</Root>\n")
	buf.WriteString("</KeePassFile>\n")

	return buf.Bytes(), bins, nil
}

func writeGroupXML(buf *bytes.Buffer, indent string, g *Group, innerStream *innerStreamCipher, bins *[]Attachment) error {
	if g.UUID.IsZero() {
		g.UUID = NewUUID()
	}
	buf.WriteString(indent + "<Group>\n")
	writeTag(buf, indent+"\t", "UUID", g.UUID.Base64())
	writeTag(buf, indent+"\t", "Name", g.Name)
	writeTag(buf, indent+"\t", "Notes", g.Notes)
	writeTag(buf, indent+"\t", "IconID", strconv.Itoa(g.IconID))
	buf.WriteString(indent + "\t<Times>\n")
	writeTag(buf, indent+"\t\t", "CreationTime", formatKDBXTime(g.CreatedAt, true))
	writeTag(buf, indent+"\t\t", "LastModificationTime", formatKDBXTime(g.UpdatedAt, true))
	writeTag(buf, indent+"\t\t", "LastAccessTime", formatKDBXTime(time.Now().UTC(), true))
	writeTag(buf, indent+"\t\t", "Expires", "False")
	buf.WriteString(indent + "\t</Times>\n")
	if g.IsExpanded {
		writeTag(buf, indent+"\t", "IsExpanded", "True")
	} else {
		writeTag(buf, indent+"\t", "IsExpanded", "False")
	}

	for _, e := range g.Entries {
		if err := writeEntryXML(buf, indent+"\t", e, innerStream, bins, true); err != nil {
			return err
		}
	}
	for _, sub := range g.Groups {
		if err := writeGroupXML(buf, indent+"\t", sub, innerStream, bins); err != nil {
			return err
		}
	}
	buf.WriteString(indent + "</Group>\n")
	return nil
}

func writeEntryXML(buf *bytes.Buffer, indent string, e *Entry, innerStream *innerStreamCipher, bins *[]Attachment, includeHistory bool) error {
	if e.UUID.IsZero() {
		e.UUID = NewUUID()
	}
	buf.WriteString(indent + "<Entry>\n")
	writeTag(buf, indent+"\t", "UUID", e.UUID.Base64())
	writeTag(buf, indent+"\t", "IconID", strconv.Itoa(e.IconID))
	writeTag(buf, indent+"\t", "Tags", strings.Join(e.Tags, ";"))
	buf.WriteString(indent + "\t<Times>\n")
	writeTag(buf, indent+"\t\t", "CreationTime", formatKDBXTime(e.CreatedAt, true))
	writeTag(buf, indent+"\t\t", "LastModificationTime", formatKDBXTime(e.UpdatedAt, true))
	writeTag(buf, indent+"\t\t", "LastAccessTime", formatKDBXTime(e.LastAccessed, true))
	writeTag(buf, indent+"\t\t", "Expires", "False")
	buf.WriteString(indent + "\t</Times>\n")

	order := make([]string, 0, len(e.Fields))
	seen := make(map[string]bool, len(e.Fields))
	for _, k := range e.FieldOrder {
		if _, ok := e.Fields[k]; ok && !seen[k] {
			order = append(order, k)
			seen[k] = true
		}
	}
	var rest []string
	for k := range e.Fields {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	order = append(order, rest...)

	for _, k := range order {
		sf := e.Fields[k]
		buf.WriteString(indent + "\t<String>\n")
		writeTag(buf, indent+"\t\t", "Key", sf.Key)
		if sf.Protected {
			raw := []byte(sf.Value)
			innerStream.XOR(raw)
			enc := base64.StdEncoding.EncodeToString(raw)
			buf.WriteString(indent + "\t\t<Value Protected=\"True\">" + enc + "</Value>\n")
		} else {
			writeTag(buf, indent+"\t\t", "Value", sf.Value)
		}
		buf.WriteString(indent + "\t</String>\n")
	}

	for _, att := range e.Attachments {
		refIdx := len(*bins)
		*bins = append(*bins, Attachment{
			Name:      att.Name,
			Data:      append([]byte(nil), att.Data...),
			Protected: att.Protected,
		})
		buf.WriteString(indent + "\t<Binary>\n")
		writeTag(buf, indent+"\t\t", "Key", att.Name)
		buf.WriteString(fmt.Sprintf("%s\t\t<Value Ref=\"%d\" />\n", indent, refIdx))
		buf.WriteString(indent + "\t</Binary>\n")
	}

	if includeHistory && len(e.History) > 0 {
		buf.WriteString(indent + "\t<History>\n")
		for i := range e.History {
			hist := e.History[i]
			if err := writeEntryXML(buf, indent+"\t\t", &hist, innerStream, bins, false); err != nil {
				return err
			}
		}
		buf.WriteString(indent + "\t</History>\n")
	}

	buf.WriteString(indent + "</Entry>\n")
	return nil
}

func writeTag(buf *bytes.Buffer, indent, tag, val string) {
	buf.WriteString(indent)
	buf.WriteByte('<')
	buf.WriteString(tag)
	buf.WriteByte('>')
	_ = xml.EscapeText(buf, []byte(val))
	buf.WriteString("</")
	buf.WriteString(tag)
	buf.WriteString(">\n")
}

func gzipDecompress(data []byte) ([]byte, error) {
	const maxDecompressedBytes = 256 << 20 // 256 MiB decompression bomb guard
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, maxDecompressedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxDecompressedBytes {
		return nil, fmt.Errorf("keepass: decompressed gzip payload exceeds %d MiB limit", maxDecompressedBytes>>20)
	}
	return out, nil
}

func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
