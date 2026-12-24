/**
 * @file filter.go
 * @brief Wireshark-style packet display filter parser and evaluator supporting protocol predicates,
 *        field comparisons (`==`, `!=`, `>`, `>=`, `<`, `<=`, `contains`), boolean logic (`&&`, `||`, `!`),
 *        and graceful plain-text IP/port/keyword substring fallback.
 * @ingroup netdiag
 */
package netdiag

import (
	"strconv"
	"strings"
)

// PacketFilterFunc evaluates whether a DiagPacketRow matches a compiled display filter.
type PacketFilterFunc func(r DiagPacketRow) bool

// CompileDisplayFilter compiles either a Wireshark-style display filter expression
// (e.g. `tcp.port == 443 && (tls.sni contains "api" || tcp.flags.rst)`) or a plain-text search query.
// The second return boolean `isStructuredValid` reports whether the expression parsed cleanly as a Wireshark filter.
func CompileDisplayFilter(raw string) (PacketFilterFunc, bool) {
	q := strings.TrimSpace(raw)
	if q == "" {
		return func(DiagPacketRow) bool { return true }, true
	}

	toks, ok := tokenizeFilter(q)
	if ok && len(toks) > 0 {
		p := &filterParser{toks: toks}
		fn, pOK := p.parseOr()
		if pOK && p.pos == len(p.toks) {
			return fn, true
		}
	}

	// Plain-text fallback when user types a bare IP, `172.16.7.205:3000`, port, or keyword
	lowQ := strings.ToLower(q)
	return func(r DiagPacketRow) bool {
		return strings.Contains(strings.ToLower(r.Proto), lowQ) ||
			strings.Contains(strings.ToLower(r.Source), lowQ) ||
			strings.Contains(strings.ToLower(r.Dest), lowQ) ||
			strings.Contains(strings.ToLower(r.Summary), lowQ) ||
			strings.Contains(strings.ToLower(r.TLSSNI), lowQ) ||
			strings.Contains(strings.ToLower(r.HTTPHost), lowQ) ||
			strings.Contains(strings.ToLower(r.DNSQuery), lowQ) ||
			strings.Contains(strings.ToLower(r.ExpertNote), lowQ) ||
			strings.Contains(strings.ToLower(r.RawLine), lowQ)
	}, false
}

type filterParser struct {
	toks []string
	pos  int
}

func (p *filterParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}

func (p *filterParser) next() string {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *filterParser) parseOr() (PacketFilterFunc, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return nil, false
	}
	for {
		tok := strings.ToLower(p.peek())
		if tok != "||" && tok != "or" {
			break
		}
		p.next()
		right, rOK := p.parseAnd()
		if !rOK {
			return nil, false
		}
		lFn, rFn := left, right
		left = func(r DiagPacketRow) bool { return lFn(r) || rFn(r) }
	}
	return left, true
}

func (p *filterParser) parseAnd() (PacketFilterFunc, bool) {
	left, ok := p.parseUnary()
	if !ok {
		return nil, false
	}
	for {
		tok := strings.ToLower(p.peek())
		if tok != "&&" && tok != "and" {
			break
		}
		p.next()
		right, rOK := p.parseUnary()
		if !rOK {
			return nil, false
		}
		lFn, rFn := left, right
		left = func(r DiagPacketRow) bool { return lFn(r) && rFn(r) }
	}
	return left, true
}

func (p *filterParser) parseUnary() (PacketFilterFunc, bool) {
	tok := strings.ToLower(p.peek())
	if tok == "!" || tok == "not" {
		p.next()
		sub, ok := p.parseUnary()
		if !ok {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return !sub(r) }, true
	}
	if tok == "(" {
		p.next()
		inner, ok := p.parseOr()
		if !ok || p.peek() != ")" {
			return nil, false
		}
		p.next()
		return inner, true
	}
	return p.parseAtom()
}

func (p *filterParser) parseAtom() (PacketFilterFunc, bool) {
	lhs := p.next()
	if lhs == "" {
		return nil, false
	}
	lhsLow := strings.ToLower(lhs)

	// Check if next token is a comparison operator
	op := strings.ToLower(p.peek())
	switch op {
	case "==", "eq", "!=", "ne", ">", "gt", ">=", "ge", "<", "lt", "<=", "le", "contains":
		p.next()
		rhs := unquoteToken(p.next())
		if rhs == "" {
			return nil, false
		}
		return buildFieldComparison(lhsLow, op, rhs)
	}

	// Standalone boolean protocol or TCP flag predicate
	switch lhsLow {
	case "tcp":
		return func(r DiagPacketRow) bool { return r.L4Proto == "TCP" || r.Proto == "TCP" }, true
	case "udp":
		return func(r DiagPacketRow) bool { return r.L4Proto == "UDP" || r.Proto == "UDP" }, true
	case "icmp":
		return func(r DiagPacketRow) bool { return r.L4Proto == "ICMP" || r.Proto == "ICMP" }, true
	case "icmpv6":
		return func(r DiagPacketRow) bool { return r.L4Proto == "ICMPv6" || r.Proto == "ICMPv6" }, true
	case "arp":
		return func(r DiagPacketRow) bool { return r.L4Proto == "ARP" || r.Proto == "ARP" }, true
	case "dns", "mdns":
		return func(r DiagPacketRow) bool { return r.L7Proto == "DNS" || r.Proto == "DNS" }, true
	case "http":
		return func(r DiagPacketRow) bool { return r.L7Proto == "HTTP" || r.Proto == "HTTP" }, true
	case "tls", "ssl":
		return func(r DiagPacketRow) bool { return r.L7Proto == "TLS" || r.Proto == "TLS" }, true
	case "ssh":
		return func(r DiagPacketRow) bool { return r.L7Proto == "SSH" || r.Proto == "SSH" }, true
	case "dhcp":
		return func(r DiagPacketRow) bool { return r.L7Proto == "DHCP" || r.Proto == "DHCP" }, true
	case "ntp":
		return func(r DiagPacketRow) bool { return r.L7Proto == "NTP" || r.Proto == "NTP" }, true
	case "ipv4", "ip":
		return func(r DiagPacketRow) bool { return strings.Contains(r.SrcIP, ".") }, true
	case "ipv6":
		return func(r DiagPacketRow) bool { return strings.Contains(r.SrcIP, ":") }, true
	case "expert", "error", "anomaly":
		return func(r DiagPacketRow) bool { return r.ExpertNote != "" }, true
	case "tcp.flags.syn":
		return func(r DiagPacketRow) bool { return r.TCPFlags&TCPFlagSYN != 0 }, true
	case "tcp.flags.ack":
		return func(r DiagPacketRow) bool { return r.TCPFlags&TCPFlagACK != 0 }, true
	case "tcp.flags.psh":
		return func(r DiagPacketRow) bool { return r.TCPFlags&TCPFlagPSH != 0 }, true
	case "tcp.flags.rst":
		return func(r DiagPacketRow) bool { return r.TCPFlags&TCPFlagRST != 0 }, true
	case "tcp.flags.fin":
		return func(r DiagPacketRow) bool { return r.TCPFlags&TCPFlagFIN != 0 }, true
	default:
		return nil, false
	}
}

func buildFieldComparison(field, op, rhs string) (PacketFilterFunc, bool) {
	rhsLow := strings.ToLower(rhs)
	rhsInt, intErr := strconv.Atoi(rhs)

	cmpInt := func(val int) bool {
		if intErr != nil {
			return false
		}
		switch op {
		case "==", "eq":
			return val == rhsInt
		case "!=", "ne":
			return val != rhsInt
		case ">", "gt":
			return val > rhsInt
		case ">=", "ge":
			return val >= rhsInt
		case "<", "lt":
			return val < rhsInt
		case "<=", "le":
			return val <= rhsInt
		default:
			return false
		}
	}

	cmpStr := func(val string) bool {
		vLow := strings.ToLower(val)
		switch op {
		case "==", "eq":
			return vLow == rhsLow
		case "!=", "ne":
			return vLow != rhsLow
		case "contains":
			return strings.Contains(vLow, rhsLow)
		default:
			return false
		}
	}

	switch field {
	case "ip.addr", "ipv6.addr", "host":
		if op == "!=" || op == "ne" {
			return func(r DiagPacketRow) bool {
				return !strings.EqualFold(r.SrcIP, rhs) && !strings.EqualFold(r.DstIP, rhs)
			}, true
		}
		return func(r DiagPacketRow) bool {
			return cmpStr(r.SrcIP) || cmpStr(r.DstIP)
		}, true
	case "ip.src", "ipv6.src":
		return func(r DiagPacketRow) bool { return cmpStr(r.SrcIP) }, true
	case "ip.dst", "ipv6.dst":
		return func(r DiagPacketRow) bool { return cmpStr(r.DstIP) }, true
	case "eth.addr":
		return func(r DiagPacketRow) bool { return cmpStr(r.SrcMAC) || cmpStr(r.DstMAC) }, true
	case "tcp.port":
		if intErr != nil {
			return nil, false
		}
		if op == "!=" || op == "ne" {
			return func(r DiagPacketRow) bool {
				return r.L4Proto == "TCP" && r.SrcPort != rhsInt && r.DstPort != rhsInt
			}, true
		}
		return func(r DiagPacketRow) bool {
			return r.L4Proto == "TCP" && (cmpInt(r.SrcPort) || cmpInt(r.DstPort))
		}, true
	case "udp.port":
		if intErr != nil {
			return nil, false
		}
		if op == "!=" || op == "ne" {
			return func(r DiagPacketRow) bool {
				return r.L4Proto == "UDP" && r.SrcPort != rhsInt && r.DstPort != rhsInt
			}, true
		}
		return func(r DiagPacketRow) bool {
			return r.L4Proto == "UDP" && (cmpInt(r.SrcPort) || cmpInt(r.DstPort))
		}, true
	case "port":
		if intErr != nil {
			return nil, false
		}
		if op == "!=" || op == "ne" {
			return func(r DiagPacketRow) bool { return r.SrcPort != rhsInt && r.DstPort != rhsInt }, true
		}
		return func(r DiagPacketRow) bool { return cmpInt(r.SrcPort) || cmpInt(r.DstPort) }, true
	case "tcp.srcport", "srcport":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return cmpInt(r.SrcPort) }, true
	case "tcp.dstport", "dstport":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return cmpInt(r.DstPort) }, true
	case "udp.srcport":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.L4Proto == "UDP" && cmpInt(r.SrcPort) }, true
	case "udp.dstport":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.L4Proto == "UDP" && cmpInt(r.DstPort) }, true
	case "tcp.stream":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.L4Proto == "TCP" && cmpInt(r.StreamID) }, true
	case "udp.stream":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.L4Proto == "UDP" && cmpInt(r.StreamID) }, true
	case "stream":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.StreamID >= 0 && cmpInt(r.StreamID) }, true
	case "frame.len", "len":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return cmpInt(r.Length) }, true
	case "frame.number":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return cmpInt(int(r.Seq)) }, true
	case "vlan.id":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.VLANID > 0 && cmpInt(r.VLANID) }, true
	case "http.host":
		return func(r DiagPacketRow) bool { return r.HTTPHost != "" && cmpStr(r.HTTPHost) }, true
	case "http.request.method", "http.method":
		return func(r DiagPacketRow) bool { return r.HTTPMethod != "" && cmpStr(r.HTTPMethod) }, true
	case "http.request.uri", "http.uri":
		return func(r DiagPacketRow) bool { return r.HTTPURI != "" && cmpStr(r.HTTPURI) }, true
	case "http.response.code", "http.status":
		if intErr != nil {
			return nil, false
		}
		return func(r DiagPacketRow) bool { return r.HTTPStatus > 0 && cmpInt(r.HTTPStatus) }, true
	case "tls.handshake.extensions_server_name", "tls.sni", "ssl.sni":
		return func(r DiagPacketRow) bool { return r.TLSSNI != "" && cmpStr(r.TLSSNI) }, true
	case "dns.qry.name", "dns.query":
		return func(r DiagPacketRow) bool { return r.DNSQuery != "" && cmpStr(r.DNSQuery) }, true
	case "proto", "protocol":
		return func(r DiagPacketRow) bool { return cmpStr(r.Proto) }, true
	case "info", "summary":
		return func(r DiagPacketRow) bool { return cmpStr(r.Summary) }, true
	default:
		return nil, false
	}
}

func tokenizeFilter(s string) ([]string, bool) {
	var toks []string
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '(' || c == ')' {
			toks = append(toks, string(c))
			i++
			continue
		}
		if i+1 < len(s) {
			two := s[i : i+2]
			if two == "&&" || two == "||" || two == "==" || two == "!=" || two == ">=" || two == "<=" {
				toks = append(toks, two)
				i += 2
				continue
			}
		}
		if c == '!' || c == '>' || c == '<' {
			toks = append(toks, string(c))
			i++
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			j := i + 1
			for j < len(s) && s[j] != quote {
				if s[j] == '\\' && j+1 < len(s) {
					j += 2
					continue
				}
				j++
			}
			if j >= len(s) {
				return nil, false
			}
			toks = append(toks, s[i:j+1])
			i = j + 1
			continue
		}
		j := i
		for j < len(s) {
			ch := s[j]
			if ch == ' ' || ch == '\t' || ch == '(' || ch == ')' || ch == '!' || ch == '=' || ch == '<' || ch == '>' || ch == '&' || ch == '|' {
				break
			}
			j++
		}
		toks = append(toks, s[i:j])
		i = j
	}
	return toks, true
}

func unquoteToken(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
