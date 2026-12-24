// Package sniff provides zero-dependency TLS SNI and HTTP Host extraction helpers
// shared by both the full vproxy daemon and the lightweight vproxyz router binary.
package sniff

import (
	"net"
	"strings"
)

// NormalizeDomain trims whitespace, lowercases, and strips leading "*." / "." and trailing ".".
func NormalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return d
}

// ExtractTLSSNI parses a TLS record containing a ClientHello and returns the SNI server_name.
// Returns "" if data is not a TLS ClientHello or SNI is missing/truncated.
func ExtractTLSSNI(data []byte) string {
	// TLS record header: type(1)=0x16 (Handshake), version(2), length(2)
	if len(data) < 5 || data[0] != 0x16 {
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	payload := data[5:]
	if recLen < len(payload) {
		payload = payload[:recLen]
	}
	return ExtractTLSSNIPayload(payload)
}

// ExtractTLSSNIPayload parses a TLS Handshake ClientHello payload (without the 5-byte record header)
// and returns the SNI server_name.
func ExtractTLSSNIPayload(payload []byte) string {
	// Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
	if len(payload) < 4 || payload[0] != 0x01 {
		return ""
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	p := payload[4:]
	if hsLen < len(p) {
		p = p[:hsLen]
	}
	// ClientHello: legacy_version(2) + random(32)
	if len(p) < 34 {
		return ""
	}
	pos := 34
	// session_id
	if pos+1 > len(p) {
		return ""
	}
	pos += 1 + int(p[pos])
	// cipher_suites
	if pos+2 > len(p) {
		return ""
	}
	csLen := int(p[pos])<<8 | int(p[pos+1])
	pos += 2 + csLen
	// compression_methods
	if pos+1 > len(p) {
		return ""
	}
	pos += 1 + int(p[pos])
	// extensions length
	if pos+2 > len(p) {
		return ""
	}
	extLen := int(p[pos])<<8 | int(p[pos+1])
	pos += 2
	if pos+extLen > len(p) {
		extLen = len(p) - pos
	}
	end := pos + extLen
	for pos+4 <= end {
		extType := int(p[pos])<<8 | int(p[pos+1])
		eLen := int(p[pos+2])<<8 | int(p[pos+3])
		pos += 4
		if pos+eLen > end {
			return ""
		}
		if extType == 0 {
			// server_name_list length(2), name_type(1)=0, name_length(2), name
			ext := p[pos : pos+eLen]
			if len(ext) < 5 {
				return ""
			}
			listLen := int(ext[0])<<8 | int(ext[1])
			if 2+listLen > len(ext) {
				listLen = len(ext) - 2
			}
			spos := 2
			send := 2 + listLen
			for spos+3 <= send {
				nameType := ext[spos]
				nameLen := int(ext[spos+1])<<8 | int(ext[spos+2])
				spos += 3
				if spos+nameLen > send {
					return ""
				}
				if nameType == 0 && nameLen > 0 {
					return NormalizeDomain(string(ext[spos : spos+nameLen]))
				}
				spos += nameLen
			}
			return ""
		}
		pos += eLen
	}
	return ""
}

// ExtractHTTPHost extracts the normalized Host header from a plain HTTP/1.x request.
func ExtractHTTPHost(data []byte) string {
	methods := []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}
	ok := false
	for _, m := range methods {
		if len(data) >= len(m) && string(data[:len(m)]) == m {
			ok = true
			break
		}
	}
	if !ok {
		return ""
	}
	lines := strings.Split(string(data), "\r\n")
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "Host:") {
			val := strings.TrimSpace(line[5:])
			if host, _, err := net.SplitHostPort(val); err == nil {
				val = host
			}
			return NormalizeDomain(val)
		}
	}
	return ""
}
