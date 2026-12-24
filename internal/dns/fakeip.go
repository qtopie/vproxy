package dns

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
)

const (
	TypeA    uint16 = 1
	TypeAAAA uint16 = 28
	ClassIN  uint16 = 1
)

// FakeIPPool manages allocation of fake IP addresses.
type FakeIPPool struct {
	subnet     *net.IPNet
	minIP      uint32
	maxIP      uint32
	current    uint32
	mu         sync.Mutex
	ipToDomain map[uint32]string
	domainToIP map[string]uint32
}

// NewFakeIPPool creates a new pool in the given CIDR (e.g. 198.18.0.0/16).
func NewFakeIPPool(cidr string) (*FakeIPPool, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ones, bits := ipnet.Mask.Size()
	total := uint32(1 << uint(bits-ones))
	minIP := binary.BigEndian.Uint32(ipnet.IP)

	return &FakeIPPool{
		subnet:     ipnet,
		minIP:      minIP + 2, // Skip network and .1
		maxIP:      minIP + total - 2,
		current:    minIP + 2,
		ipToDomain: make(map[uint32]string),
		domainToIP: make(map[string]uint32),
	}, nil
}

func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func (p *FakeIPPool) GetIP(domain string) net.IP {
	if p == nil {
		return nil
	}
	d := normalizeDomain(domain)
	if d == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if ip, ok := p.domainToIP[d]; ok {
		return uint32ToIP(ip)
	}

	ip := p.current
	p.current++
	if p.current > p.maxIP {
		p.current = p.minIP
	}
	// Evict previous domain mapping when reusing an IP slot on wraparound.
	if oldDomain, exists := p.ipToDomain[ip]; exists && oldDomain != d {
		delete(p.domainToIP, oldDomain)
	}

	p.domainToIP[d] = ip
	p.ipToDomain[ip] = d

	return uint32ToIP(ip)
}

func (p *FakeIPPool) GetDomain(ip net.IP) string {
	if p == nil || ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	v := binary.BigEndian.Uint32(v4)
	return p.ipToDomain[v]
}

func (p *FakeIPPool) IsFakeIP(ip net.IP) bool {
	if p == nil || ip == nil {
		return false
	}
	return p.subnet.Contains(ip)
}

func uint32ToIP(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}

// Global pool for simplicity in this implementation
var (
	GlobalPool *FakeIPPool
	poolOnce   sync.Once
)

func InitGlobalPool(cidr string) error {
	var err error
	poolOnce.Do(func() {
		GlobalPool, err = NewFakeIPPool(cidr)
	})
	return err
}

// HijackPacket inspects and handles a raw DNS packet, returning a synthetic response if handled.
func HijackPacket(raw []byte) ([]byte, string, bool) {
	if GlobalPool == nil {
		return nil, "", false
	}
	resp, domain, err := HandleDNSQuery(raw)
	if err != nil {
		return nil, domain, false
	}
	return resp, domain, true
}

// ParseQuestion parses the single question section of a DNS query packet.
func ParseQuestion(query []byte) (domain string, qType, qClass uint16, qEnd int, err error) {
	if len(query) < 12 {
		return "", 0, 0, 0, fmt.Errorf("packet too short")
	}
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if qdCount != 1 {
		return "", 0, 0, 0, fmt.Errorf("only single question supported")
	}
	domain, offset, err := parseDomain(query, 12)
	if err != nil {
		return "", 0, 0, 0, err
	}
	if offset+4 > len(query) {
		return "", 0, 0, 0, fmt.Errorf("truncated question")
	}
	qType = binary.BigEndian.Uint16(query[offset : offset+2])
	qClass = binary.BigEndian.Uint16(query[offset+2 : offset+4])
	return normalizeDomain(domain), qType, qClass, offset + 4, nil
}

// BuildFakeIPResponse constructs a minimal RFC 1035 response for an A record
// (with fakeIP) or an empty NOERROR response (for AAAA / non-A queries).
func BuildFakeIPResponse(query []byte, qEnd int, qType uint16, fakeIP net.IP) []byte {
	question := query[12:qEnd]
	hasAnswer := qType == TypeA && fakeIP != nil && fakeIP.To4() != nil

	respLen := 12 + len(question)
	if hasAnswer {
		respLen += 16 // ptr(2) + type(2) + class(2) + ttl(4) + rdlen(2) + ipv4(4)
	}
	resp := make([]byte, respLen)
	copy(resp[0:2], query[0:2])
	resp[2] = 0x81 | (query[2] & 0x01)
	resp[3] = 0x80
	copy(resp[4:6], query[4:6])
	if hasAnswer {
		binary.BigEndian.PutUint16(resp[6:8], 1)
	}
	copy(resp[12:12+len(question)], question)
	if hasAnswer {
		off := 12 + len(question)
		binary.BigEndian.PutUint16(resp[off:off+2], 0xC00C)
		binary.BigEndian.PutUint16(resp[off+2:off+4], TypeA)
		binary.BigEndian.PutUint16(resp[off+4:off+6], ClassIN)
		binary.BigEndian.PutUint32(resp[off+6:off+10], 60)
		binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
		copy(resp[off+12:off+16], fakeIP.To4())
	}
	return resp
}

// HandleDNSQuery inspects a raw DNS query and builds a Fake-IP response using GlobalPool.
func HandleDNSQuery(query []byte) ([]byte, string, error) {
	domain, qType, _, qEnd, err := ParseQuestion(query)
	if err != nil {
		return nil, "", err
	}
	if qType != TypeA {
		if qType == TypeAAAA {
			return BuildFakeIPResponse(query, qEnd, qType, nil), domain, nil
		}
		return nil, domain, fmt.Errorf("only A and AAAA records supported")
	}
	fakeIP := GlobalPool.GetIP(domain)
	return BuildFakeIPResponse(query, qEnd, qType, fakeIP), domain, nil
}

func parseDomain(data []byte, offset int) (string, int, error) {
	var domain string
	curr := offset
	for {
		if curr >= len(data) {
			return "", 0, fmt.Errorf("out of bounds")
		}
		length := int(data[curr])
		if length == 0 {
			curr++
			break
		}
		if domain != "" {
			domain += "."
		}
		if curr+1+length > len(data) {
			return "", 0, fmt.Errorf("out of bounds")
		}
		domain += string(data[curr+1 : curr+1+length])
		curr += 1 + length
	}
	return domain, curr, nil
}
