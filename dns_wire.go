package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"
)

const (
	dnsMaxMessage = 65535
	dnsA          = 1
	dnsCNAME      = 5
	dnsSOA        = 6
	dnsAAAA       = 28
)

var (
	errTruncatedDNS     = errors.New("truncated DNS response")
	errMalformedDNS     = errors.New("malformed DNS response")
	errDNSServerFailure = errors.New("DNS server returned failure rcode")
	errDNSNoData        = errors.New("DNS response has no matching address records")
	errDNSNameNotFound  = errors.New("DNS name does not exist")
)

func dnsQuery(host string, family uint16) []byte {
	packet := make([]byte, 12, 16+len(host)+2)
	rand.Read(packet[:2])
	packet[2], packet[5] = 1, 1 // RD and one question.
	for _, label := range strings.Split(host, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	return append(packet, 0, byte(family>>8), byte(family), 0, 1)
}

// Wire names include service labels. Query hosts still use validPublicLabel.
func validDNSWireLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// dnsName parses a compressed name and reports where its on-wire encoding ends.
func dnsName(packet []byte, start int) (string, int, error) {
	return dnsNameField(packet, start, false)
}

func dnsNameField(packet []byte, start int, rname bool) (string, int, error) {
	var name strings.Builder
	var visited [16]int
	pointers, end := 0, -1
	for offset := start; offset < len(packet); {
		tag := int(packet[offset])
		switch {
		case tag == 0:
			if end < 0 {
				end = offset + 1
			}
			return strings.ToLower(name.String()), end, nil
		case tag&0xc0 == 0xc0:
			if offset+1 == len(packet) || pointers == len(visited) {
				return "", 0, errMalformedDNS
			}
			next := (tag&0x3f)<<8 | int(packet[offset+1])
			if next < 12 || next >= offset {
				return "", 0, errMalformedDNS
			}
			for _, previous := range visited[:pointers] {
				if next == previous {
					return "", 0, errMalformedDNS
				}
			}
			visited[pointers] = next
			pointers++
			if end < 0 {
				end = offset + 2
			}
			offset = next
		case tag > 63 || offset+1+tag >= len(packet) || name.Len()+tag > 252:
			return "", 0, errMalformedDNS
		default:
			if name.Len() != 0 {
				name.WriteByte('.')
			}
			label := packet[offset+1 : offset+1+tag]
			// A literal dot inside the mailbox label is safe only for
			// the discarded SOA RNAME, never for address or alias matching.
			text := string(label)
			if rname {
				text = strings.ReplaceAll(text, ".", "_")
			}
			if !validDNSWireLabel(text) {
				return "", 0, errMalformedDNS
			}
			name.Write(label)
			offset += 1 + tag
		}
	}
	return "", 0, errMalformedDNS
}

type dnsAnswer struct {
	addresses []netip.Addr
	ttl       time.Duration
	nxdomain  bool
}

type dnsRecord struct {
	name, target string
	address      netip.Addr
	ttl          uint32
}

func decodeDNSAnswer(packet, query []byte, host string, family uint16) (dnsAnswer, error) {
	if len(packet) < 12 || len(packet) > dnsMaxMessage || len(query) < 12 ||
		packet[0] != query[0] || packet[1] != query[1] || packet[2]&0xf8 != 0x80 || packet[3]&0x40 != 0 ||
		binary.BigEndian.Uint16(packet[4:6]) != 1 {
		return dnsAnswer{}, errMalformedDNS
	}
	rcode := packet[3] & 15
	if rcode != 0 && rcode != 3 {
		return dnsAnswer{}, errDNSServerFailure
	}
	question, pos, err := dnsName(packet, 12)
	if err != nil || question != host || pos+4 > len(packet) ||
		binary.BigEndian.Uint16(packet[pos:]) != family || binary.BigEndian.Uint16(packet[pos+2:]) != 1 {
		return dnsAnswer{}, errMalformedDNS
	}
	if packet[2]&2 != 0 {
		return dnsAnswer{}, errTruncatedDNS
	}
	pos += 4
	answerCount := int(binary.BigEndian.Uint16(packet[6:8]))
	authorityCount := int(binary.BigEndian.Uint16(packet[8:10]))
	total := answerCount + authorityCount + int(binary.BigEndian.Uint16(packet[10:12]))
	if total > (len(packet)-pos)/11 {
		return dnsAnswer{}, errMalformedDNS
	}
	records := make([]dnsRecord, 0, min(answerCount, 64))
	var soaTTL time.Duration
	for i := 0; i < total; i++ {
		name, start, err := dnsName(packet, pos)
		if err != nil || start+10 > len(packet) {
			return dnsAnswer{}, errMalformedDNS
		}
		kind := binary.BigEndian.Uint16(packet[start:])
		class := binary.BigEndian.Uint16(packet[start+2:])
		ttl := binary.BigEndian.Uint32(packet[start+4:])
		rdlen := int(binary.BigEndian.Uint16(packet[start+8:]))
		data := start + 10
		pos = data + rdlen
		if pos > len(packet) {
			return dnsAnswer{}, errMalformedDNS
		}
		if class != 1 {
			continue
		}
		if i < answerCount {
			record := dnsRecord{name: name, ttl: ttl}
			switch kind {
			case dnsCNAME:
				target, end, nameErr := dnsName(packet, data)
				if nameErr != nil || end != pos || target == "" {
					return dnsAnswer{}, errMalformedDNS
				}
				record.target = target
			case dnsA, dnsAAAA:
				if kind == dnsA && rdlen != 4 || kind == dnsAAAA && rdlen != 16 {
					return dnsAnswer{}, errMalformedDNS
				}
				if kind != family {
					continue
				}
				record.address, _ = netip.AddrFromSlice(packet[data:pos])
				if _, err := validatePublicAddress(host, record.address); err != nil {
					return dnsAnswer{}, err
				}
			default:
				continue
			}
			records = append(records, record)
		} else if i < answerCount+authorityCount && kind == dnsSOA &&
			(name == "" || name == host || strings.HasSuffix(host, "."+name)) {
			_, offset, err := dnsName(packet, data)
			if err != nil || offset >= pos {
				return dnsAnswer{}, errMalformedDNS
			}
			_, offset, err = dnsNameField(packet, offset, true)
			if err != nil || offset+20 != pos {
				return dnsAnswer{}, errMalformedDNS
			}
			soaTTL = time.Second * time.Duration(min(ttl, binary.BigEndian.Uint32(packet[pos-4:]), 5))
		}
	}
	if pos != len(packet) {
		return dnsAnswer{}, errMalformedDNS
	}
	if rcode == 3 {
		return dnsAnswer{nxdomain: true, ttl: soaTTL}, nil
	}
	seen := [17]string{}
	name, ttl := host, uint32(120)
	for hop := range seen {
		for _, previous := range seen[:hop] {
			if name == previous {
				return dnsAnswer{}, errMalformedDNS
			}
		}
		seen[hop] = name
		var next string
		var addresses []netip.Addr
		for _, rr := range records {
			if rr.name != name {
				continue
			}
			ttl = min(ttl, rr.ttl)
			if rr.address.IsValid() {
				addresses = append(addresses, rr.address)
			} else {
				if next != "" && next != rr.target {
					return dnsAnswer{}, errMalformedDNS
				}
				next = rr.target
			}
		}
		if len(addresses) > 0 {
			if next != "" {
				return dnsAnswer{}, errMalformedDNS
			}
			return dnsAnswer{addresses: addresses, ttl: time.Second * time.Duration(ttl)}, nil
		}
		if next == "" {
			return dnsAnswer{}, errDNSNoData
		}
		name = next
	}
	return dnsAnswer{}, errMalformedDNS
}
