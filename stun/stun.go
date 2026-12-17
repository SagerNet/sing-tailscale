package stun

import (
	"encoding/binary"
	"hash/crc32"
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	bindingRequest   = 0x0001
	bindingSuccess   = 0x0101
	cookie           = 0x2112a442
	mappedAddress    = 0x0001
	xorMappedAddress = 0x0020
	software         = 0x8022
	fingerprint      = 0x8028
	fingerprintXOR   = 0x5354554e
)

func header(typ uint16, id [12]byte, size int) []byte {
	packet := make([]byte, 0, 20+size)
	packet = binary.BigEndian.AppendUint16(packet, typ)
	packet = binary.BigEndian.AppendUint16(packet, uint16(size))
	packet = binary.BigEndian.AppendUint32(packet, cookie)
	return append(packet, id[:]...)
}

func Request(id [12]byte) []byte {
	packet := header(bindingRequest, id, 20)
	packet = binary.BigEndian.AppendUint16(packet, software)
	packet = binary.BigEndian.AppendUint16(packet, 8)
	packet = append(packet, "tailnode"...)
	sum := crc32.ChecksumIEEE(packet) ^ fingerprintXOR
	packet = binary.BigEndian.AppendUint16(packet, fingerprint)
	packet = binary.BigEndian.AppendUint16(packet, 4)
	return binary.BigEndian.AppendUint32(packet, sum)
}

func Response(id [12]byte, source netip.AddrPort) []byte {
	ip := source.Addr().Unmap()
	size := ip.BitLen() / 8
	packet := header(bindingSuccess, id, 8+size)
	packet = binary.BigEndian.AppendUint16(packet, xorMappedAddress)
	packet = binary.BigEndian.AppendUint16(packet, uint16(4+size))
	if ip.Is4() {
		packet = append(packet, 0, 1)
	} else {
		packet = append(packet, 0, 2)
	}
	packet = binary.BigEndian.AppendUint16(packet, source.Port()^(cookie>>16))
	raw := ip.As16()
	packet = append(packet, raw[16-size:]...)
	for i := range size {
		packet[28+i] ^= packet[4+i]
	}
	return packet
}

func Is(packet []byte) bool {
	return len(packet) >= 20 && packet[0]&0xc0 == 0 && binary.BigEndian.Uint32(packet[4:]) == cookie
}

var errMalformed = E.New("invalid STUN message")

func ParseBindingRequest(packet []byte) ([12]byte, error) {
	if !Is(packet) || binary.BigEndian.Uint16(packet) != bindingRequest || int(binary.BigEndian.Uint16(packet[2:])) != len(packet)-20 {
		return [12]byte{}, errMalformed
	}
	var tailnode bool
	for attributes := packet[20:]; len(attributes) > 0; {
		typ, value, rest, err := readAttribute(attributes)
		if err != nil {
			return [12]byte{}, err
		}
		switch typ {
		case software:
			tailnode = string(value) == "tailnode"
		case fingerprint:
			if tailnode && len(rest) == 0 && len(value) == 4 && binary.BigEndian.Uint32(value) == crc32.ChecksumIEEE(packet[:len(packet)-8])^fingerprintXOR {
				return [12]byte(packet[8:]), nil
			}
		}
		attributes = rest
	}
	return [12]byte{}, E.New("missing STUN software or fingerprint")
}

func ParseResponse(packet []byte) ([12]byte, netip.AddrPort, error) {
	if !Is(packet) || binary.BigEndian.Uint16(packet) != bindingSuccess || int(binary.BigEndian.Uint16(packet[2:])) != len(packet)-20 {
		return [12]byte{}, netip.AddrPort{}, errMalformed
	}
	var address netip.AddrPort
	for attributes := packet[20:]; len(attributes) > 0; {
		typ, value, rest, err := readAttribute(attributes)
		if err != nil {
			return [12]byte{}, netip.AddrPort{}, err
		}
		attributes = rest
		if typ != mappedAddress && typ != xorMappedAddress {
			continue
		}
		if !(len(value) == 8 && value[1] == 1 || len(value) == 20 && value[1] == 2) {
			return [12]byte{}, netip.AddrPort{}, errMalformed
		}
		port := binary.BigEndian.Uint16(value[2:])
		var ip [16]byte
		size := copy(ip[:], value[4:])
		if typ == xorMappedAddress {
			port ^= cookie >> 16
			for i := range size {
				ip[i] ^= packet[4+i]
			}
		}
		addr, _ := netip.AddrFromSlice(ip[:size])
		address = netip.AddrPortFrom(addr.Unmap(), port)
		if typ == xorMappedAddress {
			break
		}
	}
	if !address.IsValid() {
		return [12]byte{}, netip.AddrPort{}, E.New("missing STUN mapped address")
	}
	return [12]byte(packet[8:]), address, nil
}

func readAttribute(attributes []byte) (uint16, []byte, []byte, error) {
	if len(attributes) < 4 {
		return 0, nil, nil, errMalformed
	}
	length := int(binary.BigEndian.Uint16(attributes[2:]))
	next := 4 + (length+3)&^3
	if len(attributes) < next {
		return 0, nil, nil, errMalformed
	}
	return binary.BigEndian.Uint16(attributes), attributes[4 : 4+length], attributes[next:], nil
}
