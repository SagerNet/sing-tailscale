package tunnel

import (
	"net/netip"

	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

const (
	tcp   = uint8(header.TCPProtocolNumber)
	udp   = uint8(header.UDPProtocolNumber)
	icmp4 = uint8(header.ICMPv4ProtocolNumber)
	icmp6 = uint8(header.ICMPv6ProtocolNumber)
	tsmp  = 99
)

type packet struct {
	network      header.Network
	protocol     uint8
	transport    []byte
	source       netip.AddrPort
	destination  netip.AddrPort
	fragmentID   uint32
	more         bool
	continuation bool
}

func parsePacket(data []byte) (packet, bool) {
	var p packet
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.protocol = ip.Protocol()
		p.transport = ip.Payload()
		p.more, p.continuation = ip.More(), ip.FragmentOffset() != 0
		p.fragmentID = uint32(ip.ID())
	case header.IPv6Version:
		ip := header.IPv6(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.protocol = ip.NextHeader()
		p.transport = ip.Payload()
		for p.protocol == uint8(header.IPv6HopByHopOptionsExtHdrIdentifier) || p.protocol == uint8(header.IPv6DestinationOptionsExtHdrIdentifier) {
			if len(p.transport) < 2 {
				return packet{}, false
			}
			size := (int(p.transport[1]) + 1) * 8
			if size > len(p.transport) {
				return packet{}, false
			}
			p.protocol, p.transport = p.transport[0], p.transport[size:]
		}
		if p.protocol == header.IPv6FragmentHeader {
			fragment := header.IPv6Fragment(p.transport)
			if !fragment.IsValid() {
				return packet{}, false
			}
			p.protocol, p.transport = fragment.NextHeader(), fragment.Payload()
			p.more, p.continuation = fragment.More(), fragment.FragmentOffset() != 0
			p.fragmentID = fragment.ID()
		}
	default:
		return packet{}, false
	}
	p.source = netip.AddrPortFrom(p.network.SourceAddr(), 0)
	p.destination = netip.AddrPortFrom(p.network.DestinationAddr(), 0)
	if p.continuation {
		return p, true
	}
	switch p.protocol {
	case tcp:
		segment := header.TCP(p.transport)
		if len(segment) < header.TCPMinimumSize || segment.DataOffset() < header.TCPMinimumSize || int(segment.DataOffset()) > len(segment) {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(p.source.Addr(), segment.SourcePort())
		p.destination = netip.AddrPortFrom(p.destination.Addr(), segment.DestinationPort())
	case udp:
		datagram := header.UDP(p.transport)
		if len(datagram) < header.UDPMinimumSize {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(p.source.Addr(), datagram.SourcePort())
		p.destination = netip.AddrPortFrom(p.destination.Addr(), datagram.DestinationPort())
	case icmp4, icmp6:
		if len(p.transport) < header.ICMPv4MinimumSize {
			return packet{}, false
		}
	}
	return p, true
}

func (p *packet) rewriteAddress(source bool, address netip.Addr) {
	newAddress := tcpip.AddrFromSlice(address.AsSlice())
	var oldAddress tcpip.Address
	if source {
		oldAddress = p.network.SourceAddress()
		p.source = netip.AddrPortFrom(address, p.source.Port())
		if ip, isIPv4 := p.network.(header.IPv4); isIPv4 {
			ip.SetSourceAddressWithChecksumUpdate(newAddress)
		} else {
			p.network.SetSourceAddress(newAddress)
		}
	} else {
		oldAddress = p.network.DestinationAddress()
		p.destination = netip.AddrPortFrom(address, p.destination.Port())
		if ip, isIPv4 := p.network.(header.IPv4); isIPv4 {
			ip.SetDestinationAddressWithChecksumUpdate(newAddress)
		} else {
			p.network.SetDestinationAddress(newAddress)
		}
	}
	if p.continuation {
		return
	}
	switch p.protocol {
	case tcp:
		header.TCP(p.transport).UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress, true)
	case udp:
		datagram := header.UDP(p.transport)
		if address.Is4() && datagram.Checksum() == 0 {
			return
		}
		datagram.UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress, true)
		if datagram.Checksum() == 0 {
			datagram.SetChecksum(0xffff)
		}
	case icmp6:
		header.ICMPv6(p.transport).UpdateChecksumPseudoHeaderAddress(oldAddress, newAddress)
	}
}

func (p *peerState) masquerade(address netip.Addr) netip.Addr {
	if address.Is4() {
		return p.Masquerade4
	}
	return p.Masquerade6
}

func ipPacket(source, destination netip.Addr, protocol uint8, message []byte) []byte {
	if source.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+len(message))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			TTL:         64,
			Protocol:    protocol,
			SrcAddr:     source,
			DstAddr:     destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		copy(ip.Payload(), message)
		return ip
	}
	ip := make(header.IPv6, header.IPv6MinimumSize+len(message))
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(message)),
		TransportProtocol: tcpip.TransportProtocolNumber(protocol),
		HopLimit:          64,
		SrcAddr:           source,
		DstAddr:           destination,
	})
	copy(ip.Payload(), message)
	return ip
}
