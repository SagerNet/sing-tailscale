package tunnel

import (
	"net/netip"
	"slices"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/cache"
)

type packetFilter struct {
	udp       *cache.LruCache[udpFlow, key.NodePublic]
	fragments *cache.LruCache[fragment, key.NodePublic]
}

type udpFlow struct {
	source      netip.AddrPort
	destination netip.AddrPort
}

type fragment struct {
	source      netip.Addr
	destination netip.Addr
	protocol    uint8
	id          uint32
}

func newPacketFilter() packetFilter {
	return packetFilter{
		udp: cache.New(
			cache.WithSize[udpFlow, key.NodePublic](65536),
			cache.WithAge[udpFlow, key.NodePublic](300),
			cache.WithUpdateAgeOnGet[udpFlow, key.NodePublic](),
		),
		fragments: cache.New(
			cache.WithSize[fragment, key.NodePublic](4096),
			cache.WithAge[fragment, key.NodePublic](30),
		),
	}
}

func (t *Tunnel) accept(n *network, peer *peerState, p *packet) bool {
	source, target := p.source.Addr(), p.destination.Addr()
	local := owns(n.addresses, target)
	if !local && !slices.ContainsFunc(n.advertiseRoutes, func(prefix netip.Prefix) bool {
		return prefix.Contains(target)
	}) {
		return false
	}
	if p.protocol == tsmp {
		if local && !p.continuation && !p.more && !peer.UnsignedPeerAPIOnly && owns(peer.Addresses, source) {
			t.handleTSMP(peer, p)
		}
		return false
	}
	fragmentKey := fragment{source, target, p.protocol, p.fragmentID}
	if p.continuation {
		owner, found := t.filter.fragments.Load(fragmentKey)
		return found && peer.Key == owner
	}
	if !t.allowFlow(n, peer, p, local) {
		if p.protocol == tcp && isSyn(p.transport) && local {
			t.reject(p)
		}
		return false
	}
	if p.more {
		t.filter.fragments.Store(fragmentKey, peer.Key)
	}
	return true
}

func (t *Tunnel) allowFlow(n *network, peer *peerState, p *packet, local bool) bool {
	if local && p.protocol == tcp && t.peerAPIPort != 0 && p.destination.Port() == t.peerAPIPort {
		return owns(peer.Addresses, p.source.Addr())
	}
	if peer.UnsignedPeerAPIOnly {
		return false
	}
	switch p.protocol {
	case tcp:
		if !isSyn(p.transport) {
			return true
		}
	case udp:
		if owner, found := t.filter.udp.Load(udpFlow{p.source, p.destination}); found && owner == peer.Key {
			return true
		}
	case icmp4:
		switch header.ICMPv4(p.transport).Type() {
		case header.ICMPv4EchoReply:
			return !local || !t.pings.handleEchoReply(p)
		case header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded, header.ICMPv4ParamProblem:
			return true
		case header.ICMPv4Echo:
		default:
			return false
		}
	case icmp6:
		kind := header.ICMPv6(p.transport).Type()
		if kind == header.ICMPv6EchoReply {
			return !local || !t.pings.handleEchoReply(p)
		}
		if kind.IsErrorType() {
			return true
		}
		if kind != header.ICMPv6EchoRequest {
			return false
		}
	}
	return !peer.IsJailed && n.policy.Allow(p.protocol, p.source, p.destination)
}

func isSyn(transport []byte) bool {
	return header.TCP(transport).Flags()&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn
}
