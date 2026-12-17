package transport

import (
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/wireguard-go/conn"
)

type nodeEndpoint key.NodePublic

func (b *Bind) Endpoint(node key.NodePublic) conn.Endpoint {
	return nodeEndpoint(node)
}

func (b *Bind) ParseEndpoint(value string) (conn.Endpoint, error) {
	var node key.NodePublic
	if err := node.UnmarshalText([]byte(value)); err != nil {
		return nil, err
	}
	return nodeEndpoint(node), nil
}

func (nodeEndpoint) ClearSrc()             {}
func (nodeEndpoint) SrcToString() string   { return "" }
func (nodeEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e nodeEndpoint) DstToString() string { return key.NodePublic(e).String() }
func (e nodeEndpoint) DstToBytes() []byte  { return e[:] }
func (e nodeEndpoint) DstIP() netip.Addr   { return netip.AddrFrom16([16]byte(e[:16])) }

type udpEndpoint struct {
	source path
	node   atomic.Pointer[key.NodePublic]
}

func (e *udpEndpoint) FromPeer(node [32]byte) {
	e.node.Store((*key.NodePublic)(&node))
}

func (*udpEndpoint) ClearSrc()             {}
func (*udpEndpoint) SrcToString() string   { return "" }
func (*udpEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e *udpEndpoint) DstIP() netip.Addr   { return e.source.address.Addr() }
func (e *udpEndpoint) DstToString() string { return e.source.address.String() }

func (e *udpEndpoint) DstToBytes() []byte {
	address, _ := e.source.address.MarshalBinary()
	return address
}

func (b *Bind) Send(buffers [][]byte, endpoint conn.Endpoint, offset int) error {
	s := b.active.Load()
	if s == nil {
		return net.ErrClosed
	}
	var node key.NodePublic
	var source path
	switch ep := endpoint.(type) {
	case nodeEndpoint:
		node = key.NodePublic(ep)
	case *udpEndpoint:
		source = ep.source
		verified := ep.node.Load()
		if verified == nil {
			return s.sendUDP(source, buffers, offset)
		}
		node = *verified
	default:
		return conn.ErrWrongEndpointType
	}
	now := time.Now()
	p := b.transport.peers
	p.access.Lock()
	peer := p.byNode[node]
	if peer == nil {
		p.access.Unlock()
		return E.New("unknown WireGuard peer ", node)
	}
	if peer.WireGuardOnly {
		destinations := peer.Endpoints
		p.access.Unlock()
		if source.address.IsValid() {
			return s.sendUDP(source, buffers, offset)
		}
		return s.sendCandidates(destinations, buffers, offset)
	}
	peer.lastActive = now
	home := peer.HomeDERP
	direct := peer.best
	candidates := peer.Endpoints
	var messages []discoMessage
	if !direct.fresh(now) && now.Sub(peer.lastDiscovery) >= discoveryInterval {
		messages = p.discover(peer, now, b.transport.NetworkInfo().Endpoints, nil)
	}
	p.access.Unlock()

	b.transport.sendDisco(messages)
	if direct.fresh(now) {
		// A DISCO pong confirms our path to the peer. Its return path can still use our home DERP.
		if s.waitHome != nil && !source.address.IsValid() && !s.waitHome() {
			return net.ErrClosed
		}
		if err := s.sendUDP(direct.path, buffers, offset); err == nil {
			return nil
		}
		p.access.Lock()
		if peer.best == direct {
			peer.best = route{}
		}
		p.access.Unlock()
	}
	if home == 0 && len(candidates) != 0 {
		return s.sendCandidates(candidates, buffers, offset)
	}
	for _, packet := range buffers {
		if err := b.transport.derp.Send(home, node, packet[offset:]); err != nil {
			return err
		}
	}
	return nil
}

func (s *binding) sendCandidates(addresses []netip.AddrPort, buffers [][]byte, offset int) error {
	if len(addresses) == 0 {
		return E.New("no WireGuard endpoint")
	}
	var lastErr error
	var sent bool
	for _, address := range addresses {
		lastErr = s.sendUDP(path{address: address}, buffers, offset)
		sent = sent || lastErr == nil
	}
	if !sent {
		return lastErr
	}
	return nil
}

func (s *binding) sendUDP(destination path, buffers [][]byte, offset int) error {
	for _, buffer := range buffers {
		packet := buffer[offset:]
		if destination.vni != 0 {
			packet = encodeGeneve(buffer, offset, destination.vni, protocolWireGuard, false)
		}
		if err := s.sockets.write(packet, destination.address); err != nil {
			return err
		}
	}
	return nil
}
