package transport

import (
	"cmp"
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/stun"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
)

type udpConn interface {
	net.PacketConn
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

type packetAdapter struct {
	net.PacketConn
}

func (s packetAdapter) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	n, src, err := s.ReadFrom(buf)
	return n, M.SocksaddrFromNet(src).AddrPort(), err
}

func (s packetAdapter) WriteToUDPAddrPort(buf []byte, dst netip.AddrPort) (int, error) {
	return s.WriteTo(buf, net.UDPAddrFromAddrPort(dst))
}

type socket struct {
	conn      udpConn
	localPort uint16
}

func (env Environment) listen(ctx context.Context, network string, address netip.AddrPort) (socket, error) {
	var conn net.PacketConn
	var err error
	local := env.ListenPacket != nil
	if local {
		conn, err = env.ListenPacket(ctx, network, address.String())
	} else {
		conn, err = env.Dialer.ListenPacket(ctx, M.Socksaddr{Addr: address.Addr()})
	}
	if err != nil {
		return socket{}, err
	}
	packet, ok := conn.(udpConn)
	if !ok {
		packet = packetAdapter{conn}
	}
	s := socket{conn: packet}
	if local {
		s.localPort = M.AddrPortFromNet(conn.LocalAddr()).Port()
	}
	return s, nil
}

type sockets [2]socket

func (env Environment) listenPair(ctx context.Context, port uint16) (sockets, error) {
	var pair sockets
	var err4, err6 error
	pair[0], err4 = env.listen(ctx, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), port))
	pair[1], err6 = env.listen(ctx, "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), cmp.Or(pair[0].localPort, port)))
	if err4 != nil && err6 != nil {
		return pair, E.Errors(err4, err6)
	}
	return pair, nil
}

func (s sockets) port() uint16 {
	return cmp.Or(s[0].localPort, s[1].localPort)
}

func (s sockets) forAddr(addr netip.Addr) socket {
	if addr.Is6() {
		return s[1]
	}
	return s[0]
}

func (s sockets) endpoints(addresses []netip.Addr) []netip.AddrPort {
	var endpoints []netip.AddrPort
	for _, ip := range addresses {
		if port := s.forAddr(ip).localPort; port != 0 {
			endpoints = append(endpoints, netip.AddrPortFrom(ip, port))
		}
	}
	return endpoints
}

func (s sockets) write(packet []byte, address netip.AddrPort) error {
	socket := s.forAddr(address.Addr()).conn
	if socket == nil {
		return E.New("no UDP socket for ", address)
	}
	_, err := socket.WriteToUDPAddrPort(packet, address)
	return err
}

func (s sockets) close() {
	for _, socket := range s {
		if socket.conn != nil {
			socket.conn.Close()
		}
	}
}

type datagram struct {
	node   key.NodePublic
	packet []byte
}

func (t *Transport) receiveDERP(region int, node key.NodePublic, packet []byte) {
	if isDisco(packet) {
		t.receiveDisco(path{region: region}, node, packet)
		return
	}
	if t.onDERP != nil && t.onDERP(region, node, packet) {
		return
	}
	if active := t.bind.active.Load(); active != nil {
		select {
		case active.inbox <- datagram{node, packet}:
		case <-active.ctx.Done():
		}
	}
}

func (s *binding) readDERP(slab []byte, packets []conn.ReceivedPacket) (int, error) {
	select {
	case packet := <-s.inbox:
		packets[0] = conn.ReceivedPacket{
			Size:     copy(slab, packet.packet),
			Endpoint: nodeEndpoint(packet.node),
		}
		return 1, nil
	case <-s.ctx.Done():
		return 0, net.ErrClosed
	}
}

func (t *Transport) readUDP(ctx context.Context, socket udpConn) conn.ReceiveFunc {
	return func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		for {
			n, address, err := socket.ReadFromUDPAddrPort(slab)
			if err != nil {
				if ctx.Err() != nil {
					return 0, net.ErrClosed
				}
				return 0, E.Errors(conn.ErrRebindRequired, err)
			}
			address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
			packet := slab[:n]
			if stun.Is(packet) {
				t.network.stun.receive(address, packet)
				continue
			}
			source := path{address: address}
			if len(packet) > 0 && packet[0] == 0 {
				header, ok := parseGeneve(packet)
				if !ok {
					continue
				}
				source.vni = header.vni
				packet = packet[geneveSize:]
				if header.control {
					t.receiveRelayControl(source, packet)
					continue
				}
			}
			if isDisco(packet) {
				t.receiveDisco(source, key.NodePublic{}, packet)
				continue
			}
			packets[0] = conn.ReceivedPacket{
				Offset:   n - len(packet),
				Size:     len(packet),
				Endpoint: &udpEndpoint{source: source},
			}
			return 1, nil
		}
	}
}
