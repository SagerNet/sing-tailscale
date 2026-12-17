package tailcat

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func Destination(local, destination netip.Addr) netip.Addr {
	if destination == local {
		return netip.IPv6Loopback()
	}
	return unmapNAT64(destination)
}

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func mapNAT64(address netip.Addr) netip.Addr {
	if !address.Is4() {
		return address
	}
	mapped := nat64Prefix.Addr().As16()
	address4 := address.As4()
	copy(mapped[12:], address4[:])
	return netip.AddrFrom16(mapped)
}

func unmapNAT64(address netip.Addr) netip.Addr {
	if !nat64Prefix.Contains(address) {
		return address
	}
	mapped := address.As16()
	return netip.AddrFrom4([4]byte(mapped[12:]))
}

type nat64Dialer struct{ N.Dialer }

func (d nat64Dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	mapped := M.SocksaddrFrom(mapNAT64(destination.Addr), destination.Port)
	rawConn, err := d.Dialer.DialContext(ctx, network, mapped)
	if err != nil {
		return nil, err
	}
	var remote net.Addr = destination.TCPAddr()
	if N.NetworkName(network) == N.NetworkUDP {
		remote = destination.UDPAddr()
	}
	return &nat64Conn{Conn: rawConn, remote: remote}, nil
}

func (d nat64Dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	destination.Addr = mapNAT64(destination.Addr)
	rawConn, err := d.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &nat64PacketConn{NetPacketConn: bufio.NewPacketConn(rawConn)}, nil
}

type nat64Conn struct {
	net.Conn
	remote net.Addr
}

func (c *nat64Conn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *nat64Conn) ReaderReplaceable() bool { return true }
func (c *nat64Conn) WriterReplaceable() bool { return true }
func (c *nat64Conn) Upstream() any           { return c.Conn }

type nat64PacketConn struct {
	N.NetPacketConn
}

func (c *nat64PacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	n, source, err := c.NetPacketConn.ReadFrom(buffer)
	if err != nil {
		return n, nil, err
	}
	address := M.SocksaddrFromNet(source)
	address.Addr = unmapNAT64(address.Addr)
	return n, address.UDPAddr(), nil
}

func (c *nat64PacketConn) WriteTo(buffer []byte, addr net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(addr)
	destination.Addr = mapNAT64(destination.Addr)
	return c.NetPacketConn.WriteTo(buffer, destination.UDPAddr())
}

func (c *nat64PacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	source, err := c.NetPacketConn.ReadPacket(buffer)
	if err != nil {
		return M.Socksaddr{}, err
	}
	source.Addr = unmapNAT64(source.Addr)
	return source, nil
}

func (c *nat64PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	destination.Addr = mapNAT64(destination.Addr)
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *nat64PacketConn) Upstream() any {
	return c.NetPacketConn
}
