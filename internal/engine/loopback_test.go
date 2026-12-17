package engine_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/policy"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing-tailscale/tunnel"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type loopbackNode struct {
	*engine.Session
	peer    peer.Config
	socket  *net.UDPConn
	packets chan []byte
}

func newNode(t *testing.T, ipv4, ipv6 string, hybrid bool) *loopbackNode {
	t.Helper()
	nodeKey, discoKey := key.NewNode(), key.NewDisco()
	addresses := []netip.Prefix{netip.MustParsePrefix(ipv4), netip.MustParsePrefix(ipv6)}
	n := &loopbackNode{
		peer: peer.Config{
			Key: nodeKey.Public(), DiscoKey: discoKey.Public(),
			Addresses: addresses, AllowedIPs: addresses, Hybrid: hybrid, AdvertiseDiscoKey: true,
		},
		packets: make(chan []byte, 8),
	}
	environment := transport.Environment{
		Logger:          logger.NOP(),
		InterfaceFinder: control.NewDefaultInterfaceFinder(),
	}
	environment.ListenPacket = func(_ context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
		ip := net.IPv4(127, 0, 0, 1)
		if network == "udp6" {
			ip = net.IPv6loopback
		}
		socket, err := net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: int(address.Port())})
		if err != nil {
			return nil, err
		}
		if network == "udp4" {
			n.socket = socket
			n.peer.Endpoints = []netip.AddrPort{socket.LocalAddr().(*net.UDPAddr).AddrPort()}
		}
		return socket, nil
	}
	var err error
	n.Session, err = engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     environment,
			Context:         t.Context(),
			PrivateKey:      nodeKey,
			DiscoKey:        discoKey,
			OnNetworkChange: func(transport.NetworkInfo) {},
		},
		PeerAPIPort: 52525,
		WriteInbound: func(batch []*buf.Buffer) error {
			for _, packet := range batch {
				n.packets <- bytes.Clone(packet.Bytes())
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	return n
}

func (n *loopbackNode) connect(t *testing.T, remote *loopbackNode, rules []policy.Rule) {
	t.Helper()
	filter, err := policy.New(rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = n.Update(engine.Config{
		Addresses: n.peer.Addresses,
		Policy:    filter,
		Transport: transport.Config{Peers: []peer.Config{remote.peer}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectTunnel(t *testing.T) {
	t.Parallel()
	testDirectTunnel(t, false)
}

func TestHybridTunnel(t *testing.T) {
	t.Parallel()
	testDirectTunnel(t, true)
}

func testDirectTunnel(t *testing.T, hybrid bool) {
	t.Helper()
	client := newNode(t, "100.64.0.1/32", "fd7a:115c:a1e0::1/128", hybrid)
	server := newNode(t, "100.64.0.2/32", "fd7a:115c:a1e0::2/128", hybrid)
	if err := client.Resume(); err != nil {
		t.Fatal(err)
	}
	server.connect(t, client, []policy.Rule{{
		SrcIPs:   []string{"*"},
		DstPorts: []policy.NetPortRange{{IP: "*", Ports: policy.PortRange{First: 443, Last: 443}}},
		IPProto:  []int{17},
	}})
	if err := server.Resume(); err != nil {
		t.Fatal(err)
	}
	client.connect(t, server, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	path, err := client.Transport.Ping(ctx, server.peer.Key)
	if err != nil || path.Endpoint != server.peer.Endpoints[0] {
		t.Fatalf("discover %v: %+v, %v", server.peer.Endpoints[0], path, err)
	}
	for i, prefix := range server.peer.Addresses {
		local, remote := client.peer.Addresses[i].Addr(), prefix.Addr()
		pong, err := client.Tunnel.Ping(ctx, remote, tunnel.PingTSMP)
		if err != nil || pong.PeerAPIPort != 52525 || pong.Latency <= 0 {
			t.Fatalf("TSMP ping %v: %+v, %v", remote, pong, err)
		}
		blocked := udpPacket(local, remote, 51000, 80)
		request := udpPacket(local, remote, 51000, 443)
		client.WritePackets([][]byte{blocked, request})
		server.expect(t, ctx, request)
		reply := udpPacket(remote, local, 443, 51000)
		server.WritePackets([][]byte{reply})
		client.expect(t, ctx, reply)
	}
	if err := client.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Tunnel.Ping(ctx, server.peer.Addresses[0].Addr(), tunnel.PingTSMP); err != nil {
		t.Fatalf("TSMP after rebinding: %v", err)
	}
	if err := client.Suspend(); err != nil {
		t.Fatal(err)
	}
	if err := client.socket.SetReadDeadline(time.Time{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("suspended UDP socket: %v", err)
	}
	if !client.Stats(server.peer.Key).Active {
		t.Fatal("lost WireGuard session while suspended")
	}
	if err := client.Resume(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Tunnel.Ping(ctx, server.peer.Addresses[0].Addr(), tunnel.PingTSMP); err != nil {
		t.Fatalf("TSMP after resuming: %v", err)
	}
	packet := udpPacket(client.peer.Addresses[0].Addr(), server.peer.Addresses[0].Addr(), 51000, 443)
	client.SetAllowedIPs(server.peer.Key, server.peer.Addresses[1:])
	if len(client.WritePackets([][]byte{packet})) != 1 {
		t.Fatal("route remained after prefix withdrawal")
	}
	client.connect(t, server, nil)
	if _, err := client.Tunnel.Ping(ctx, server.peer.Addresses[0].Addr(), tunnel.PingTSMP); err != nil {
		t.Fatalf("TSMP after restoring route: %v", err)
	}
	if err := client.Update(engine.Config{}); err != nil {
		t.Fatal(err)
	}
	if len(client.WritePackets([][]byte{packet})) != 1 {
		t.Fatal("route remained after peer removal")
	}
}

func (n *loopbackNode) expect(t *testing.T, ctx context.Context, expected []byte) {
	t.Helper()
	select {
	case packet := <-n.packets:
		if !bytes.Equal(packet, expected) {
			t.Fatalf("received %x, want %x", packet, expected)
		}
	case <-ctx.Done():
		t.Fatalf("waiting for %x: %v", expected, ctx.Err())
	}
}

func udpPacket(source, destination netip.Addr, sourcePort, destinationPort uint16) []byte {
	const payload = "loopback"
	const size = header.UDPMinimumSize + len(payload)
	var packet []byte
	if source.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+size)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)), Protocol: uint8(header.UDPProtocolNumber),
			TTL: 64, SrcAddr: source, DstAddr: destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet = ip
	} else {
		ip := make(header.IPv6, header.IPv6MinimumSize+size)
		ip.Encode(&header.IPv6Fields{
			PayloadLength: uint16(size), TransportProtocol: header.UDPProtocolNumber,
			HopLimit: 64, SrcAddr: source, DstAddr: destination,
		})
		packet = ip
	}
	udp := header.UDP(packet[len(packet)-size:])
	udp.Encode(&header.UDPFields{SrcPort: sourcePort, DstPort: destinationPort, Length: uint16(size)})
	copy(udp.Payload(), payload)
	udp.SetChecksum(^checksum.Checksum(udp, header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), uint16(size))))
	return packet
}
