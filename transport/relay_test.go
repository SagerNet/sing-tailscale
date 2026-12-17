package transport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

type relayNode struct {
	*transport.Transport
	config  peer.Config
	packets chan []byte
	wait    sync.WaitGroup
}

func (n *relayNode) open(t *testing.T) {
	t.Helper()
	receivers, _, err := n.Bind().Open(0)
	if err != nil {
		t.Fatal(err)
	}
	for _, receive := range receivers {
		n.wait.Go(func() {
			buffer := make([]byte, 65536)
			packets := make([]conn.ReceivedPacket, n.Bind().BatchSize())
			for {
				count, err := receive(buffer, packets)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
					return
				}
				for _, packet := range packets[:count] {
					select {
					case n.packets <- bytes.Clone(packet.Bytes(buffer)):
					case <-t.Context().Done():
						return
					}
				}
			}
		})
	}
}

type lossySocket struct {
	net.PacketConn
	control atomic.Int32
}

func (s *lossySocket) WriteTo(packet []byte, destination net.Addr) (int, error) {
	if len(packet) >= 8 && packet[0] == 0 && packet[1] == 0x80 && s.control.Add(1) == 2 {
		return len(packet), nil
	}
	return s.PacketConn.WriteTo(packet, destination)
}

func TestPeerRelay(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	var connections atomic.Int32
	server, err := derp.NewServer(derp.ServerOptions{
		Context: ctx, Logger: logger.NOP(), PrivateKey: key.NewNode(),
		VerifyClient: func(context.Context, key.NodePublic, netip.Addr) error {
			connections.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server.Register(mux)
	httpServer := httptest.NewTLSServer(mux)
	t.Cleanup(httpServer.Close)
	t.Cleanup(func() { server.Close() })
	roots := x509.NewCertPool()
	roots.AddCert(httpServer.Certificate())
	address := httpServer.Listener.Addr().(*net.TCPAddr).AddrPort()
	region := &derp.Region{RegionID: 1, Nodes: []*derp.Node{{Name: "local", RegionID: 1, HostName: address.Addr().String(), DERPPort: int(address.Port()), STUNPort: -1}}}
	regions := &derp.Map{Regions: map[int]*derp.Region{1: region}}

	relaySocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relaySocket.Close() })
	relayAddress := relaySocket.LocalAddr().(*net.UDPAddr).AddrPort()
	relayPort := relayAddress.Port()
	newNode := func(relay, lossy bool) *relayNode {
		t.Helper()
		listener := net.ListenConfig{Control: control.DisableUDPNetReset()}
		env := transport.Environment{
			Logger:          logger.NOP(),
			Dialer:          N.SystemDialer,
			TLSConfig:       &tls.Config{RootCAs: roots},
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
		}
		env.ListenPacket = func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
			if network == "udp4" && address.Port() == relayPort && relay {
				return relaySocket, nil
			}
			socket, err := listener.ListenPacket(ctx, network, address.String())
			if err == nil && network == "udp4" && lossy {
				return &lossySocket{PacketConn: socket}, nil
			}
			return socket, err
		}
		opt := transport.Options{
			Context:         ctx,
			Environment:     env,
			PrivateKey:      key.NewNode(),
			DiscoKey:        key.NewDisco(),
			OnNetworkChange: func(transport.NetworkInfo) {},
		}
		if relay {
			opt.RelayServerPort = &relayPort
			opt.RelayServerStaticEndpoints = []netip.AddrPort{relayAddress}
		}
		paths := transport.New(opt)
		if err := paths.Resume(); err != nil {
			t.Fatal(err)
		}
		n := &relayNode{Transport: paths, config: peer.Config{Key: opt.PrivateKey.Public(), DiscoKey: opt.DiscoKey.Public(), HomeDERP: 1}, packets: make(chan []byte, 1)}
		t.Cleanup(func() { n.Suspend(); n.wait.Wait() })
		n.open(t)
		return n
	}
	a, b, relay := newNode(false, true), newNode(false, false), newNode(true, false)
	a.config.Relay = true
	a.Update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}})
	b.Update(transport.Config{DERPMap: regions, Peers: []peer.Config{a.config}})
	relay.Update(transport.Config{DERPMap: regions, Peers: []peer.Config{a.config, b.config}})
	ping := func(src, dst *relayNode, viaRelay bool) transport.PingResult {
		t.Helper()
		for {
			probe, stop := context.WithTimeout(ctx, 200*time.Millisecond)
			pong, err := src.Ping(probe, dst.config.Key)
			stop()
			if err == nil && (viaRelay && pong.Endpoint == relayAddress && pong.VNI != 0 || !viaRelay && pong.DERPRegionID == 1) {
				return pong
			}
			select {
			case <-ctx.Done():
				t.Fatalf("wait for path, peer relay=%v, last response %+v, error %v", viaRelay, pong, err)
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	send := func(src, dst *relayNode) {
		t.Helper()
		payload := []byte{4, 0, 0, 0, 1, 2, 3, 4}
		frame := append(make([]byte, 8), payload...)
		if err := src.Bind().Send([][]byte{frame}, src.Bind().Endpoint(dst.config.Key), 8); err != nil {
			t.Fatal(err)
		}
		select {
		case data := <-dst.packets:
			if !bytes.Equal(data, payload) {
				t.Fatalf("got %x, want %x", data, payload)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	ping(a, b, false)
	ping(a, relay, false)
	send(a, b)
	relay.config.RelayTarget = true
	a.Update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}})
	vni := ping(a, b, true).VNI
	ping(b, a, true)
	send(a, b)
	send(b, a)
	for _, node := range []*relayNode{relay, a} {
		node.Bind().Close()
		node.wait.Wait()
		node.open(t)
		if next := ping(a, b, true).VNI; next != vni {
			t.Fatalf("lost relay lease %d after rebinding, got %d", vni, next)
		}
		send(b, a)
	}
	a.Update(transport.Config{DERPMap: regions, Peers: []peer.Config{b.config, relay.config}, RelayClientDisabled: true})
	ping(a, b, false)
	send(a, b)
	if got := connections.Load(); got != 3 {
		t.Fatalf("expected three DERP connections, got %d", got)
	}

	a.Suspend()
	a.wait.Wait()
	if err := a.SendDERP(1, b.config.Key, []byte{1}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("send on suspended transport: %v", err)
	}
	if got := a.NetworkInfo().PreferredDERP; got != 1 {
		t.Fatalf("lost preferred DERP region on suspend, got %d", got)
	}
	if err := a.Resume(); err != nil {
		t.Fatal(err)
	}
	a.open(t)
	ping(a, b, false)
	send(a, b)
	if got := connections.Load(); got != 4 {
		t.Fatalf("expected one new DERP connection, got %d connections", got)
	}
}
