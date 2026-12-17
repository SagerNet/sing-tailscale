package tunnel

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing-tailscale/policy"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	wgTun "github.com/sagernet/wireguard-go/tun"
)

const DefaultMTU = 1280

type Bind interface {
	conn.Bind
	Endpoint(key.NodePublic) conn.Endpoint
}

type Options struct {
	Context      context.Context
	Logger       logger.ContextLogger
	Bind         Bind
	PrivateKey   key.NodePrivate
	MTU          uint32
	WriteInbound func([]*buf.Buffer) error
	PeerAPIPort  uint16
	DiscoKey     key.DiscoPublic
	OnDiscoKey   func(key.NodePublic, key.DiscoPublic)
}

type Config struct {
	Addresses       []netip.Prefix
	AdvertiseRoutes []netip.Prefix
	Peers           []peer.Config
	Policy          *policy.Policy
}

type Stats struct {
	TxBytes int64
	RxBytes int64
	Active  bool
}

type Tunnel struct {
	device       *device.Device
	bind         Bind
	peerAPIPort  uint16
	discoKey     key.DiscoPublic
	onDiscoKey   func(key.NodePublic, key.DiscoPublic)
	writeInbound func([]*buf.Buffer) error
	filter       packetFilter
	pings        pingTable
	network      atomic.Pointer[network]
	access       sync.Mutex
	running      bool
}

type network struct {
	addresses       []netip.Prefix
	advertiseRoutes []netip.Prefix
	policy          *policy.Policy
	peers           map[key.NodePublic]*peerState
	byDevice        map[*device.Peer]*peerState
}

type peerState struct {
	*peer.Config
	wireguard *device.Peer
	routes    []netip.Prefix
	traffic   *traffic
}

type traffic struct {
	tx     atomic.Int64
	rx     atomic.Int64
	active atomic.Bool
}

func New(options Options) (*Tunnel, error) {
	t := &Tunnel{
		bind:         options.Bind,
		peerAPIPort:  options.PeerAPIPort,
		discoKey:     options.DiscoKey,
		onDiscoKey:   options.OnDiscoKey,
		writeInbound: options.WriteInbound,
		filter:       newPacketFilter(),
		pings:        pingTable{pending: make(map[pingID]chan uint16)},
	}
	t.network.Store(&network{})
	link := &linkDevice{
		tunnel: t,
		mtu:    int(cmp.Or(options.MTU, DefaultMTU)),
		events: make(chan wgTun.Event),
	}
	t.device = device.NewDevice(options.Context, link, options.Bind, &device.Logger{
		Verbosef: func(format string, args ...any) {
			options.Logger.Trace(fmt.Sprintf(format, args...))
		},
		Errorf: func(format string, args ...any) {
			log := options.Logger.Error
			if common.Any(args, func(arg any) bool {
				err, ok := arg.(error)
				return ok && E.IsMulti(err, net.ErrClosed, context.Canceled)
			}) {
				log = options.Logger.Trace
			}
			log(fmt.Sprintf(format, args...))
		},
	}, 0)
	err := t.device.SetPrivateKey(device.NoisePrivateKey(options.PrivateKey))
	if err != nil {
		t.device.Close()
		return nil, E.Cause(err, "set node key")
	}
	t.device.SetSessionStateFunc(func(nodeKey device.NoisePublicKey, state device.PeerSessionState) {
		if p := t.network.Load().peers[key.NodePublic(nodeKey)]; p != nil {
			p.traffic.active.Store(state == device.PeerSessionEstablished)
		}
	})
	if !t.discoKey.IsZero() {
		t.device.SetPriorityMessageOnEstablishmentFunc(t.discoAdvertisement)
	}
	return t, nil
}

func (t *Tunnel) Update(configuration Config) error {
	t.access.Lock()
	defer t.access.Unlock()
	previous := t.network.Load()
	current := &network{
		addresses:       configuration.Addresses,
		advertiseRoutes: configuration.AdvertiseRoutes,
		policy:          configuration.Policy,
		peers:           make(map[key.NodePublic]*peerState, len(configuration.Peers)),
		byDevice:        make(map[*device.Peer]*peerState, len(configuration.Peers)),
	}
	var pending []*peerState
	for index := range configuration.Peers {
		p := &peerState{Config: &configuration.Peers[index]}
		if old := previous.peers[p.Key]; old != nil {
			p.wireguard, p.traffic, p.routes = old.wireguard, old.traffic, old.routes
		} else {
			wgPeer, err := t.device.NewPeer(device.NoisePublicKey(p.Key))
			if err != nil {
				for _, added := range pending {
					t.device.RemovePeer(device.NoisePublicKey(added.Key))
				}
				return E.Cause(err, "add peer ", p.Key)
			}
			p.wireguard = wgPeer
			p.traffic = new(traffic)
			pending = append(pending, p)
		}
		current.peers[p.Key] = p
		current.byDevice[p.wireguard] = p
	}
	for nodeKey := range previous.peers {
		if current.peers[nodeKey] == nil {
			t.device.RemovePeer(device.NoisePublicKey(nodeKey))
		}
	}
	for nodeKey, p := range current.peers {
		old := previous.peers[nodeKey]
		if old != nil && (old.Hybrid != p.Hybrid || old.PresharedKey != p.PresharedKey) {
			p.wireguard.Stop()
			pending = append(pending, p)
		}
		t.setAllowedIPs(p, p.AllowedIPs)
	}
	for _, p := range pending {
		p.wireguard.SetEndpointFromPacket(t.bind.Endpoint(p.Key))
		p.wireguard.SetHybridHandshake(p.Hybrid)
		p.wireguard.SetPresharedKey(p.PresharedKey)
	}
	t.network.Store(current)
	if t.running {
		for _, p := range pending {
			p.wireguard.Start()
		}
	}
	return nil
}

func (t *Tunnel) SetAllowedIPs(nodeKey key.NodePublic, prefixes []netip.Prefix) {
	t.access.Lock()
	defer t.access.Unlock()
	if p := t.network.Load().peers[nodeKey]; p != nil {
		t.setAllowedIPs(p, prefixes)
	}
}

func (t *Tunnel) setAllowedIPs(p *peerState, prefixes []netip.Prefix) {
	if slices.Equal(p.routes, prefixes) {
		return
	}
	allowed := t.device.AllowedIPs()
	allowed.RemoveByPeer(p.wireguard)
	for _, prefix := range prefixes {
		allowed.Insert(prefix, p.wireguard)
	}
	p.routes = prefixes
}

func (t *Tunnel) Stats(nodeKey key.NodePublic) Stats {
	p := t.network.Load().peers[nodeKey]
	if p == nil {
		return Stats{}
	}
	return Stats{TxBytes: p.traffic.tx.Load(), RxBytes: p.traffic.rx.Load(), Active: p.traffic.active.Load()}
}

func (t *Tunnel) RestartPeer(nodeKey key.NodePublic) error {
	t.access.Lock()
	defer t.access.Unlock()
	p := t.network.Load().peers[nodeKey]
	if p == nil {
		return E.New("unknown peer ", nodeKey)
	}
	p.wireguard.SetEndpointFromPacket(t.bind.Endpoint(nodeKey))
	p.wireguard.ExpireCurrentKeypairs()
	if !t.running {
		return nil
	}
	return p.wireguard.SendHandshakeInitiation(false)
}

func (t *Tunnel) Bind() error {
	t.access.Lock()
	defer t.access.Unlock()
	if !t.running {
		err := t.device.Up()
		t.running = err == nil
		return err
	}
	err := t.device.BindUpdate()
	if err != nil {
		return err
	}
	for node, p := range t.network.Load().peers {
		p.wireguard.SetEndpointFromPacket(t.bind.Endpoint(node))
	}
	t.device.SendKeepalivesToPeersWithCurrentKeypair()
	return nil
}

func (t *Tunnel) Unbind() error {
	t.access.Lock()
	defer t.access.Unlock()
	return t.device.BindClose()
}

func (t *Tunnel) Close() error {
	t.access.Lock()
	defer t.access.Unlock()
	t.running = false
	t.device.Close()
	return nil
}
