package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/peer"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type Environment struct {
	Logger          logger.ContextLogger
	Dialer          N.Dialer
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	TLSConfig       *tls.Config
	ListenPacket    func(context.Context, string, string) (net.PacketConn, error)
	InterfaceFinder control.InterfaceFinder
	DefaultGateway  func() netip.Addr
}

func SystemEnvironment() Environment {
	finder := control.NewDefaultInterfaceFinder()
	finder.Update()
	config := net.ListenConfig{Control: control.DisableUDPNetReset()}
	return Environment{
		Logger: logger.NOP(),
		Dialer: N.SystemDialer,
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		ListenPacket:    config.ListenPacket,
		InterfaceFinder: finder,
	}
}

type Options struct {
	Environment
	Context                    context.Context
	PrivateKey                 key.NodePrivate
	DiscoKey                   key.DiscoPrivate
	ListenPort                 uint16
	RelayServerPort            *uint16
	RelayServerStaticEndpoints []netip.AddrPort
	AppName                    string
	OnNetworkChange            func(NetworkInfo)
	OnDERPPacket               func(int, key.NodePublic, []byte) bool
}

type Config struct {
	Peers               []peer.Config
	DERPMap             *derp.Map
	RelayClientDisabled bool
	RelayServerDisabled bool
	UPnPDisabled        bool
}

type Transport struct {
	ctx       context.Context
	env       Environment
	lifecycle sync.Mutex
	closed    bool
	cancel    context.CancelFunc
	wait      sync.WaitGroup
	bind      Bind
	derp      *derp.Client
	onDERP    func(int, key.NodePublic, []byte) bool
	peers     *peerSet
	network   *networkSurvey
	relay     *relayServer
}

func New(options Options) *Transport {
	t := &Transport{
		ctx:    options.Context,
		env:    options.Environment,
		onDERP: options.OnDERPPacket,
		peers: &peerSet{
			privateKey: options.DiscoKey,
			publicKey:  options.DiscoKey.Public(),
			nodeKey:    options.PrivateKey.Public(),
			byNode:     make(map[key.NodePublic]*peerState),
			byDisco:    make(map[key.DiscoPublic][]*peerState),
			pending:    make(map[[12]byte]probe),
		},
	}
	t.bind = Bind{transport: t, port: options.ListenPort}
	if options.RelayServerPort != nil {
		t.relay = newRelayServer(*options.RelayServerPort, options.RelayServerStaticEndpoints)
	}
	t.derp = derp.NewClient(derp.ClientOptions{
		Context:    t.ctx,
		Logger:     options.Logger,
		PrivateKey: options.PrivateKey,
		AppName:    options.AppName,
		Dialer:     options.Dialer,
		Lookup:     options.Lookup,
		TLSConfig:  options.TLSConfig,
		OnPacket:   t.receiveDERP,
	})
	t.network = newNetworkSurvey(options.Environment, t.derp, options.OnNetworkChange)
	if t.relay != nil {
		t.network.onSurvey = t.relay.observe
	}
	return t
}

func (t *Transport) Bind() *Bind {
	return &t.bind
}

func (t *Transport) NetworkInfo() *NetworkInfo {
	return t.network.local.Load()
}

func (t *Transport) Update(config Config) {
	if t.relay != nil {
		t.relay.setDisabled(config.RelayServerDisabled)
	}
	t.peers.update(config.Peers, config.RelayClientDisabled)
	t.network.update(config.DERPMap, config.UPnPDisabled)
}

func (t *Transport) Resume() error {
	t.lifecycle.Lock()
	defer t.lifecycle.Unlock()
	if t.closed || t.ctx.Err() != nil {
		return net.ErrClosed
	}
	if t.cancel != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(t.ctx)
	if t.relay != nil {
		if err := t.relay.resume(ctx, t.env); err != nil {
			cancel()
			return E.Cause(err, "listen for peer relay")
		}
	}
	t.cancel = cancel
	t.derp.Resume()
	t.wait.Go(func() { t.network.run(ctx) })
	t.wait.Go(func() { t.maintain(ctx) })
	return nil
}

func (t *Transport) Suspend() {
	t.lifecycle.Lock()
	defer t.lifecycle.Unlock()
	t.suspend()
}

func (t *Transport) suspend() {
	if t.cancel == nil {
		return
	}
	t.cancel()
	t.bind.close()
	t.derp.Suspend()
	t.wait.Wait()
	if t.relay != nil {
		t.relay.suspend()
	}
	t.cancel = nil
}

func (t *Transport) SetDiscoKey(node key.NodePublic, disco key.DiscoPublic) {
	p := t.peers
	p.access.Lock()
	defer p.access.Unlock()
	if peer := p.byNode[node]; peer != nil && peer.disco != disco {
		p.replaceDisco(peer, disco)
	}
}

func (t *Transport) ResetPeer(node key.NodePublic) {
	p := t.peers
	p.access.Lock()
	defer p.access.Unlock()
	if peer := p.byNode[node]; peer != nil {
		p.resetPeer(peer)
	}
}

func (t *Transport) SendDERP(region int, node key.NodePublic, packet []byte) error {
	return t.derp.Send(region, node, packet)
}

func (t *Transport) Close() error {
	t.lifecycle.Lock()
	defer t.lifecycle.Unlock()
	t.closed = true
	t.suspend()
	return t.derp.Close()
}
