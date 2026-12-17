package tailcat

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat/identity"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	meowPing = "meow\x01"
	meowPong = "meow\x02"
)

var allIPv6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

type Options struct {
	Context      context.Context
	Environment  transport.Environment
	PrivateKey   key.NodePrivate
	PresharedKey [32]byte
	WriteInbound func([]*buf.Buffer) error
}

func (o Options) config(region *derp.Region) engine.Config {
	return engine.Config{
		Addresses: []netip.Prefix{prefix(o.PrivateKey.Public())},
		Transport: transport.Config{DERPMap: &derp.Map{Regions: map[int]*derp.Region{region.RegionID: region}}},
	}
}

func prefix(node key.NodePublic) netip.Prefix {
	return netip.PrefixFrom(identity.Address(node), 128)
}

type registration interface {
	receive(int, key.NodePublic, []byte) bool
	run(*Session)
}

type Session struct {
	ctx       context.Context
	cancel    context.CancelFunc
	logger    logger.ContextLogger
	region    int
	engine    *engine.Session
	handler   registration
	wait      sync.WaitGroup
	ready     chan struct{}
	refresh   chan struct{}
	suspended atomic.Bool
}

func newSession(options Options, region *derp.Region, config engine.Config, appName string, discoKey key.DiscoPrivate, handler registration) (*Session, error) {
	ctx, cancel := context.WithCancel(options.Context)
	environment := options.Environment
	s := &Session{
		ctx:     ctx,
		cancel:  cancel,
		logger:  environment.Logger,
		region:  region.RegionID,
		handler: handler,
		ready:   make(chan struct{}),
		refresh: make(chan struct{}, 1),
	}
	var err error
	s.engine, err = engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     environment,
			Context:         ctx,
			PrivateKey:      options.PrivateKey,
			DiscoKey:        discoKey,
			AppName:         appName,
			OnDERPPacket:    handler.receive,
			OnNetworkChange: func(transport.NetworkInfo) { s.Refresh() },
		},
		WriteInbound: options.WriteInbound,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	err = s.engine.Update(config)
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Session) Start(ctx context.Context) error {
	err := s.engine.Resume()
	if err != nil {
		return err
	}
	s.wait.Go(func() { s.handler.run(s) })
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case <-s.ready:
		return nil
	case <-s.ctx.Done():
		return net.ErrClosed
	case <-ctx.Done():
		return E.Cause(ctx.Err(), "wait for Tailcat registration")
	}
}

func (s *Session) Refresh() {
	select {
	case s.refresh <- struct{}{}:
	default:
	}
}

func (s *Session) SetSuspended(suspended bool) {
	var err error
	if suspended {
		s.suspended.Store(true)
		err = s.engine.Suspend()
	} else {
		err = s.engine.Resume()
		s.suspended.Store(false)
	}
	if err != nil {
		s.logger.Error(E.Cause(err, "update Tailcat network activity"))
	}
	s.Refresh()
}

func (s *Session) InterfaceUpdated() {
	err := s.engine.BindUpdate()
	if err != nil {
		s.logger.Error(E.Cause(err, "update Tailcat network binding"))
	}
	s.Refresh()
}

func (s *Session) WritePackets(packets [][]byte) [][]byte {
	return s.engine.WritePackets(packets)
}

func (s *Session) Close() error {
	s.cancel()
	s.wait.Wait()
	return s.engine.Close()
}
