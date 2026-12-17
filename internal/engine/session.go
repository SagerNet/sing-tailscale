package engine

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/policy"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing-tailscale/tunnel"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type Options struct {
	Transport    transport.Options
	MTU          uint32
	PeerAPIPort  uint16
	WriteInbound func([]*buf.Buffer) error
}

type Config struct {
	Addresses       []netip.Prefix
	AdvertiseRoutes []netip.Prefix
	Policy          *policy.Policy
	Transport       transport.Config
}

type Session struct {
	*transport.Transport
	*tunnel.Tunnel
	access  sync.Mutex
	running bool
}

func New(options Options) (*Session, error) {
	paths := transport.New(options.Transport)
	device, err := tunnel.New(tunnel.Options{
		Context:      options.Transport.Context,
		Logger:       options.Transport.Logger,
		PrivateKey:   options.Transport.PrivateKey,
		DiscoKey:     options.Transport.DiscoKey.Public(),
		Bind:         paths.Bind(),
		OnDiscoKey:   paths.SetDiscoKey,
		MTU:          options.MTU,
		PeerAPIPort:  options.PeerAPIPort,
		WriteInbound: options.WriteInbound,
	})
	if err != nil {
		paths.Close()
		return nil, err
	}
	return &Session{Transport: paths, Tunnel: device}, nil
}

func (s *Session) Resume() error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.running {
		return nil
	}
	err := s.Transport.Resume()
	if err != nil {
		return err
	}
	err = s.Tunnel.Bind()
	if err != nil {
		s.Transport.Suspend()
		return err
	}
	s.running = true
	return nil
}

func (s *Session) Suspend() error {
	s.access.Lock()
	defer s.access.Unlock()
	if !s.running {
		return nil
	}
	s.running = false
	s.Transport.Suspend()
	return s.Tunnel.Unbind()
}

func (s *Session) Update(config Config) error {
	s.access.Lock()
	defer s.access.Unlock()
	err := s.Tunnel.Update(tunnel.Config{
		Addresses:       config.Addresses,
		AdvertiseRoutes: config.AdvertiseRoutes,
		Policy:          config.Policy,
		Peers:           config.Transport.Peers,
	})
	if err != nil {
		return err
	}
	s.Transport.Update(config.Transport)
	return nil
}

func (s *Session) RestartPeer(node key.NodePublic) error {
	s.access.Lock()
	defer s.access.Unlock()
	s.Transport.ResetPeer(node)
	return s.Tunnel.RestartPeer(node)
}

func (s *Session) BindUpdate() error {
	s.access.Lock()
	defer s.access.Unlock()
	if !s.running {
		return nil
	}
	// WireGuard holds its network read lock during Send and needs the write lock to rebind.
	s.Transport.Bind().Interrupt()
	return s.Tunnel.Bind()
}

func (s *Session) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.running = false
	return E.Errors(s.Transport.Close(), s.Tunnel.Close())
}
