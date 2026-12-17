package portmap

import (
	"bytes"
	"context"
	"crypto/rand"
	random "math/rand/v2"
	"net/netip"
	"sync"
	"time"

	N "github.com/sagernet/sing/common/network"
)

type Protocol uint8

const (
	PCP Protocol = iota + 1
	PMP
	UPnP
)

const requestedLifetime = 7200

type Mapping struct {
	Address  netip.AddrPort
	Protocol Protocol
}

type Config struct {
	Local       netip.AddrPort
	Gateway     netip.Addr
	DisableUPnP bool
}

type Socket interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	Close() error
}

type client struct {
	local     netip.AddrPort
	gateway   netip.AddrPort
	socket    Socket
	dialer    N.Dialer
	nonce     [12]byte
	responses chan []byte
	ssdp      chan []byte
	service   wanConnection
}

func Run(ctx context.Context, config Config, socket Socket, dialer N.Dialer, updates chan<- Mapping) {
	c := &client{
		local:     config.Local,
		gateway:   netip.AddrPortFrom(config.Gateway, 5351),
		socket:    socket,
		dialer:    dialer,
		responses: make(chan []byte, 1),
	}
	if !config.DisableUPnP {
		c.ssdp = make(chan []byte, 1)
	}
	rand.Read(c.nonce[:])
	var wait sync.WaitGroup
	wait.Go(c.read)
	c.run(ctx, updates)
	socket.Close()
	wait.Wait()
}

func (c *client) read() {
	var buffer [4096]byte
	for {
		size, source, err := c.socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			return
		}
		if source.Addr().Unmap() != c.gateway.Addr() || size < 8 {
			continue
		}
		packet := buffer[:size]
		var responses chan []byte
		switch {
		case source.Port() == c.gateway.Port() && (packet[0] == 0 || packet[0] == 2):
			responses = c.responses
		case bytes.HasPrefix(packet, []byte("HTTP/")):
			responses = c.ssdp
		default:
			continue
		}
		select {
		case responses <- bytes.Clone(packet):
		default:
		}
	}
}

func (c *client) run(ctx context.Context, updates chan<- Mapping) {
	var current Mapping
	var expires time.Time
	defer func() {
		switch current.Protocol {
		case UPnP:
			releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer cancel()
			c.service.DeletePortMappingCtx(releaseCtx, "", current.Address.Port(), "UDP")
		case PCP, PMP:
			c.socket.WriteToUDPAddrPort(c.request(current, 0), c.gateway)
		}
	}()
	for ctx.Err() == nil {
		next, lifetime := c.renew(ctx, current)
		var delay time.Duration
		switch {
		case lifetime > 0:
			expires = time.Now().Add(lifetime)
			delay = lifetime/2 + random.N(lifetime/8)
		case time.Now().Before(expires):
			next = current
			delay = min(time.Minute, time.Until(expires))
		default:
			c.service = nil
			delay = time.Minute
		}
		if current != next {
			current = next
			select {
			case updates <- current:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (c *client) renew(ctx context.Context, current Mapping) (Mapping, time.Duration) {
	switch current.Protocol {
	case UPnP:
		return c.renewUPnP(ctx, current.Address.Port())
	case PMP:
		return c.renewPMP(ctx, current.Address)
	}
	next, lifetime := c.renewPCP(ctx, current.Address)
	if lifetime == 0 && current.Protocol == 0 && c.ssdp != nil && ctx.Err() == nil {
		return c.renewUPnP(ctx, c.local.Port())
	}
	return next, lifetime
}
