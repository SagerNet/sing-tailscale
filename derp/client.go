package derp

import (
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type ClientOptions struct {
	Context    context.Context
	Logger     logger.ContextLogger
	PrivateKey key.NodePrivate
	AppName    string
	Dialer     N.Dialer
	Lookup     func(context.Context, string) ([]netip.Addr, error)
	TLSConfig  *tls.Config
	OnPacket   func(region int, source key.NodePublic, packet []byte)
}

type Client struct {
	lifecycle   sync.Mutex
	closed      bool
	ctx         context.Context
	cancel      context.CancelFunc
	options     ClientOptions
	wait        sync.WaitGroup
	access      sync.Mutex
	home        int
	pendingHome chan struct{}
	regions     map[int]*Region
	active      map[int]*regionConn
	reverse     map[key.NodePublic]*regionConn
}

type regionConn struct {
	region    *Region
	attempted bool
	cancel    context.CancelFunc
	outgoing  outbox
	lastUsed  time.Time
}

func NewClient(options ClientOptions) *Client {
	return &Client{
		options: options,
		active:  make(map[int]*regionConn),
		reverse: make(map[key.NodePublic]*regionConn),
	}
}

func (c *Client) Update(relays *Map, home int) {
	c.access.Lock()
	defer c.access.Unlock()
	previous := c.active[c.home]
	if relays == nil {
		c.regions = nil
	} else {
		c.regions = relays.Regions
	}
	for id, current := range c.active {
		if !current.region.sameNodes(c.regions[id]) {
			c.remove(current)
		} else if home != c.home && (id == home || id == c.home) {
			current.outgoing.enqueue(preferredFrame(id == home))
		}
	}
	c.home = home
	if c.ctx != nil && c.ctx.Err() == nil {
		c.open(home)
	}
	if previous != c.active[home] {
		c.notifyHome()
	}
}

func (c *Client) PendingHome() <-chan struct{} {
	c.access.Lock()
	defer c.access.Unlock()
	relay := c.active[c.home]
	if relay == nil || relay.attempted || c.ctx.Err() != nil {
		return nil
	}
	if c.pendingHome == nil {
		c.pendingHome = make(chan struct{})
	}
	return c.pendingHome
}

func (c *Client) notifyHome() {
	if c.pendingHome != nil {
		close(c.pendingHome)
		c.pendingHome = nil
	}
}

func (c *Client) Send(region int, peer key.NodePublic, packet []byte) error {
	if len(packet) > maxPacketSize {
		return E.New("oversized DERP packet")
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.ctx == nil || c.ctx.Err() != nil {
		return net.ErrClosed
	}
	relay := c.reverse[peer]
	if relay == nil {
		relay = c.open(region)
	}
	if relay == nil {
		return E.New("unknown DERP region: ", region)
	}
	relay.lastUsed = time.Now()
	if !relay.outgoing.enqueue(packetFrame(sendPacket, peer, packet)) {
		return E.New("DERP send queue full")
	}
	return nil
}

func (c *Client) CheckConnections() {
	c.access.Lock()
	defer c.access.Unlock()
	for _, relay := range c.active {
		relay.outgoing.enqueue(pingFrame())
	}
}

func (c *Client) Suspend() {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.suspend()
}

func (c *Client) suspend() {
	if c.ctx == nil {
		return
	}
	c.access.Lock()
	c.cancel()
	c.ctx, c.cancel = nil, nil
	clear(c.active)
	clear(c.reverse)
	c.access.Unlock()
	c.wait.Wait()
}

func (c *Client) Resume() {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if c.closed || c.ctx != nil || c.options.Context.Err() != nil {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	ctx, cancel := context.WithCancel(c.options.Context)
	c.ctx, c.cancel = ctx, cancel
	c.wait.Go(func() { c.maintain(ctx) })
	c.open(c.home)
}

func (c *Client) Close() error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.closed = true
	c.suspend()
	return nil
}

func (c *Client) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.access.Lock()
			c.notifyHome()
			c.access.Unlock()
			return
		case now := <-ticker.C:
			c.access.Lock()
			for id, relay := range c.active {
				if id != c.home && now.Sub(relay.lastUsed) >= 2*time.Minute {
					c.remove(relay)
				}
			}
			c.access.Unlock()
		}
	}
}

func (c *Client) remove(relay *regionConn) {
	relay.cancel()
	delete(c.active, relay.region.RegionID)
	c.forgetRoutes(relay)
}

func (c *Client) forgetRoutes(relay *regionConn) {
	maps.DeleteFunc(c.reverse, func(_ key.NodePublic, current *regionConn) bool {
		return current == relay
	})
}

func preferredFrame(preferred bool) frame {
	f := newFrame(notePreferred, 1)
	if preferred {
		f.payload()[0] = 1
	}
	return f
}

func (c *Client) open(id int) *regionConn {
	if current := c.active[id]; current != nil {
		return current
	}
	region := c.regions[id]
	if region == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(c.ctx)
	relay := &regionConn{
		region:   region,
		cancel:   cancel,
		outgoing: make(outbox, queueCapacity),
		lastUsed: time.Now(),
	}
	c.active[id] = relay
	c.wait.Go(func() {
		reconnect(ctx, c.options.Logger, region.RegionCode, func() error {
			return c.serveRegion(ctx, relay)
		})
	})
	return relay
}

func (c *Client) serveRegion(ctx context.Context, relay *regionConn) error {
	conn, err := c.connect(ctx, relay.region)
	c.access.Lock()
	relay.attempted = true
	home := c.active[c.home] == relay
	if home {
		c.notifyHome()
	}
	c.access.Unlock()
	if err != nil {
		return err
	}
	if home {
		err = conn.write(preferredFrame(true))
		if err != nil {
			conn.Close()
			return err
		}
	}
	err = runSession(ctx, conn, relay.outgoing, func(f frame) error {
		c.receive(relay, f)
		return nil
	})
	c.access.Lock()
	c.forgetRoutes(relay)
	c.access.Unlock()
	return err
}

func (c *Client) receive(relay *regionConn, f frame) {
	if f[0] != recvPacket && f[0] != peerGone {
		return
	}
	peer := key.NodePublic(f.payload())
	id := relay.region.RegionID
	c.access.Lock()
	if f[0] == peerGone {
		if c.reverse[peer] == relay {
			delete(c.reverse, peer)
		}
		c.access.Unlock()
		return
	}
	if c.active[id] != relay {
		c.access.Unlock()
		return
	}
	relay.lastUsed = time.Now()
	c.reverse[peer] = relay
	c.access.Unlock()
	c.options.OnPacket(id, peer, f.payload()[keySize:])
}
