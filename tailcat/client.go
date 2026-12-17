package tailcat

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/derp"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ClientOptions struct {
	Options
	ServerPublicKey key.NodePublic
	ServerDiscoKey  key.DiscoPublic
	ResolveRegion   func(context.Context) (*derp.Region, error)
	Dialer          N.Dialer
	KeepSession     func(context.Context) bool
}

type Client struct {
	options   ClientOptions
	cancel    context.CancelFunc
	session   atomic.Pointer[Session]
	access    sync.Mutex
	opening   *opening
	wake      chan struct{}
	active    int
	closeIdle bool
}

type opening struct {
	done chan struct{}
	err  error
}

func NewClient(options ClientOptions) *Client {
	ctx, cancel := context.WithCancel(options.Context)
	options.Context = ctx
	options.Dialer = nat64Dialer{options.Dialer}
	return &Client{options: options, cancel: cancel}
}

func (c *Client) connect(ctx context.Context) (*Session, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.options.Context, cancel)
	defer stop()
	region, err := c.options.ResolveRegion(ctx)
	if err != nil {
		return nil, err
	}
	session, err := newClientSession(c.options.Options, region, c.options.ServerPublicKey, c.options.ServerDiscoKey)
	if err != nil {
		return nil, err
	}
	err = session.Start(ctx)
	if err != nil {
		session.Close()
		return nil, err
	}
	return session, nil
}

func (c *Client) acquire(ctx context.Context) error {
	for {
		c.access.Lock()
		if c.options.Context.Err() != nil {
			c.access.Unlock()
			return net.ErrClosed
		}
		if wake := c.wake; wake != nil {
			c.access.Unlock()
			select {
			case <-wake:
				continue
			case <-ctx.Done():
				return ctx.Err()
			case <-c.options.Context.Done():
				return net.ErrClosed
			}
		}
		if pending := c.opening; pending != nil {
			c.access.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-pending.done:
				if pending.err != nil {
					return pending.err
				}
				continue
			}
		}
		if session := c.session.Load(); session != nil {
			c.active++
			c.access.Unlock()
			session.Refresh()
			return nil
		}

		pending := &opening{done: make(chan struct{})}
		c.opening = pending
		c.access.Unlock()
		session, err := c.connect(ctx)
		c.access.Lock()
		if err == nil {
			if c.wake != nil {
				session.SetSuspended(true)
			}
			c.session.Store(session)
		} else if ctx.Err() == nil {
			pending.err = err
		}
		c.opening = nil
		close(pending.done)
		c.access.Unlock()
		if err != nil {
			return err
		}
	}
}

func (c *Client) release(keep bool) {
	c.access.Lock()
	c.active--
	closeIdle := c.active == 0 && c.closeIdle && !keep
	c.access.Unlock()
	if closeIdle {
		c.CloseIdleConnections()
	}
}

func (c *Client) releaseFunc(ctx context.Context) func() {
	keep := c.options.KeepSession(ctx)
	return sync.OnceFunc(func() { c.release(keep) })
}

func (c *Client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.options.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		c.release(false)
		return nil, err
	}
	return &clientConn{Conn: conn, release: c.releaseFunc(ctx)}, nil
}

func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.options.Dialer.ListenPacket(ctx, destination)
	if err != nil {
		c.release(false)
		return nil, err
	}
	return &clientPacketConn{NetPacketConn: bufio.NewPacketConn(conn), release: c.releaseFunc(ctx)}, nil
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.access.Lock()
	c.closeIdle = !keep
	c.access.Unlock()
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	c.access.Lock()
	if c.active > 0 {
		c.access.Unlock()
		return
	}
	session := c.session.Swap(nil)
	c.access.Unlock()
	if session != nil {
		session.Close()
	}
}

func (c *Client) InterfaceUpdated() {
	c.access.Lock()
	defer c.access.Unlock()
	if session := c.session.Load(); session != nil {
		session.InterfaceUpdated()
	}
}

func (c *Client) SetSuspended(suspended bool) {
	c.access.Lock()
	defer c.access.Unlock()
	if (c.wake != nil) == suspended {
		return
	}
	if suspended {
		c.wake = make(chan struct{})
	} else {
		close(c.wake)
		c.wake = nil
	}
	if session := c.session.Load(); session != nil {
		session.SetSuspended(suspended)
	}
}

func (c *Client) WritePackets(packets [][]byte) [][]byte {
	if session := c.session.Load(); session != nil {
		return session.WritePackets(packets)
	}
	return packets
}

func (c *Client) Close() error {
	c.cancel()
	c.access.Lock()
	if pending := c.opening; pending != nil {
		c.access.Unlock()
		<-pending.done
		c.access.Lock()
	}
	session := c.session.Swap(nil)
	c.access.Unlock()
	if session != nil {
		return session.Close()
	}
	return nil
}

type clientConn struct {
	net.Conn
	release func()
}

func (c *clientConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *clientConn) ReaderReplaceable() bool { return true }
func (c *clientConn) WriterReplaceable() bool { return true }
func (c *clientConn) Upstream() any           { return c.Conn }

type clientPacketConn struct {
	N.NetPacketConn
	release func()
}

func (c *clientPacketConn) Close() error {
	err := c.NetPacketConn.Close()
	c.release()
	return err
}

func (c *clientPacketConn) Upstream() any { return c.NetPacketConn }
