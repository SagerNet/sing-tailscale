package tailscale

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/internal/controlclient"
	"github.com/sagernet/sing-tailscale/internal/engine"
	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/transport"
	"github.com/sagernet/sing-tailscale/tunnel"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type Options struct {
	StateDirectory             string
	ControlURL                 string
	AuthKey                    string
	Ephemeral                  bool
	AcceptRoutes               bool
	ExitNode                   string
	ExitNodeAllowLANAccess     bool
	ListenPort                 uint16
	RelayServerPort            *uint16
	RelayServerStaticEndpoints []netip.AddrPort
	MTU                        uint32
}

type StartOptions struct {
	transport.Environment
	Hostinfo     control.Hostinfo
	PeerDialer   N.Dialer
	PeerAPIPort  uint16
	OnChange     func(*Snapshot)
	OnBrowseURL  func(string)
	Configure    func(InterfaceConfig) error
	WriteInbound func([]*buf.Buffer) error
}

type Client struct {
	options    Options
	c2n        *http.ServeMux
	control    *controlclient.Session
	peerDialer N.Dialer
	onChange   func(*Snapshot)
	cancel     context.CancelFunc
	done       chan struct{}
	current    atomic.Pointer[publication]
	changed    chan struct{}
	changes    chan change
	rebind     chan struct{}
	suspended  atomic.Bool
	wake       chan struct{}
}

type publication struct {
	snapshot *Snapshot
	session  *engine.Session
}

type change struct {
	ctx    context.Context
	apply  func(*node) error
	result chan error
}

func NewClient(options Options) *Client {
	options.ControlURL = cmp.Or(options.ControlURL, controlclient.DefaultServerURL)
	c := &Client{
		options: options,
		c2n:     controlclient.NewC2N(),
		done:    make(chan struct{}),
		changes: make(chan change),
		rebind:  make(chan struct{}, 1),
		wake:    make(chan struct{}, 1),
	}
	c.publish(Snapshot{State: StateNoState, networkView: emptyView()}, nil)
	return c
}

func (c *Client) HandleC2N(pattern string, handler http.Handler) {
	c.c2n.Handle(pattern, handler)
}

func (c *Client) Start(ctx context.Context, options StartOptions) error {
	ctx, cancel := context.WithCancel(ctx)
	session, err := controlclient.NewSession(ctx, controlclient.SessionOptions{
		ServerURL:      c.options.ControlURL,
		StateDirectory: c.options.StateDirectory,
		AuthKey:        c.options.AuthKey,
		Ephemeral:      c.options.Ephemeral,
		Hostinfo:       options.Hostinfo,
		Logger:         options.Logger,
		Dialer:         options.Dialer,
		TLSConfig:      options.TLSConfig,
		OnBrowseURL:    options.OnBrowseURL,
		Ping:           c.controlPing,
		C2N:            c.c2n,
	})
	if err != nil {
		cancel()
		return err
	}
	c.cancel = cancel
	c.control = session
	c.peerDialer = options.PeerDialer
	c.onChange = options.OnChange
	n := &node{
		ctx:     ctx,
		options: c.options,
		runtime: options,
		control: session,
		publish: c.publish,
		view:    emptyView(),
		exit:    c.options.ExitNode,
	}
	if c.suspended.Load() {
		n.transition(StateStopped, nil)
	} else {
		n.transition(StateStarting, nil)
	}
	go n.run(c)
	return nil
}

func (c *Client) Close() error {
	c.cancel()
	<-c.done
	return c.control.Close()
}

func (c *Client) Snapshot() *Snapshot {
	return c.current.Load().snapshot
}

func (c *Client) publish(next Snapshot, session *engine.Session) {
	previous := c.changed
	c.changed = make(chan struct{})
	next.Changed = c.changed
	next.Online = session != nil
	if c.onChange != nil {
		c.onChange(&next)
	}
	c.current.Store(&publication{snapshot: &next, session: session})
	if previous != nil {
		close(previous)
	}
}

func (c *Client) change(ctx context.Context, apply func(*node) error) error {
	if c.Snapshot().State == StateNoState {
		return ErrNotReady
	}
	request := change{ctx: ctx, apply: apply, result: make(chan error, 1)}
	select {
	case <-c.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case c.changes <- request:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-request.result:
		return err
	}
}

func (c *Client) SetExitNode(ctx context.Context, stableID string) error {
	return c.change(ctx, func(n *node) error {
		if n.view.Network == nil {
			return ErrNotReady
		}
		if stableID != "" {
			if n.view.advertisesExit {
				return E.New("cannot advertise and use an exit node at the same time")
			}
			peer := n.view.peersByID[stableID]
			if peer == nil {
				return E.New("peer not found: ", stableID)
			}
			if !peer.ExitNodeOption() {
				return E.New("peer does not offer exit node: ", stableID)
			}
		}
		if err := n.apply(n.view.Network, stableID, n.state == StateRunning); err != nil {
			return err
		}
		n.notify()
		return nil
	})
}

func (c *Client) Reauthenticate(ctx context.Context) error {
	return c.change(ctx, func(n *node) error {
		n.login(true)
		return nil
	})
}

func (c *Client) Logout(ctx context.Context) error {
	return c.change(ctx, func(n *node) error {
		loggedOut, err := n.control.Logout(ctx)
		if loggedOut {
			n.leave()
			n.manualLogin = true
			n.authURL = ""
			n.transition(StateStarting, nil)
		}
		return err
	})
}

func (c *Client) CertificateDomains() []string {
	network := c.Snapshot().Network
	if network == nil || network.DNS == nil {
		return nil
	}
	return network.DNS.CertDomains
}

func (c *Client) SetDNS(ctx context.Context, name, value string) error {
	if !c.Snapshot().Online {
		return ErrNotReady
	}
	return c.control.SetDNS(ctx, name, value)
}

func (c *Client) SSHAction(ctx context.Context, url string) (*control.SSHAction, error) {
	if !c.Snapshot().Online {
		return nil, ErrNotReady
	}
	return c.control.SSHAction(ctx, url)
}

func (c *Client) ReportSSHEvent(ctx context.Context, url string, event control.SSHEvent) error {
	if !c.Snapshot().Online {
		return ErrNotReady
	}
	return c.control.ReportSSHEvent(ctx, url, event)
}

func (c *Client) InterfaceUpdated() {
	select {
	case c.rebind <- struct{}{}:
	default:
	}
}

func (c *Client) SetSuspended(suspended bool) {
	if c.suspended.Swap(suspended) != suspended {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

var ErrNotReady = E.New("Tailscale is not ready yet")

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		snapshot := c.Snapshot()
		if snapshot.Online {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.done:
			return net.ErrClosed
		case <-snapshot.Changed:
		}
	}
}

func (c *Client) WritePackets(packets [][]byte) [][]byte {
	session := c.current.Load().session
	if session == nil {
		return packets
	}
	return session.WritePackets(packets)
}

func (c *Client) Stats(publicKey key.NodePublic) tunnel.Stats {
	session := c.current.Load().session
	if session == nil {
		return tunnel.Stats{}
	}
	return session.Stats(publicKey)
}
